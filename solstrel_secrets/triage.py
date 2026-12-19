"""Core zero-PyTorch ONNX inference, sliding-window chunking, git diff parsing, and Gitleaks triage."""
from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

import numpy as np
import onnxruntime as ort
from huggingface_hub import hf_hub_download
from tokenizers import Tokenizer

TIER_REPOS: dict[str, str] = {
    "nano": "Solstrel-Labs/solstrel-secrets-triage-nano",
    "small": "Solstrel-Labs/solstrel-secrets-triage-small",
    "pro": "Solstrel-Labs/solstrel-secrets-triage-pro",
}

DEFAULT_THRESHOLDS: dict[str, float] = {
    "nano": 0.75,
    "small": 0.75,
    "pro": 0.75,
}

# Files that are almost never source-code secret leaks (binaries, lockfiles, minified bundles)
DEFAULT_SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".svg", ".pdf",
    ".woff", ".woff2", ".ttf", ".eot", ".zip", ".tar", ".gz", ".whl",
    ".onnx", ".safetensors", ".pt", ".bin", ".exe", ".dll", ".so", ".dylib",
}


@dataclass
class TriageResult:
    label: str  # "REAL_SECRET" or "FALSE_POSITIVE"
    is_secret: bool
    probability: float
    threshold: float
    chunks_evaluated: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FindingResult:
    file: str
    line: int
    rule_id: str
    snippet: str
    label: str
    is_secret: bool
    probability: float
    threshold: float
    source: str = "diff"  # "diff", "gitleaks", or "file"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _load_tokenizer(tokenizer_path: str | Path) -> Tokenizer:
    """Load Hugging Face fast tokenizer cleanly across tokenizers <1.0 and >=1.0."""
    tok = Tokenizer.from_file(str(tokenizer_path))
    if hasattr(tok, "compile"):
        tok = tok.compile()
    return tok


class SecretsTriage:
    """Zero-PyTorch CPU ONNX secret-leak classifier with 512-token sliding-window chunking.

    Example:
        >>> triage = SecretsTriage(tier="small")
        >>> res = triage.triage("stripe.api_key = 'sk_live_51N9x...'")
        >>> res.is_secret, round(res.probability, 4)
        (True, 0.9994)
    """

    def __init__(
        self,
        tier: str = "small",
        model_dir: str | Path | None = None,
        repo_id: str | None = None,
        threshold: float | None = None,
        max_length: int = 512,
        stride: int = 384,
        providers: list[str] | None = None,
        hf_token: str | None = None,
    ) -> None:
        self.tier = tier.lower()
        if model_dir is None and repo_id is None:
            if self.tier not in TIER_REPOS:
                raise ValueError(f"Unknown tier {tier!r}. Choose from: {sorted(TIER_REPOS)}")
            repo_id = TIER_REPOS[self.tier]

        self.threshold = (
            float(threshold)
            if threshold is not None
            else DEFAULT_THRESHOLDS.get(self.tier, 0.75)
        )
        self.max_length = int(max_length)
        self.stride = int(stride)

        if model_dir is not None:
            mdir = Path(model_dir)
            onnx_path = mdir / "model_quantized.onnx"
            if not onnx_path.exists():
                onnx_path = mdir / "onnx" / "model_quantized.onnx"
            tok_path = mdir / "tokenizer.json"
            if not onnx_path.exists() or not tok_path.exists():
                raise FileNotFoundError(
                    f"Expected model_quantized.onnx and tokenizer.json in {mdir}"
                )
        else:
            token = hf_token or os.environ.get("HF_TOKEN")
            onnx_path = Path(
                hf_hub_download(repo_id=repo_id, filename="model_quantized.onnx", token=token)
            )
            tok_path = Path(
                hf_hub_download(repo_id=repo_id, filename="tokenizer.json", token=token)
            )

        self.tokenizer = _load_tokenizer(tok_path)
        sess_opts = ort.SessionOptions()
        sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.session = ort.InferenceSession(
            str(onnx_path),
            sess_options=sess_opts,
            providers=providers or ["CPUExecutionProvider"],
        )

    def _score_ids(self, ids: list[int]) -> float:
        if not ids:
            return 0.0
        inp = np.array([ids], dtype=np.int64)
        mask = np.ones_like(inp, dtype=np.int64)
        logits = self.session.run(None, {"input_ids": inp, "attention_mask": mask})[0][0]
        shifted = logits - np.max(logits)
        ex = np.exp(shifted)
        return float(ex[1] / np.sum(ex))

    def score(self, text: str) -> tuple[float, int]:
        """Return (max_secret_probability, num_chunks_evaluated) using 512-token sliding windows."""
        if not text or not text.strip():
            return 0.0, 0
        enc = self.tokenizer.encode(text)
        ids = list(enc.ids)
        if not ids:
            return 0.0, 0
        if len(ids) <= self.max_length:
            return self._score_ids(ids), 1

        max_prob = 0.0
        chunks = 0
        step = max(64, self.stride)
        for start in range(0, len(ids), step):
            window = ids[start : start + self.max_length]
            prob = self._score_ids(window)
            chunks += 1
            if prob > max_prob:
                max_prob = prob
            if start + self.max_length >= len(ids):
                break
        return max_prob, chunks

    def triage(self, text: str, threshold: float | None = None) -> TriageResult:
        thr = self.threshold if threshold is None else float(threshold)
        prob, chunks = self.score(text)
        is_sec = prob >= thr
        return TriageResult(
            label="REAL_SECRET" if is_sec else "FALSE_POSITIVE",
            is_secret=is_sec,
            probability=round(prob, 6),
            threshold=thr,
            chunks_evaluated=chunks,
        )

    def triage_batch(
        self, texts: Iterable[str], threshold: float | None = None
    ) -> list[TriageResult]:
        return [self.triage(tx, threshold=threshold) for tx in texts]

    def triage_gitleaks(
        self,
        report_path: str | Path,
        repo_root: str | Path | None = None,
        context_lines: int = 4,
        threshold: float | None = None,
    ) -> list[FindingResult]:
        """Triage every finding in a Gitleaks JSON report (`gitleaks detect -f json -r report.json`)."""
        thr = self.threshold if threshold is None else float(threshold)
        raw = json.loads(Path(report_path).read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError("Gitleaks report must be a JSON array of findings.")

        root = Path(repo_root) if repo_root else Path.cwd()
        results: list[FindingResult] = []
        for item in raw:
            file_rel = str(item.get("File") or item.get("file") or "<unknown>")
            line_no = int(item.get("StartLine") or item.get("startLine") or 1)
            rule_id = str(item.get("RuleID") or item.get("ruleID") or "gitleaks")
            match_txt = str(item.get("Match") or item.get("Secret") or "")

            snippet = _read_file_context(root / file_rel, line_no, context_lines) or match_txt
            tr = self.triage(snippet, threshold=thr)
            results.append(
                FindingResult(
                    file=file_rel,
                    line=line_no,
                    rule_id=rule_id,
                    snippet=_redact_preview(match_txt or snippet),
                    label=tr.label,
                    is_secret=tr.is_secret,
                    probability=tr.probability,
                    threshold=thr,
                    source="gitleaks",
                )
            )
        return results

    def scan_diff(
        self,
        diff_text: str,
        threshold: float | None = None,
    ) -> list[FindingResult]:
        """Parse a unified git diff and score every added/modified hunk."""
        thr = self.threshold if threshold is None else float(threshold)
        hunks = parse_unified_diff_hunks(diff_text)
        results: list[FindingResult] = []
        for file_path, start_line, hunk_text in hunks:
            if Path(file_path).suffix.lower() in DEFAULT_SKIP_EXTS:
                continue
            tr = self.triage(hunk_text, threshold=thr)
            results.append(
                FindingResult(
                    file=file_path,
                    line=start_line,
                    rule_id="solstrel-diff-secret",
                    snippet=_redact_preview(hunk_text),
                    label=tr.label,
                    is_secret=tr.is_secret,
                    probability=tr.probability,
                    threshold=thr,
                    source="diff",
                )
            )
        return results

    def scan_path(
        self,
        target: str | Path,
        threshold: float | None = None,
        max_file_bytes: int = 256_000,
    ) -> list[FindingResult]:
        """Scan a file or directory recursively for leaked credentials."""
        thr = self.threshold if threshold is None else float(threshold)
        p = Path(target)
        files = [p] if p.is_file() else [f for f in p.rglob("*") if f.is_file()]
        results: list[FindingResult] = []
        for f in files:
            if any(part in {".git", "node_modules", ".venv", "__pycache__", "dist", "build"} for part in f.parts):
                continue
            if f.suffix.lower() in DEFAULT_SKIP_EXTS:
                continue
            try:
                if f.stat().st_size > max_file_bytes or f.stat().st_size == 0:
                    continue
                text = f.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            tr = self.triage(text, threshold=thr)
            if tr.is_secret:
                results.append(
                    FindingResult(
                        file=str(f),
                        line=1,
                        rule_id="solstrel-file-secret",
                        snippet=_redact_preview(text),
                        label=tr.label,
                        is_secret=True,
                        probability=tr.probability,
                        threshold=thr,
                        source="file",
                    )
                )
        return results


def _read_file_context(path: Path, line_no: int, radius: int = 4) -> str | None:
    if not path.is_file():
        return None
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None
    lo = max(0, line_no - 1 - radius)
    hi = min(len(lines), line_no + radius)
    return "\n".join(lines[lo:hi])


def _redact_preview(text: str, max_len: int = 120) -> str:
    """Shorten and partially mask high-entropy tokens so CI logs never echo raw secrets."""
    one_line = " ".join(text.strip().split())
    masked = re.sub(
        r"([A-Za-z0-9_\-]{6})[A-Za-z0-9_\-/+=]{14,}([A-Za-z0-9_\-]{4})",
        r"\1***REDACTED***\2",
        one_line,
    )
    return masked[:max_len] + ("..." if len(masked) > max_len else "")


def parse_unified_diff_hunks(diff_text: str) -> list[tuple[str, int, str]]:
    """Extract (file_path, new_start_line, hunk_snippet) for every hunk with added lines."""
    hunks: list[tuple[str, int, str]] = []
    cur_file = "<diff>"
    cur_line = 1
    buf: list[str] = []
    has_add = False

    def flush() -> None:
        nonlocal buf, has_add
        if buf and has_add:
            hunks.append((cur_file, cur_line, "\n".join(buf)))
        buf = []
        has_add = False

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            flush()
            cur_file = line[6:].strip()
        elif line.startswith("+++ "):
            flush()
            cur_file = line[4:].strip()
        elif line.startswith("@@ "):
            flush()
            m = re.search(r"\+(\d+)", line)
            cur_line = int(m.group(1)) if m else 1
            buf.append(line)
        elif line.startswith("+") and not line.startswith("+++"):
            has_add = True
            buf.append(line)
        elif line.startswith("-") and not line.startswith("---"):
            buf.append(line)
        elif line.startswith(" "):
            buf.append(line)
    flush()
    return hunks
