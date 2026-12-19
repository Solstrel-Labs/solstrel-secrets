"""Command-line interface for solstrel-secrets (GitHub Actions, Gitleaks triage, PR diff scan)."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from solstrel_secrets.triage import FindingResult, SecretsTriage


def findings_to_sarif(findings: list[FindingResult], tier: str) -> dict[str, Any]:
    """Build a GitHub Code Scanning compatible SARIF 2.1.0 document (real secrets only)."""
    real_findings = [f for f in findings if f.is_secret]
    results = []
    for f in real_findings:
        results.append({
            "ruleId": f.rule_id,
            "level": "error",
            "message": {
                "text": (
                    f"Potential hardcoded secret detected by Solstrel Secrets Triage "
                    f"(tier={tier}, confidence={f.probability:.2%}). Snippet: {f.snippet}"
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file.replace("\\", "/")},
                    "region": {"startLine": max(1, int(f.line))},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Solstrel Secrets Triage",
                    "informationUri": "https://github.com/Solstrel-Labs/solstrel-secrets",
                    "version": "1.0.0",
                    "rules": [{
                        "id": "solstrel-diff-secret",
                        "name": "HardcodedSecretLeak",
                        "shortDescription": {"text": "Hardcoded credential or secret detected"},
                        "defaultConfiguration": {"level": "error"},
                    }],
                }
            },
            "results": results,
        }],
    }


def _emit_outputs(
    findings: list[FindingResult],
    tier: str,
    json_out: str | None,
    sarif_out: str | None,
    gh_annotations: bool,
    fail_on_secret: bool,
) -> int:
    real = [f for f in findings if f.is_secret]
    fps = [f for f in findings if not f.is_secret]

    if json_out:
        Path(json_out).write_text(
            json.dumps(
                {
                    "summary": {
                        "total_evaluated": len(findings),
                        "real_secrets": len(real),
                        "false_positives_filtered": len(fps),
                        "tier": tier,
                    },
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    if sarif_out:
        Path(sarif_out).write_text(
            json.dumps(findings_to_sarif(findings, tier), indent=2),
            encoding="utf-8",
        )

    if gh_annotations:
        for f in real:
            msg = f"Hardcoded secret detected (p={f.probability:.2%}, rule={f.rule_id}): {f.snippet}"
            print(f"::error file={f.file.replace(chr(92), '/')},line={f.line}::{msg}")

    # Write GitHub Actions outputs & step summary when running inside GHA
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"real-secrets-count={len(real)}\n")
            fh.write(f"false-positives-filtered={len(fps)}\n")
            if sarif_out:
                fh.write(f"sarif-path={sarif_out}\n")

    gh_sum = os.environ.get("GITHUB_STEP_SUMMARY")
    if gh_sum:
        with open(gh_sum, "a", encoding="utf-8") as fh:
            fh.write("### Solstrel Secrets Triage Summary\n\n")
            fh.write(
                f"- **Model tier:** `{tier}` (CPU ONNX, zero external API calls)\n"
                f"- **Evaluated:** `{len(findings)}` | **Real secrets:** `{len(real)}` | "
                f"**False positives filtered:** `{len(fps)}`\n\n"
            )
            if real:
                fh.write("| File | Line | Confidence | Rule | Redacted Preview |\n|---|---:|---:|---|---|\n")
                for f in real[:25]:
                    fh.write(f"| `{f.file}` | {f.line} | {f.probability:.1%} | `{f.rule_id}` | `{f.snippet}` |\n")

    print(
        f"[solstrel-secrets] evaluated={len(findings)} real_secrets={len(real)} "
        f"false_positives_filtered={len(fps)} tier={tier}"
    )
    for f in real:
        print(f"  [REAL_SECRET p={f.probability:.4f}] {f.file}:{f.line} ({f.rule_id}) -> {f.snippet}")

    if fail_on_secret and real:
        return 1
    return 0


def _add_common_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--tier", choices=["nano", "small", "pro"], default="small", help="Model tier (default: small, 35 MB)")
    p.add_argument("--model-dir", default=None, help="Optional local directory containing model_quantized.onnx & tokenizer.json")
    p.add_argument("--threshold", type=float, default=None, help="Decision threshold (default: 0.75)")
    p.add_argument("--json", dest="json_out", default=None, help="Write JSON triage report to path")
    p.add_argument("--sarif", dest="sarif_out", default=None, help="Write GitHub SARIF 2.1.0 report to path")
    p.add_argument("--github-annotations", action="store_true", help="Emit ::error GitHub Actions PR annotations")
    p.add_argument("--fail-on-secret", action="store_true", help="Exit with code 1 if any real secret is found")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="solstrel-secrets",
        description="Zero-PyTorch CPU ONNX secret-leak triage for CI/CD, Gitleaks reports, and git diffs.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="Score a single snippet or stdin text")
    p_check.add_argument("text", nargs="?", default=None, help="Snippet to score (or pipe via stdin)")
    _add_common_args(p_check)

    p_triage = sub.add_parser("triage", help="Filter false positives from a Gitleaks JSON report")
    p_triage.add_argument("--gitleaks", required=True, help="Path to gitleaks JSON report")
    p_triage.add_argument("--repo-root", default=".", help="Repository root for reading surrounding lines")
    p_triage.add_argument("--context-lines", type=int, default=4, help="Lines of context around each finding")
    _add_common_args(p_triage)

    p_scan = sub.add_parser("scan", help="Scan a git diff range, unified diff file, or directory")
    grp = p_scan.add_mutually_exclusive_group(required=True)
    grp.add_argument("--diff", dest="diff_ref", help="Git diff range, e.g. origin/main...HEAD")
    grp.add_argument("--diff-file", help="Path to a unified .diff / .patch file")
    grp.add_argument("--path", dest="scan_path", help="File or directory to scan")
    _add_common_args(p_scan)

    args = parser.parse_args(argv)
    engine = SecretsTriage(tier=args.tier, model_dir=args.model_dir, threshold=args.threshold)

    if args.cmd == "check":
        text = args.text if args.text is not None else sys.stdin.read()
        res = engine.triage(text)
        print(json.dumps(res.to_dict(), indent=2))
        sys.exit(1 if (args.fail_on_secret and res.is_secret) else 0)

    if args.cmd == "triage":
        findings = engine.triage_gitleaks(
            args.gitleaks, repo_root=args.repo_root, context_lines=args.context_lines
        )
        sys.exit(
            _emit_outputs(
                findings, args.tier, args.json_out, args.sarif_out,
                args.github_annotations, args.fail_on_secret,
            )
        )

    if args.cmd == "scan":
        if args.diff_ref:
            diff_text = subprocess.check_output(
                ["git", "diff", "--unified=4", args.diff_ref],
                text=True,
                errors="ignore",
            )
            findings = engine.scan_diff(diff_text)
        elif args.diff_file:
            diff_text = Path(args.diff_file).read_text(encoding="utf-8", errors="ignore")
            findings = engine.scan_diff(diff_text)
        else:
            findings = engine.scan_path(args.scan_path)
        sys.exit(
            _emit_outputs(
                findings, args.tier, args.json_out, args.sarif_out,
                args.github_annotations, args.fail_on_secret,
            )
        )


if __name__ == "__main__":
    main()
