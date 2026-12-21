# Solstrel Secrets Triage (`solstrel-secrets`)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/solstrel-secrets?color=green)](https://pypi.org/project/solstrel-secrets/)
[![Hugging Face](https://img.shields.io/badge/Hugging%20Face-Solstrel--Labs-yellow)](https://huggingface.co/Solstrel-Labs/solstrel-secrets-triage-small)
[![Browser Demo](https://img.shields.io/badge/Live%20Demo-HF%20Space-indigo)](https://huggingface.co/spaces/Solstrel-Labs/solstrel-secrets-triage-demo)
[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Solstrel-Labs/solstrel-secrets/blob/main/notebooks/try_on_my_data.ipynb)

**Filter Gitleaks false positives locally on CPU — or add a 10 ms secret-leak gate to every pull request in 5 lines of YAML.**

`solstrel-secrets` runs a compact (`11–84 MB`) quantized ONNX neural classifier locally on standard CPU runners (zero PyTorch, no GPU, zero outbound API calls) to distinguish **real leaked credentials** (including unprefixed/custom internal keys) from high-entropy false positives: Sentry public DSNs, Firebase web configs, Cloudflare Turnstile sitekeys, lockfile SRI hashes, git SHAs, ULIDs, masked logs, and test fixtures.

> **Try it on your own snippets before installing:**
> - **Interactive Browser Demo:** https://huggingface.co/spaces/Solstrel-Labs/solstrel-secrets-triage-demo
> - **1-Click CPU Colab Notebook ("Try on My Data"):** https://colab.research.google.com/github/Solstrel-Labs/solstrel-secrets/blob/main/notebooks/try_on_my_data.ipynb

---

## Quickstart: GitHub Actions (5 Lines)

### Option A — Triage Existing Gitleaks Alerts
```yaml
- name: Run Gitleaks
  continue-on-error: true
  run: gitleaks detect --source . --report-format json --report-path gitleaks-report.json --no-git

- name: Filter False Positives & Annotate PR
  uses: Solstrel-Labs/solstrel-secrets@v1
  with:
    mode: gitleaks
    gitleaks-report: gitleaks-report.json
    tier: small        # nano (11 MB) | small (35 MB, recommended) | pro (84 MB)
    threshold: "0.75"
    fail-on-secret: "true"
```

### Option B — Direct PR Diff Scan
```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0

- uses: Solstrel-Labs/solstrel-secrets@v1
  with:
    mode: diff
    tier: small
    threshold: "0.75"
    fail-on-secret: "true"
```

Both modes automatically emit:
- **Inline GitHub PR annotations** (`::error file=...,line=...::`) with redacted previews (`sk_liv***REDACTED***M7pN`) so CI logs never echo raw keys
- **GitHub Code Scanning SARIF 2.1.0** (`solstrel-secrets.sarif`)
- **GitHub Actions Step Summary** table and outputs (`real-secrets-count`, `false-positives-filtered`, `sarif-path`)

---

## Quickstart: CLI & Python SDK (Zero PyTorch)

```bash
pip install solstrel-secrets
```

```bash
# Score a single snippet
solstrel-secrets check "AWS_SECRET_ACCESS_KEY=9xK2mP7vQ4nL8wR1tY6zB3cF5hJ0dS8uA2eG4kM7"

# Scan your current branch diff against main
solstrel-secrets scan --diff origin/main...HEAD --fail-on-secret

# Triage a Gitleaks JSON report and export SARIF
solstrel-secrets triage --gitleaks gitleaks-report.json --sarif triaged.sarif --fail-on-secret
```

```python
from solstrel_secrets import SecretsTriage

engine = SecretsTriage(tier="small")  # 35 MB QUInt8 ONNX, ~10.5 ms/snippet on CPU
res = engine.triage("INTERNAL_API_TOKEN = 'tok_prod_9xK2mP7vQ4nL8wR1tY6zB3cF5hJ0dS8u'")
print(res.label, res.probability)  # REAL_SECRET 0.9999
```

---

## Model Tiers (Apache-2.0, 100% Local CPU ONNX)

| Tier | Hugging Face Repo | ONNX Size (QUInt8) | CPU p50 Latency | Best For |
|---|---|---:|---:|---|
| **`nano`** | [`Solstrel-Labs/solstrel-secrets-triage-nano`](https://huggingface.co/Solstrel-Labs/solstrel-secrets-triage-nano) | **11.05 MB** | **~3.8 ms** | Pre-commit hooks & edge runners |
| **`small`** *(recommended)* | [`Solstrel-Labs/solstrel-secrets-triage-small`](https://huggingface.co/Solstrel-Labs/solstrel-secrets-triage-small) | **34.98 MB** | **~10.5 ms** | Default GitHub Actions CI & Gitleaks triage |
| **`pro`** | [`Solstrel-Labs/solstrel-secrets-triage-pro`](https://huggingface.co/Solstrel-Labs/solstrel-secrets-triage-pro) | **84.18 MB** | **~19.6 ms** | Maximum capacity for complex enterprise monorepos |

## Verified Held-Out Benchmarks (`small`, `34.98 MB` QUInt8 ONNX, 100% Raw Neural)

| Benchmark (Strictly Held-Out / OOD) | ROC AUC | F1 | Recall | False Positive Rate |
|---|---:|---:|---:|---:|
| **Multi-Axis CI/CD Stress Test (`N=46`, `@0.75`)** | **1.0000** | **1.0000** | **100.0%** | **0.0%** |
| **Unseen Adversarial Diffs (`N=187`, `@0.75`)** | **1.0000** | **0.9955** | **99.1%** | **0.0%** |
| **Blind Adversarial Suite (`N=61`)** | **1.0000** | **0.9880** | **100.0%** | **5.0%** |
| **Tamarillo Phi-4 OOD MCP Tool Calls (`N=467`)** | **0.9983** | **0.9787** | **96.99%** | **0.66%** |
| **Source Code Held-Out (`N=240`)** | **0.9884** | **0.9669** | **97.5%** | **4.17%** |

*All tiers also ship authentic FP16 `model.safetensors` + vanilla Hugging Face `AutoModelForSequenceClassification` configs if you prefer running in `transformers.pipeline`.*

## Where It Fits (and Where It Doesn't)
- **Great fit:** Filtering Gitleaks / TruffleHog alert fatigue in CI, catching unprefixed custom tokens in PR diffs, air-gapped or privacy-sensitive repos where code diffs cannot leave your runner, and pre-commit hooks (`nano`).
- **Not a replacement for:** Live credential verification against provider APIs (e.g., checking whether an AWS key is still active — TruffleHog's `--verify` does that) or binary/blob scanning. Pair `solstrel-secrets` with your existing regex scanner or run it on PR diffs as a fast second opinion.

## Privacy & Compliance
- **Zero Egress:** Once the ONNX weights are cached (or pre-baked into your runner image via `--model-dir`), inference runs 100% offline with zero network calls.
- **Zero Log Leakage:** CLI summaries, SARIF messages, and PR annotations automatically mask high-entropy tokens (`sk_liv***REDACTED***M7pN`).
- **License & Enterprise Compliance Bundle:** Apache-2.0 (code and weights). Every model repository includes `LICENSE_CHAIN.json`, `bom.cdx.json` (CycloneDX ML-BOM), `ARB_PACKET.md`, `TRAINING_DATA_SUMMARY.md`, `calibration.json`, and `SHA256SUMS`.
