# Solstrel Secrets Triage (`solstrel-secrets`)

**Stop drowning in Gitleaks false positives — or add a 10 ms CPU secret gate to every pull request in 5 lines of YAML.**

`solstrel-secrets` runs a compact (`11–84 MB`) quantized ONNX neural classifier locally on CPU (no PyTorch, no GPU, no outbound API calls) to distinguish **real leaked credentials** from high-entropy false positives (Sentry DSNs, Firebase web configs, Cloudflare Turnstile sitekeys, lockfile SRI hashes, git SHAs, ULIDs, masked logs, and test fixtures).

## Quickstart: GitHub Actions (5 Lines)

### Option A — Direct PR Diff Scan
```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0

- uses: Solstrel-Labs/solstrel-secrets@v1
  with:
    mode: diff
    tier: small        # nano (11 MB) | small (35 MB, recommended) | pro (84 MB)
    threshold: "0.75"
    fail-on-secret: "true"
```

### Option B — Triage Existing Gitleaks Alerts
```yaml
- name: Run Gitleaks
  continue-on-error: true
  run: gitleaks detect --source . --report-format json --report-path gitleaks-report.json --no-git

- name: Filter False Positives & Annotate PR
  uses: Solstrel-Labs/solstrel-secrets@v1
  with:
    mode: gitleaks
    gitleaks-report: gitleaks-report.json
    tier: small
    threshold: "0.75"
    fail-on-secret: "true"
```

Both modes automatically emit:
- **Inline GitHub PR annotations** (`::error file=...,line=...::`) with redacted previews so CI logs never echo raw keys
- **GitHub Code Scanning SARIF 2.1.0** (`solstrel-secrets.sarif`)
- **GitHub Actions Step Summary** table and outputs (`real-secrets-count`, `false-positives-filtered`, `sarif-path`)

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

engine = SecretsTriage(tier="small")  # 35 MB QUInt8 ONNX, ~10-15 ms/snippet on CPU
res = engine.triage("INTERNAL_API_TOKEN = 'tok_prod_9xK2mP7vQ4nL8wR1tY6zB3cF5hJ0dS8u'")
print(res.label, res.probability)  # REAL_SECRET 0.9999
```

## Model Tiers (Apache-2.0, 100% Local CPU ONNX)

| Tier | Hugging Face Repo | ONNX Size (QUInt8) | CPU p50 Latency | Best For |
|---|---|---:|---:|---|
| **`nano`** | `Solstrel-Labs/solstrel-secrets-triage-nano` | **11.05 MB** | **~3.8 ms** | Ultra-fast pre-commit hooks & edge runners |
| **`small`** *(recommended)* | `Solstrel-Labs/solstrel-secrets-triage-small` | **34.98 MB** | **~10.5 ms** | Default GitHub Actions CI & Gitleaks triage |
| **`pro`** | `Solstrel-Labs/solstrel-secrets-triage-pro` | **84.18 MB** | **~19.6 ms** | Maximum capacity for complex enterprise monorepos |

## Privacy & Compliance
- **Zero Egress:** Once the ONNX weights are cached (or pre-baked into your runner image via `--model-dir`), inference runs 100% offline with zero network calls.
- **Zero Log Leakage:** CLI summaries, SARIF messages, and PR annotations automatically mask high-entropy tokens (`sk_liv***REDACTED***M7pN`).
- **License:** Apache-2.0 (code and model weights). Full Enterprise Compliance Bundle (`LICENSE_CHAIN.json`, `bom.cdx.json`, `ARB_PACKET.md`, `TRAINING_DATA_SUMMARY.md`, `calibration.json`, `SHA256SUMS`) is included in every model repository.
