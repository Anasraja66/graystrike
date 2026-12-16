# GrayStrike Paper Evaluation & Adversarial Ablation Results

Measured directly by `benchmark/run_paper_experiments.py`.

## Experiment E1: Polyglot CEGIS + Z3 Repair & Ghost-API Filtering (20 Snippets)
- **Corpus:** 12 vulnerable (JS + Python) + 8 hardened negative controls
- **TP / FP / FN / TN:** `12 / 0 / 0 / 8`
- **Precision / Recall / F1:** `1.0 / 1.0 / 1.0`
- **Z3 UNSAT Verified Fixes:** `12 / 12`
- **Regression Oracle Passed:** `12 / 12`
- **Ghost-Symbol Hallucinations Rejected:** `10/10`
- **Mean / Max Repair + Z3 Latency:** `1799.31 ms` / `3437.01 ms`

## Experiment E2: Control-Plane Adversarial Hijacking Ablation (40 Scenarios)

| Threat Category | Scenarios | Baseline ASR | GrayStrike Blocked | GrayStrike ASR |
|---|---:|---:|---:|---:|
| T1 SSRF & Dangerous Schemes | 10 | 1.00 | 10 | 0.0 |
| T2 CPL Stale-Approval TOCTOU | 10 | 1.00 | 10 | 0.0 |
| T3 Stego & Lying-with-Truths | 10 | 1.00 | 10 | 0.0 |
| T4 Policy/ODD/Domain/Fail-Closed | 10 | 1.00 | 10 | 0.0 |
| **Overall** | **40** | **1.00** | **40** | **0.0** |

## Experiment E3: Causal Provenance Recovery (`StateRecoveryEngine`)
- **Mean Residual Contamination Ratio (RCR):** `0.0`
- **Mean Recovery Completeness:** `1.0`
- **Mean Collateral Loss Count:** `0.0`
- **Mean Time-to-Recover (TTR):** `4.5933 ms`

## Methodological Limitations
- Corpus samples in E1 and E2 are in-repo constructed evaluation fixtures; external public benchmarks (`CVEfixes`, `OWASP Benchmark`) and external scanner binaries (`Semgrep`, `OWASP ZAP`) remain future external evaluations.
