# Reproducibility report

Run in a fresh clone of the repository, in a new virtual environment installed from `requirements-lock.txt`, with ProVerif 2.05. Step 5 re-executed 3 randomly chosen runs per scenario (27 runs) and compared every metric with the committed CSV rows.

- Commit: `1d4df59`
- Python 3.11.9 on Windows-10-10.0.26300-SP0
- Packages: numpy 1.26.4, pandas 3.0.5, scipy 1.17.1, matplotlib 3.11.1, cryptography 50.0.0, lakers-python 0.6.2, pyulog 1.2.4, pytest 9.1.1
- Date: 2026-10-27 11:44

| Step | Result | Time | Log |
|---|---|---|---|
| 1. Test suite | PASS 191 passed in 41.95s | 43 s | `repro/logs/01_pytest.log` |
| 2. Controller exhaustive check | PASS  | 1 s | `repro/logs/02_controller.log` |
| 3. ProVerif models and ablations | PASS (all outcomes as expected) | 8 s | `repro/logs/03_proverif.log` |
| 4. S3 attack harness | PASS (identical to committed) | 9 s | `repro/logs/04_s3_attacks.log` |
| 5. Experiment spot-check | PASS (27/27 runs identical) | 173 s | `repro/logs/05_spot_check.log` |
| 6a. Analysis numbers | PASS (all values and significance decisions identical) | 42 s | `repro/logs/06_numeric_check.log` |
| 6b. Figures and RESULTS.md byte-identical | PASS (digest 4dfdfe21dd1dad61) | 0 s | `repro/logs/06_analyze.py.log` |

**Overall: PASS**
