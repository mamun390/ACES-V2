# ACES-V2

**A downgrade-resistant, context-adaptive link-security protocol for multi-robot swarms using EDHOC and Ascon-AEAD128**

Research project for a *PLOS ONE* submission. ACES-V2 protects each message at one of three levels (tag length, header size and key freshness), chosen from battery state, message priority and observed threat. Critical traffic is never sent or accepted below Level 3. It uses only standardised primitives: X25519/EDHOC (RFC 9528) and Ascon-AEAD128 / Ascon-CXOF128 (NIST SP 800-232).

**Status:** the proposal and all preliminary work are complete. The manuscript is not yet written. See [`Plos_One_Proposal.md`](Plos_One_Proposal.md) (PDF alongside).

| Topic | Where |
|---|---|
| Security specification, with implementation status per rule | [`docs/SECURITY_SPEC.md`](docs/SECURITY_SPEC.md) |
| Every claim mapped to its evidence (and to what is *not* shown) | [`docs/CLAIMS.md`](docs/CLAIMS.md) |
| Baselines: overhead, assumptions, Q-learning details, limits | [`docs/BASELINES.md`](docs/BASELINES.md) |
| Scenarios, run counts, how S3 and S6 were done | [`docs/EXPERIMENTS.md`](docs/EXPERIMENTS.md) |
| Formal verification results and their limits | [`verification/RESULTS.md`](verification/RESULTS.md), [`verification/SCOPE.md`](verification/SCOPE.md), [`verification/ban_derivation.md`](verification/ban_derivation.md) |
| Simulation results | [`results/RESULTS.md`](results/RESULTS.md) |
| Reproducibility report | [`repro/REPORT.md`](repro/REPORT.md) |

## Repository layout

```
protocol/       reference implementation: Ascon (trimmed reference code), EDHOC method 3, CBOR,
                KDF, framing, replay window, policy, controller, threat estimator, governor, session
tests/          tests incl. official Ascon KATs, RFC 7748 vectors, RFC 9529 trace, lakers interop
verification/   ProVerif models (handshake.pv, record.pv), runner, results, scope, BAN derivation,
                exhaustive controller check
simulation/     discrete-event swarm simulator (802.15.4 PHY, CSMA/CA, mobility, MAVLink traffic,
                attacks), protocol profiles (ACES-V2, B1-B4, B4F, ablations), experiment grid
data/           calibration tables with sources; scripts that re-download the raw data
results/        data/ (one CSV per scenario), summary/, figures/, analysis scripts, RESULTS.md
docs/           specification, claims, baselines, experiments
repro/          one-command reproduction script, report and logs
```

## Reproducing

```bash
pip install -r requirements-lock.txt                    # exact versions behind the committed results
python -m pytest                                        # tests
python repro/reproduce.py --proverif /path/to/proverif  # tests, ProVerif, S3, spot re-runs, analysis
```

With other package versions (`requirements.txt`), all numbers and significance decisions are reproduced, but figures may differ byte-wise and some very small p-values differ (scipy's Wilcoxon test on tied data depends on the numpy version).

Full experiment grid (5,220 simulation runs; about 4 hours on 8 cores, resumable):

```bash
python -m simulation.experiments --list
python -m simulation.experiments S1 S2 S4 S5 S7 S8 S9 S10 S11
python -m simulation.progress
python results/downgrade_attack.py      # S3 attack test on the implementation
python results/node_capture.py          # S6 node capture (analytical)
python results/energy_ground.py         # S8 ground-robot energy
python results/sensitivity.py           # S9 sensitivity
python results/governor_fairness.py     # S10 governor, S11 Q-learning fairness
python results/analyze.py               # statistics, figures, RESULTS.md (run last)
```

ProVerif 2.05 is available from https://bblanche.gitlabpages.inria.fr/proverif/.

Raw datasets, datasheets and papers are not stored here (size and third-party copyright). `python data/scripts/download_data.py` fetches them from their sources; see [`data/README.md`](data/README.md).

## Licence

Code: MIT (`LICENSE`). Documents and derived data: CC BY 4.0. Third-party datasets keep their original licences.
