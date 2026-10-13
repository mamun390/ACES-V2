# ACES-V2

**A Formally Verified, Downgrade-Resistant, Context-Adaptive Security Protocol for Multi-Robot Swarms Using Ascon-AEAD128**

Research project targeting *PLOS ONE*. ACES-V2 adapts link security per message (three levels) using battery state, message priority and observed threat. It is built only on standardised primitives: X25519/EDHOC (RFC 9528) and Ascon-AEAD128 (NIST SP 800-232).

**Status:** data collection complete; protocol, EDHOC and formal verification complete (190 tests; ProVerif: all properties proved; BAN derivation); simulation complete: 4,680 runs (S1-S9), results in results/RESULTS.md

## Proposal

[`Plos_One_Proposal.md`](Plos_One_Proposal.md) (PDF: `Plos_One_Proposal.pdf`): the research proposal.

## Repository layout

```
data/            calibration tables, data README, download + processing scripts
  calibration/   calibration_parameters.csv (every simulation value with its source)
  scripts/       download_data.py, build_calibration_tables.py
protocol/        ACES-V2 reference implementation (Ascon-AEAD128, EDHOC method 3, KDF, framing, replay, policy, controller, threat, governor, session)
tests/           test suite incl. official Ascon KATs, RFC 7748 vectors, RFC 9529 EDHOC trace and lakers interop
verification/    ProVerif models (handshake.pv, record.pv), results, controller exhaustive check
simulation/      discrete-event swarm simulator               (planned)
                 protocol profiles: ACES-V2, baselines B1-B4, ablations A1-A4 (simulation/protocols.py)
results/         raw run data (CSV), statistics, figures, RESULTS.md
paper/           manuscript                                    (planned)
```

## Running the tests

```bash
pip install -r requirements.txt
python -m pytest
```

## Running the experiments

```bash
python -m simulation.experiments --list          # scenarios S1, S2, S4, S5, S7, S8, S9
python -m simulation.experiments S1 S2 S4 S5 S7 S8 S9   # resumable; 8 workers by default
python -m simulation.progress                     # progress bar and time left
python results/node_capture.py                    # S6 node capture (analytical)
python results/energy_ground.py                   # S8 ground-robot energy
python results/sensitivity.py                     # S9 sensitivity
python results/analyze.py                         # statistics, figures, RESULTS.md (run last)
```

## Formal verification

```bash
python verification/run_proverif.py --proverif /path/to/proverif   # ProVerif 2.05
python verification/controller_invariant_check.py
```

Results: [`verification/RESULTS.md`](verification/RESULTS.md), [`verification/CONTROLLER_RESULTS.md`](verification/CONTROLLER_RESULTS.md), BAN-logic derivation: [`verification/ban_derivation.md`](verification/ban_derivation.md).

## Reproducing the data

Raw datasets, datasheets and papers are not stored in this repository (size and third-party copyright). Fetch them from their original sources and rebuild the tables:

```bash
pip install -r requirements.txt
python data/scripts/download_data.py
python data/scripts/build_calibration_tables.py
```

Some items need a manual download (login or blocked automated access); see [`data/README.md`](data/README.md).

## Data sources

MAVLink message definitions; public PX4 flight logs (logs.px4.io, CC-BY); DJI Matrice 100 in-flight energy dataset (Rodrigues et al. 2021, CC BY 4.0); TI CC2420/CC2520 and Espressif ESP32 datasheets; Oryx Embedded STM32 crypto benchmarks; NIST SP 800-232 and IETF RFCs. Full list with licences: [`data/README.md`](data/README.md).

## Licence

Code: MIT (see `LICENSE`). Documents and derived data: CC BY 4.0. Third-party datasets keep their original licences.
