# ACES-V2

**A Formally Verified, Downgrade-Resistant, Energy-Adaptive Security Protocol for Multi-Robot Swarms Using Ascon-AEAD128**

Research project targeting *PLOS ONE*. ACES-V2 adapts link security per message (three levels) using battery state, message priority and observed threat. It is built only on standardised primitives: X25519/EDHOC (RFC 9528) and Ascon-AEAD128 (NIST SP 800-232).

**Status:** planning and data collection complete; implementation in progress.

## Documents

| File | Content |
|---|---|
| [`Plos_One_Proposal.md`](Plos_One_Proposal.md) / `.pdf` | **Current final working proposal** |
| [`ACES-V2_Scope_Review.pdf`](ACES-V2_Scope_Review.pdf) | Review of the earlier background work |
| `final_proposal.md`, `literature_review.md`, `research_foundation.md`, `work_plan.md` | Earlier working documents |
| `research_proposal_ideas.md` | Archived: original idea comparison |

## Repository layout

```
data/            calibration tables, data README, download + processing scripts
  calibration/   calibration_parameters.csv (every simulation value with its source)
  scripts/       download_data.py, build_calibration_tables.py
protocol/        ACES-V2 reference implementation            (in progress)
verification/    ProVerif models and controller safety check  (planned)
simulation/      discrete-event swarm simulator               (planned)
comparison/      baselines B1-B4 and ablations                (planned)
results/         raw results, statistics, figures             (planned)
paper/           manuscript                                    (planned)
```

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
