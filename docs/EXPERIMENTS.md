# Experiments: scenarios, run counts and methods

The grid is defined in `simulation/experiments.py` (`SCENARIOS`). Every simulation run appends one row to `results/data/<scenario>.csv`. The counts below match those files (`python -m simulation.experiments --list`, and the spot-check in `repro/`).

## 1. Network simulations (discrete-event simulator, `simulation/`)

Common settings:
- **Run length:** 60 s simulated after 10 s warm-up.
- **Traffic:** MAVLink at PX4-derived rates: position 10 Hz (coordination), heartbeat 1 Hz, SYS_STATUS 1 Hz, BATTERY_STATUS 0.5 Hz (routine), COMMAND_LONG Poisson 1/min (critical, unicast).
- **Radio and MAC:** IEEE 802.15.4 at 250 kbit/s, CC2420 parameters, unslotted CSMA/CA.
- **Channel:** log-distance path loss (exponent 2.4) with 4 dB shadowing.
- **Density:** about 6 neighbours on average.
- **Mobility:** random waypoint at 2–8 m/s unless stated.
- **Battery:** 100 % → 40 % over the run unless stated.

| ID | Purpose | Protocols | Settings | Seeds | Runs |
|---|---|---|---|---|---|
| S1 | Normal mission, swarm size | ACES-V2, B1–B4, A1–A4 (9) | N = 10, 25, 50, 100 | 50 | 1,800 |
| S2 | Lossy channel | ACES-V2, B1–B4 (5) | added Gilbert-Elliott loss 0, 10, 20, 30, 40 % (N = 25) | 30 | 750 |
| S4 | Denial of sleep | ACES-V2, B1–B4, A1, A3 (7) | 2 attackers, 0 / 20 / 50 / 100 forged frames/s each (N = 25) | 30 | 840 |
| S5 | Jamming | ACES-V2, B1, B3 (3) | noise rise 0 / 10 / 20 dB in a 300 m disk (N = 25) | 30 | 270 |
| S7 | Mobility | ACES-V2, B1, B3 (3) | static, RWP 2–8 m/s, RWP 8–15 m/s, flocking 4–8 m/s (N = 25) | 30 | 360 |
| S8 | Ground robots, energy | ACES-V2, B1–B4 (5) | RWP 0.5–2 m/s, N = 25 and 50 | 30 | 300 |
| S9 | Sensitivity | ACES-V2, B1, B3 (3) | path-loss exponent 2 / 3; position rate 5 / 20 Hz; 4 / 10 neighbours (N = 25) | 20 | 360 |
| S10 | Governor and low-battery rule | ACES-V2 with ρ = 0.5, 1, 2, 4, 10 %; A3 (6) | 2 attackers × 100 frames/s; battery 100 → 40 % or 30 → 5 % (N = 25) | 30 | 360 |
| S11 | Q-learning fairness | ACES-V2, B4, B4F (3) | normal; 2 attackers × 50 frames/s (N = 25) | 30 | 180 |
| | | | | **Total** | **5,220** |

S1–S9 (4,680 runs) were the original grid. S10 and S11 (540 runs) were added in response to review.

**What the simulator does and does not model.**
- **Modelled:** per-frame security overhead, EDHOC handshakes as real frames with X25519 CPU time, AEAD CPU time, collisions and SINR, burst loss, mobility-driven neighbour churn, forged-frame injection (receive time, AEAD time, threat evidence) and jamming (noise rise).
- **Not modelled:** group-key distribution, revocation messages, Ed25519 broadcasts, handshake flooding (the handshake rate limit is not exercised), radio duty cycling, return-to-launch behaviour, and node reboots.
- **Broadcasts:** sent as single frames that charge the same per-frame overhead as unicast.

## 2. S3: downgrade and forgery attacks on the implementation (not a network simulation)

`results/downgrade_attack.py` attacks real `protocol.session.Session` objects.

**Attacker:** controls the channel and knows the sender's Level-1 key.

**Attacks (500 attempts each):**
- rewriting a captured Level-3 critical frame into Level-1 or Level-2 format;
- rewriting a Level-2 coordination frame into Level-1 format;
- forging critical commands at Level 1 or Level 3 with the leaked Level-1 key;
- replaying accepted critical frames;
- blind Level-1 tags (no key).

**Receivers:**
- ACES-V2;
- ACES-V2 with the receiver policy disabled;
- a constructed variant with one key for all levels and no level in the associated data;
- a variant with both defences removed.

**Output:** `results/summary/S3_downgrade.csv`. It is deterministic (fixed RNG seed) and part of `repro/`.

The simulator itself reports only one downgrade-related metric: how many messages each *sender* transmits below MinLevel (`below_min_level_sent`, `share_L*_cls3`).

## 3. S6: node capture (analytical, from simulated reception rates)

`results/node_capture.py` computes how much recorded traffic a captured robot's keys open:
- **Capture time** is uniform over the mission.
- **Backward window** is the age of the current key epoch per level (ACES-V2 / B3 / B4) or the whole session (B1 / B2, no re-keying).
- **Forward window** is 5 s until revocation.
- **Reception rates** and per-class level shares come from S1 (25 robots).

**Missions:** 25-minute drone flight and 12-hour ground-robot shift (analytical mission lengths, not simulated). No network simulation of capture or revocation is performed.

## 4. Statistics

- **Means** with 95 % t-confidence intervals over seeds.
- **Paired Wilcoxon signed-rank tests** for ACES-V2 versus each other protocol on the same seeds (the same seed gives the same initial positions and traffic phases), Holm-corrected per scenario and metric. S9 is Holm-corrected per metric (14 comparisons each): every airtime difference stays significant (largest corrected p = 2.7 × 10⁻⁵), and several delivery differences do not.
- **No pre-registration:** effect-size thresholds were not fixed before the runs, so results are reported as effect sizes, not as pass/fail against thresholds.
