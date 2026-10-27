# ACES-V2: A Downgrade-Resistant, Context-Adaptive Link-Security Protocol for Multi-Robot Swarms Using EDHOC and Ascon-AEAD128

**Document type:** Research proposal, with the status of the preliminary work completed so far
**Target journal:** PLOS ONE (Computer and Information Science; Engineering and Technology)
**Version:** 27 October 2026 (revised after internal review)
**Author(s):** *[to be completed by the author: name, affiliation, e-mail]*
**Supervisor:** *[to be completed by the author: name, affiliation]*
**Project repository:** github.com/mamun390/ACES-V2 (private until submission; all paths below are relative to the repository root)

---

## Summary

Multi-robot systems such as drone swarms and warehouse fleets exchange coordination and command messages over shared radio links. Link security adds bytes to every frame and handshakes to every link. Those bytes consume airtime and add latency. Security configurations are usually fixed and ignore battery state, message importance and the current threat.

This proposal studies **ACES-V2**, an adaptive link-security protocol. Each message is protected at one of three levels. The levels differ in tag length, header size and key freshness, never in the cipher. The protocol uses only standardised primitives: X25519 key agreement through EDHOC (RFC 9528) and Ascon-AEAD128 (NIST SP 800-232). The proposed contribution is the **adaptation layer**:

- a battery-, priority- and threat-aware level controller;
- a **receiver-enforced minimum level per message type** combined with **per-level key separation**, intended to prevent downgrade of critical traffic;
- a **governor** that caps the extra bytes an attacker can trigger through escalation, at a configurable budget, and suspends escalation of non-critical traffic at low battery.

**The study is not intended to show that ACES-V2 is better than every alternative.** Preliminary results show a modest airtime advantage over a static maximum-security configuration. They also show that a standard EDHOC+OSCORE configuration with 64-bit tags uses slightly *less* airtime than ACES-V2. The proposal therefore positions ACES-V2's contribution as **verified downgrade resistance with adaptive cost**, not as the most efficient protocol.

## Status at a glance

| Work package | Status | Evidence |
|---|---|---|
| Specification | Complete | `docs/SECURITY_SPEC.md` (every rule with implementation status) |
| Reference implementation (Python) | Complete; 190+ automated tests | `protocol/`, `tests/` |
| EDHOC method 3 | Complete; byte-exact with RFC 9529 §3; interoperable with *lakers* | `protocol/edhoc.py`, `tests/test_edhoc.py` |
| Formal verification | Complete for two abstract models; limits documented | `verification/RESULTS.md`, `verification/SCOPE.md` |
| BAN-logic derivation | Complete | `verification/ban_derivation.md` |
| Controller check | Complete (exhaustive 0.01 grid) | `verification/CONTROLLER_RESULTS.md` |
| Simulator and calibration | Complete; all parameters sourced | `simulation/`, `data/calibration/calibration_parameters.csv` |
| Experiments | Complete: 5,220 simulation runs (S1–S2, S4–S5, S7–S11), S3 implementation attack test, S6 analytical capture model | `docs/EXPERIMENTS.md`, `results/RESULTS.md` |
| Claims vs evidence | Complete | `docs/CLAIMS.md` |
| Reproducibility | Script and logs | `repro/reproduce.py`, `repro/REPORT.md` |
| Literature review | **Partial**: 20+ sources verified; expansion to 40–60 planned | Section 2 |
| Manuscript | **Not started** (planned) | Section 8 |

---

## Preliminary Results

Simulation results are means over 20–50 seeds with 95 % confidence intervals. ACES-V2 is compared with each protocol on the same seeds using paired Wilcoxon tests, Holm-corrected. Full tables: `results/RESULTS.md`. Each claim is mapped to its evidence in `docs/CLAIMS.md`.

### Where ACES-V2 shows an advantage

| Comparison | Result |
|---|---|
| vs static maximum security (B3) | 3.3 % less airtime at every swarm size from 10 to 100 robots (Holm p < 10⁻¹³); 2.2–4.8 % less in every sensitivity setting (S9); small delivery gain in dense swarms (+0.8 % at 100 robots); critical-message delay not significantly different |
| vs X25519+ChaCha20 (B2) | About 11 % less airtime; higher delivery ratio |
| vs Q-learning (B4) | B4 sends about 92 % of critical commands at Level 1 (64-bit tag, oldest keys), ACES-V2 none. When the same learner is given the ACES-V2 MinLevel floor (B4F, S11), airtime (within 0.2 %) and delivery match ACES-V2. **The safety comes from the floor and the receiver policy; the ACES-V2 controller is not cheaper than a floor-constrained learner.** |
| Critical traffic | Never sent below Level 3 in any run; in the S3 implementation attack test, 0 of 3,500 relabelling, leaked-key forgery, replay and blind-forgery attempts were accepted |
| Node capture (S6, analytical) | Critical traffic readable with a captured robot's keys is limited to a ≈30 s key epoch (≈2 % of its critical traffic in a 25-min flight) versus ≈50 % for sessions without re-keying (B1, B2) |
| Attack response (S4) | Escalation grows with attack intensity (routine traffic at Level 3: 0 → 37 %) at under 1 % extra airtime. Hysteresis cuts level switching by 13–37 %. Jamming alone does not trigger escalation (S5). |

### Where ACES-V2 shows no advantage or a disadvantage

| Comparison | Result |
|---|---|
| vs EDHOC+OSCORE (B1) | **B1 uses 2.9 % less airtime** (1.5–3.8 % across S9) and has slightly higher coordination delivery. B1 carries 64-bit tags on all traffic, whereas ACES-V2 uses 128-bit tags for coordination and critical traffic. |
| vs Q-learning (B4) | **B4 uses about 9 % less airtime and about 10 % less energy per delivered message**, by leaving critical traffic at Level 1. The saving disappears once the floor is added (B4F). |
| Critical-message delay | 400–870 ms (95th percentile) for **all** protocols, dominated by waiting for an EDHOC session with a robot that has just come into range (8 X25519 operations at 36.6 ms on an 80 MHz Cortex-M4). ACES-V2 does not improve this. |
| Energy (S8, ground robots) | Active communication energy is 3.2 % lower than B3, but with an always-on radio idle listening dominates. **Battery lifetime is the same (≈132 h) for all protocols.** |
| Governor at default settings | **The default budget (ρ = 10 %) never binds**: escalating all routine and coordination traffic costs at most 6.9 % extra bytes, so at default settings ACES-V2 behaves exactly like ACES-V2 without a governor. At smaller budgets the cap works (S10; 2 attackers × 100 frames/s): routine traffic escalated to Level 3 falls from 37 % (ρ = 10 % or no governor) to 27 %, 13 %, 4 % and 0.4 % at ρ = 4, 2, 1 and 0.5 %. The airtime this saves is at most 1.3 %, because escalation is cheap. |
| Low-battery rule (S10, battery 30 → 5 %) | Below 15 % battery the rule blocked all of the ≈3,440 non-critical escalations per run that the no-governor variant granted, while critical traffic stayed at Level 3. Return-to-launch (5 %) and the handshake rate limit are not implemented or not simulated, and are not claimed. |

### Hypothesis outcomes

| Hypothesis | Outcome |
|---|---|
| H1: ACES-V2 reduces security airtime versus B3 without increasing critical delay | **Supported**, but small (−3.3 %). Not true versus B1. |
| H1b: lower communication energy for ground robots | **Partly supported**: active energy −3.2 %; no lifetime change without radio duty cycling |
| H2: no critical message accepted below Level 3 under downgrade attacks | **Supported** in the abstract ProVerif model and in the S3 implementation test (not a proof about the implementation) |
| H3: escalation cost bounded by the governor | **Supported as a configurable cap only.** The cap takes effect for ρ below about 7 % and never at the default; the airtime it saves is at most 1.3 %. The 15 % battery rule works as specified. |

No effect-size thresholds were fixed before the experiments, so the outcomes above are qualitative readings of effect sizes and corrected tests.

---

## 1. Introduction

### 1.1 Motivation

Robot swarms operate under four constraints at once:

1. **Shared radio airtime.** On a 250 kbit/s IEEE 802.15.4 link every byte occupies 32 µs of channel time. Real PX4 telemetry links carry 16–40 MAVLink messages per second per vehicle. Security overhead competes directly with useful traffic.
2. **Latency.** Coordination and collision-avoidance messages must arrive within tens of milliseconds (design budget 15–30 ms). X25519 takes about 37 ms on an 80 MHz Cortex-M4, so handshakes cannot be on the critical path.
3. **Hostile radio environment.** Links are exposed to eavesdropping, injection, replay, impersonation, jamming and denial-of-sleep attacks.
4. **Energy, where it matters.** For multirotor drones, communication energy is negligible next to propulsion: 400–650 W measured in real flight data, against about 1.7 µJ per transmitted byte on a CC2420-class radio. Energy claims are therefore limited to small ground robots and the communication subsystem.

### 1.2 Research question

> How can a multi-robot swarm adapt its link-security configuration to battery state, message criticality and observed threat so that it saves airtime, **without ever weakening the protection of critical messages**, and while **capping the extra cost an attacker can trigger**?

### 1.3 Objectives

- **O1.** Specify ACES-V2 using only standardised primitives.
- **O2.** Specify a downgrade-resistant level policy and a cost-capping governor.
- **O3.** Verify the core security properties in abstract formal models and test the implementation against the same attacks.
- **O4.** Measure airtime, delivery, latency and energy against standard and adaptive baselines in a calibrated simulation.
- **O5.** Publish implementation, models, data and reproduction scripts.

### 1.4 Hypotheses

- **H1 (airtime and latency).** Under realistic mixed swarm traffic, ACES-V2 needs less security-related airtime than a static maximum-security configuration (B3), and does not increase the 95th-percentile latency of critical messages.
- **H1b (energy, ground robots).** The same reduction lowers communication-subsystem energy.
- **H2 (downgrade safety).** Under active downgrade attacks, no critical message is accepted below Level 3.
- **H3 (denial-of-sleep).** The extra bytes ACES-V2 spends on escalation under attack are bounded by a configurable budget.

---

## 2. Related Work and Research Gap

### 2.1 Reviewed literature (each entry checked against the primary source)

| # | Work | What it does | Limitation relevant to ACES-V2 |
|---|---|---|---|
| [1] | Öztürk et al., *Appl. Sci.* 15:10641 (2025) | Zaslavsky-chaos-generated keys, nonces and constants injected into Ascon-AEAD128; Raspberry Pi 3B, ROS 2, MQTT | Symmetric only, no key establishment; fixed configuration; modifies a standardised cipher |
| [2] | Han, Sui & Wu, *Drones* 9:139 (2025) | ECC-based swarm communication with batch signature verification; 60 UAVs | Authentication-focused; static cost; depends on cluster heads |
| [3] | Algarni, Innab & Algarni, *PLOS ONE* 20(3):e0314475 (2025) | ECC-based IoD authentication; BAN, ProVerif, AVISPA, Scyther | Static handshake cost; no payload-level adaptation |
| [4] | Premakumari et al., *Sensors* 25:2056 (2025) | Deep-learning threat classifier with Q-learning selecting encryption strength in WSNs; 30.5 % energy reduction in simulation | No key establishment or authentication; no minimum-security guarantee |
| [5] | Saydahd et al., *Iraqi J. Ind. Res.* 12(2):157–172 (2025) | Java comparison of RSA/ECC with AES/ChaCha20 hybrids on files | Desktop evaluation; static pairings |
| [6] | Almutairi & Sheldon, *Eng* 6:346 (2025) | Systematic review of PQC in MQTT/CoAP over lossy networks | Review; handshake size growth is the open issue |
| [7] | Mahdi & Abdullah, *ETASR* 15(2):21812–21821 (2025) | Review of lightweight PQC for IoT | Review only |
| [11] | Jacomme et al., USENIX Security 2023 | Comprehensive formal analysis of EDHOC | Basis for modelling EDHOC abstractly |

### 2.2 Standards used or compared

| Standard | Role in this work |
|---|---|
| EDHOC, RFC 9528 [8]; EDHOC traces, RFC 9529 [20] | ACES-V2 handshake; implementation reproduces the RFC 9529 §3 trace |
| OSCORE, RFC 8613 [9] | Baseline B1; source of the implicit-nonce and replay-window techniques |
| NIST SP 800-232 [10] | Ascon-AEAD128 and Ascon-CXOF128; tag-truncation requirements R4–R6 |
| X25519, RFC 7748 [17]; Ed25519, RFC 8032 [21] | Key agreement; Ed25519 only in the (unimplemented) broadcast design |
| MAVLink 2 [19] | Message sizes and types; 48-bit truncated signatures show short tags are used in practice |
| SROS2 / DDS-Security | Context: too heavy for microcontroller-class robots |

### 2.3 Research gap (to be confirmed by the extended review)

From the literature reviewed so far:
- authentication schemes keep a static security cost [2, 3];
- learning-based adaptive schemes give no minimum-security guarantee and no key establishment [4];
- cipher-level work lacks a complete protocol [1, 5];
- standard protocols are static [8, 9].

We have not found a protocol that combines context-adaptive link security for robot swarms with a formally analysed guarantee that critical traffic is never downgraded. The extended review (Section 8) must confirm this before the claim is made in the manuscript.

### 2.4 Literature status

Twenty-one sources are verified against their primary documents (references below). Before the manuscript, the review will be extended to about 40–60 sources on these topics:
- energy cost of cryptography in sensor networks (e.g. [14]);
- earlier adaptive and energy-aware security schemes for WSN and UAV networks;
- Ascon and X25519 benchmarks on Cortex-M;
- swarm-robotics security surveys;
- denial-of-sleep attacks on MAC protocols;
- fuzzy control for network adaptation;
- OSCORE key update (KUDOS) and group OSCORE.

---

## 3. System and Threat Model

**System.**
- 10–100 robots plus a ground control station (GCS), on IEEE 802.15.4 at 250 kbit/s (127-byte frames).
- Pairwise sessions with 1-hop neighbours (about 4–8).
- Three message classes derived from MAVLink: critical (commands, mission upload, abort), coordination (position sharing) and routine (heartbeat, status).

**Trust.** The operator pre-provisions each robot with a static X25519 key pair and the raw public keys of all swarm members (CCS credentials, one-byte key IDs). There is no online certificate authority.

**Adversary.**
- **Dolev-Yao network attacker:** can eavesdrop, inject, modify, replay and drop.
- **Jammer.**
- **Denial-of-sleep attacker** injecting forged frames.
- **Capture of one robot** (all keys it holds).
- **Out of scope:** side-channel and fault attacks, GCS compromise, quantum adversaries.

| Goal | Statement | Evidence (see `docs/CLAIMS.md`) |
|---|---|---|
| G1 | Payload confidentiality | ProVerif R1 (abstract model) |
| G2 | Authenticity of accepted frames (type, level, payload) | ProVerif R2–R3 (non-injective); S3 test |
| G3 | Replay protection | Implementation and tests only (not in the formal model) |
| G4 | No critical message accepted below Level 3; level cannot be altered | ProVerif R2–R5; S3 test |
| G5 | Forward secrecy | ProVerif H1 (session level); epoch-level forward secrecy implemented, not proved |
| G6 | Containment of node capture | S6 analytical model; revocation is design only |
| G7 | Extra escalation bytes capped by a configurable budget | S10; governor unit tests |

---

## 4. Protocol Design (summary)

The complete specification, with the implementation status of every rule, is in **`docs/SECURITY_SPEC.md`**. This section summarises it.

### 4.1 Primitives

- **Key agreement:** EDHOC method 3 (static DH), suite 0 (X25519). Handshake size is 37 + 45 + 19 = 101 bytes. The session secret comes from the EDHOC exporter (private-use label 32833).
- **Encryption:** Ascon-AEAD128 per level and direction.
- **Key derivation:** Ascon-CXOF128.

### 4.2 Security levels and frames

| | Level 3 | Level 2 | Level 1 |
|---|---|---|---|
| Used for | Critical traffic; escalation under attack | Coordination | Routine |
| Tag | 128 bit | 128 bit | 64 bit (SP 800-232 truncation; one tag length per key) |
| Key freshness | New EDHOC 60 s after use | One-way key update every 10 min | One-way key update every 60 min |
| Overhead per frame | 22 B | 21 B | 12 B |

**Frame header:** control byte (version, level, key-phase flag), key ID and partial sequence number (4 / 3 / 2 B), all authenticated as associated data.

**Nonces** are implicit: IV XOR (sender ID, 64-bit sequence number). **Replay protection** uses a 64-entry sliding window per key. After 2³² decryption failures a key is retired (SP 800-232 R5).

### 4.3 Downgrade resistance (contribution 1)

1. **Per-level, per-direction keys:** changing the level bits makes authentication fail.
2. **Header binding:** the level is in the associated data.
3. **Receiver policy:** reject any message whose level is below MinLevel(type) (critical 3, coordination 2, routine 1; unknown types are treated as critical).

The sender uses L = max(controller level, MinLevel(type)).

### 4.4 Adaptive controller

- **Inference:** zero-order Takagi-Sugeno fuzzy inference over battery, priority and threat (27 rules, Ruspini partitions). It is monotone by construction: more threat or higher priority never lowers the level.
- **History:** a Mamdani/centroid design was replaced after the exhaustive check found 636 non-monotone grid steps.
- **Hysteresis:** raise immediately; lower after 5 s below threshold − 0.15.

### 4.5 Threat estimation and governor (contribution 2)

- **Threat score:** EWMA-smoothed logistic fusion of AEAD failures, replay hits, unknown key IDs and receive-rate ratio. Only these crypto and MAC signals escalate; PHY-only (jamming) evidence does not. The weights are hand-set, not fitted.
- **Governor:**
  - the extra bytes sent above MinLevel are capped at ρ × the mission's application bytes (default ρ = 10 %);
  - below **15 % battery** only critical traffic may be escalated.
- **Implemented but not exercised:** a per-neighbour handshake rate limit (2 per minute) is implemented and unit-tested, but not used in the simulation.
- **Not implemented:** **return-to-launch at 5 % battery** is an intended mission-level action, documented as an interface only.

### 4.6 Broadcast, revocation and end-to-end protection (design only)

The following are specified but **not implemented** (`docs/SECURITY_SPEC.md` §12):
- per-sender group keys for broadcasts;
- GCS-signed revocation and Ed25519 critical broadcasts;
- OSCORE-style end-to-end protection;
- counter persistence across reboots.

The simulator charges broadcast frames the same per-frame overhead and does not model group-key traffic.

### 4.7 Excluded

The chaotic stream cipher from earlier drafts is excluded from the protocol and from all claims.

---

## 5. Formal Verification

### 5.1 ProVerif (completed)

Two abstract models are used, because one combined model did not terminate:
- **`verification/handshake.pv`:** EDHOC method 3 with unbounded sessions, a dishonest robot, and both long-term keys revealed in a later phase. Proves session-key secrecy including forward secrecy (H1), responder-side agreement (H2) and initiator-side aliveness (H3).
- **`verification/record.pv`:** the record layer on a fresh secret key per session, with every Level-1 key given to the attacker. Proves secrecy of a critical command (R1), agreement on type, level and payload for critical and coordination messages (R2–R3), and that no critical message is accepted at Level 1 or 2 (R4–R5).

**Ablations:**
- without level binding, R1–R3 fail;
- without the receiver policy, R2–R4 fail.

### 5.2 Limits

The models abstract from:
- the cryptographic algorithms;
- tag truncation (replaced by leaking the whole Level-1 key);
- sequence numbers and replay windows (agreement is non-injective; replay protection is not proved);
- key epochs, group keys and revocation.

They prove nothing about the Python code, side channels or a deployed system. The implementation is supported by tests instead: official KATs, the RFC 9529 trace, *lakers* interoperability, session tests and the S3 attack test. The complete mapping is in **`verification/SCOPE.md`**.

### 5.3 BAN logic and controller check

- **BAN logic:** a derivation of key-agreement goals G1–G4 under explicit assumptions (`verification/ban_derivation.md`).
- **Controller check:** the MinLevel invariant and monotonicity hold at all 1,030,301 points of a 0.01 grid (`verification/CONTROLLER_RESULTS.md`).

---

## 6. Evaluation Methodology (as carried out)

### 6.1 Implementation and simulator

- **Implementation:** Python reference code (`protocol/`).
  - Ascon from the CC0 *pyascon* reference, trimmed to the functions used.
  - X25519 from the `cryptography` package.
  - EDHOC is our own implementation.
- **Simulator:** a custom discrete-event simulator (`simulation/`, not SimPy) with:
  - IEEE 802.15.4 BER/PRR;
  - SINR with all overlapping transmissions, half duplex;
  - unslotted CSMA/CA (CC2420 CCA mode 3);
  - Gilbert-Elliott burst loss;
  - random-waypoint and flocking mobility;
  - EDHOC handshakes as real frames with X25519 CPU time.
- **Hardware:** none was available. All energy and timing values come from datasheets and published measurements (Track B), as stated in every result.

### 6.2 Calibration (data actually used)

| Input | Source |
|---|---|
| Message sizes | MAVLink common message definitions |
| Message rates, link loss | Five public PX4 flight logs |
| Flight power | DJI Matrice 100 dataset (Rodrigues et al. [12]) and PX4 logs |
| Radio currents | TI CC2420 / CC2520 datasheets |
| CPU current | ST STM32L4A6 / STM32F439 datasheets |
| Crypto timing | Oryx Embedded measurements on STM32L4A6 / STM32F439; Lenngren 2025 [22] for optimised X25519 |
| Attack signatures | UAV Attack Dataset (Whelan et al. [16]) |

Every value with its source is in `data/calibration/calibration_parameters.csv`. Earlier plans to use CRAWDAD, AERPAW traces, replayed trajectories and Wi-Fi radios were **not carried out**.

### 6.3 Baselines and ablations

| Profile | Description |
|---|---|
| B1 | EDHOC + OSCORE (17 B overhead, 64-bit tags, no re-keying) |
| B2 | X25519 + ChaCha20-Poly1305 (29 B) |
| B3 | ACES-V2 fixed at Level 3 |
| B4 | Q-learning level choice in the style of [4] (re-implementation; no MinLevel floor) |
| B4F | B4 with the MinLevel floor (fairness check) |
| A1–A4 | ACES-V2 without hysteresis, receiver policy or governor, and fixed at Level 2 |

Overhead breakdowns, assumptions, Q-learning settings (state, actions, reward, ε, α, γ) and the limits of each comparison are in **`docs/BASELINES.md`**.

### 6.4 Scenarios and run counts

Details are in **`docs/EXPERIMENTS.md`**.

| ID | Scenario | Runs |
|---|---|---|
| S1 | Normal mission, 10–100 robots | 1,800 |
| S2 | Burst loss 0–40 % | 750 |
| S3 | Downgrade and forgery attacks on the Python implementation (not a network simulation) | 7 attacks × 500 × 4 receiver variants |
| S4 | Denial of sleep, 0–100 forged frames/s | 840 |
| S5 | Jamming | 270 |
| S6 | Node capture (analytical, from S1 reception rates) | — |
| S7 | Mobility | 360 |
| S8 | Ground robots, communication energy | 300 |
| S9 | Sensitivity: path loss, rate, density | 360 |
| S10 | Governor budget and low-battery rule | 360 |
| S11 | Q-learning fairness check | 180 |
| | **Total simulation runs** | **5,220** |

**Run settings:** 60 s simulated after 10 s warm-up. Mission lengths (25 min, 12 h) appear only in the analytical S6 and S8 calculations.

**Metrics reported:** airtime per robot, security share of bytes, delivery ratio, median and 95th-percentile latency, collisions, handshakes per robot, level shares, level switches, energy (transmit, receive, CPU, idle listening), escalation and budget counters, threat score, and attack acceptance (S3).

**Not reported:** 99th-percentile latency, RAM/flash footprint and survival curves.

### 6.5 Statistics

- **Means:** with 95 % t-intervals over seeds.
- **Tests:** paired Wilcoxon signed-rank tests on shared seeds, Holm-corrected per scenario and metric.
- **No pre-registration:** effect-size thresholds and the pilot step were not carried out before the runs.

---

## 7. Expected Contributions (with their limits)

1. **C1.** An adaptive link-security protocol for robot swarms built only on standardised primitives, with a complete, implementation-tracked specification.
2. **C2.** A downgrade-resistance mechanism combining per-level keys, header binding and receiver-enforced minimum levels. Its core properties are proved in abstract ProVerif models and its implementation withstands the S3 attack test. These are not a proof of the implementation.
3. **C3.** A governor that caps escalation cost at a configurable budget and suspends non-critical escalation at low battery, with a measurement of when the cap matters (S10). At default settings it does not bind.
4. **C4.** An open, data-calibrated evaluation framework and a reproducible comparison against standard (EDHOC+OSCORE) and learning-based (Q-learning) baselines. The results include where ACES-V2 is *not* better.

---

## 8. Work Plan and Status

| Work package | Status |
|---|---|
| Specification, implementation, EDHOC, tests | Done |
| ProVerif models, BAN derivation, controller check | Done |
| Calibration data and simulator | Done |
| Experiments S1–S11, statistics, figures | Done |
| Review-driven additions (S3 harness, S10, S11, specification, scope, claims, reproducibility) | Done |
| Literature extension to about 40–60 sources | **Remaining** (author) |
| Manuscript in PLOS ONE format | **Remaining** |
| Zenodo deposit with DOI; make repository public | **Remaining** (at submission) |
| Author, affiliation, funding and competing-interest statements | **Remaining** (author) |

---

## 9. Limitations and Future Work

- **Simulation only:** no physical robots or radios. Energy and timing come from datasheets and published measurements.
- **Baselines** are models inside one simulator, not reference implementations (`docs/BASELINES.md`).
- **Formal results** concern abstract models; replay protection, epoch keys, group keys and revocation are not formally covered (`verification/SCOPE.md`).
- **Design-only parts:** group keys, revocation, Ed25519 broadcasts, end-to-end protection, counter persistence and return-to-launch are specified but not implemented. The handshake rate limit is implemented but not simulated.
- **Threat-estimator weights** are hand-set.
- **Energy:** with always-on radios, the protocol does not change battery life; duty-cycled radios are future work. For drones, communication energy is negligible next to propulsion.
- **Critical-message delay** is dominated by on-demand EDHOC with slow portable X25519. Optimised X25519 (about 441k cycles [22]) or proactive handshakes are future work.
- **Post-quantum:** X25519 is not quantum-resistant; a hybrid X25519 + ML-KEM handshake at Level 3 is future work [6, 7].

---

## 10. Repository Structure

```
protocol/       Ascon (trimmed reference), crypto wrapper, EDHOC, CBOR, KDF, framing,
                replay window, policy, controller, threat estimator, governor, session
tests/          unit and vector tests (Ascon KATs, RFC 7748, RFC 9529, sessions, controller, simulator)
verification/   handshake.pv, record.pv, run_proverif.py, RESULTS.md, SCOPE.md,
                ban_derivation.md, controller_invariant_check.py, CONTROLLER_RESULTS.md
simulation/     params, radio, mobility, protocols (profiles), engine, experiments, progress
data/           calibration tables, data scripts, data README (raw data fetched by script)
results/        data/ (one CSV per scenario), summary/, figures/, analysis scripts, RESULTS.md
docs/           SECURITY_SPEC.md, BASELINES.md, EXPERIMENTS.md, CLAIMS.md
repro/          reproduce.py, REPORT.md, logs/
```

---

## 11. PLOS ONE Submission Checklist

| Item | Status |
|---|---|
| Data availability: code, data, models, seeds in a public repository with a DOI | Repository ready; Zenodo deposit at submission |
| Ethics: no human or animal subjects; public datasets cited under their licences | Ready |
| Methods: all parameters with sources; statistical methods | Ready (`docs/`, calibration table) |
| Formatting: PLOS ONE template, Vancouver references, TIFF/EPS figures | With the manuscript |
| Declarations: funding, competing interests, CRediT | Author |
| Article processing charge or fee assistance | Author |

---

## 12. Decisions Taken

| Decision | Choice |
|---|---|
| Hardware | None available: datasheet- and literature-calibrated simulation (Track B) |
| Robots and radio | Multirotor drones (airtime, latency) and small ground robots (energy); IEEE 802.15.4 |
| Main hypothesis | Reframed from battery life to airtime and latency, after the real flight-power data |
| Chaotic cipher | Dropped |

---

## References

All entries were checked against the original document unless marked †.

1. Öztürk G, Çimen ME, Çavuşoğlu Ü, Eldoğan O, Karayel D. Secure and Efficient Data Encryption for Internet of Robotic Things via Chaos-Based Ascon. Appl Sci. 2025;15(19):10641. doi:10.3390/app151910641
2. Han P, Sui A, Wu J. Lightweight Secure Communication Supporting Batch Authentication for UAV Swarm. Drones. 2025;9(2):139. doi:10.3390/drones9020139
3. Algarni AD, Innab N, Algarni F. A verifiably secure and robust authentication protocol for synergistically-assisted IoD deployment drones. PLoS ONE. 2025;20(3):e0314475. doi:10.1371/journal.pone.0314475
4. Premakumari SBN, Sundaram G, Rivera M, Wheeler P, Pérez Guzmán RE. Reinforcement Q-Learning-Based Adaptive Encryption Model for Cyberthreat Mitigation in Wireless Sensor Networks. Sensors. 2025;25(7):2056. doi:10.3390/s25072056
5. Saydahd SJ, Muhammed RK, Hassan SA, Aladdin AM. A Comparative Performance Evaluation of Hybrid Encryption Techniques Using ECC, RSA, AES, and ChaCha20 for Secure Data Transmission. Iraqi J Ind Res. 2025;12(2):157–172. doi:10.53523/ijoirVol12I2ID598
6. Almutairi M, Sheldon FT. Resilience of Post-Quantum Cryptography in Lightweight IoT Protocols: A Systematic Review. Eng. 2025;6(12):346. doi:10.3390/eng6120346
7. Mahdi LH, Abdullah AA. Fortifying Future IoT Security: A Comprehensive Review on Lightweight Post-Quantum Cryptography. Eng Technol Appl Sci Res. 2025;15(2):21812–21821. doi:10.48084/etasr.10141
8. Selander G, Preuß Mattsson J, Palombini F. Ephemeral Diffie-Hellman Over COSE (EDHOC). RFC 9528. IETF; March 2024.
9. Selander G, Mattsson J, Palombini F, Seitz L. Object Security for Constrained RESTful Environments (OSCORE). RFC 8613. IETF; 2019.
10. Sönmez Turan M, McKay KA, Chang D, Kang J, Kelsey J. Ascon-Based Lightweight Cryptography Standards for Constrained Devices. NIST SP 800-232. August 2025. doi:10.6028/NIST.SP.800-232
11. Jacomme C, Klein E, Kremer S, Racouchot M. A comprehensive, formal and automated analysis of the EDHOC protocol. In: 32nd USENIX Security Symposium; 2023.
12. Rodrigues TA, Patrikar J, Choudhry A, Feldgoise J, Arcot V, Gahlaut A, et al. In-flight positional and energy use data set of a DJI Matrice 100 quadcopter for small package delivery. Sci Data. 2021;8. doi:10.1038/s41597-021-00930-x
13. Fujii H, Aranha DF. Efficient Curve25519 Implementation for ARM Microcontrollers. Anais Estendidos do SBSeg; 2018. (Full version: Curve25519 for the Cortex-M4 and beyond, LATINCRYPT 2017 †)
14. Wander AS, Gura N, Eberle H, Gupta V, Shantz SC. Energy analysis of public-key cryptography for wireless sensor networks. IEEE PerCom; 2005. †
15. Almomani I, Al-Kasasbeh B, Al-Akhras M. WSN-DS: A Dataset for Intrusion Detection Systems in Wireless Sensor Networks. J Sensors. 2016;2016:4731953. doi:10.1155/2016/4731953
16. Whelan J, Sangarapillai T, Minawi O, Almehmadi A, El-Khatib K. UAV Attack Dataset. IEEE DataPort; 2020. doi:10.21227/00dg-0d12
17. Langley A, Hamburg M, Turner S. Elliptic Curves for Security. RFC 7748. IRTF; January 2016.
18. Blanchet B. Modeling and Verifying Security Protocols with the Applied Pi Calculus and ProVerif. Found Trends Priv Secur. 2016;1(1):1–135. doi:10.1561/3300000004
19. MAVLink Development Team. MAVLink common message set (common.xml) and message signing. mavlink.io. †
20. Selander G, Preuß Mattsson J, Serafin M, Tiloca M, Vučinić M. Traces of EDHOC. RFC 9529. IETF; 2024.
21. Josefsson S, Liusvaara I. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032. IRTF; January 2017.
22. Lenngren E. Assembly optimised Curve25519 and Curve448 implementations for ARM Cortex-M4 and Cortex-M33. IACR ePrint 2025/523; 2025.
23. Nir Y, Langley A. ChaCha20 and Poly1305 for IETF Protocols. RFC 8439. IRTF; June 2018.
24. Oryx Embedded. CycloneCRYPTO benchmarks on STM32F4 and STM32L4 microcontrollers. oryx-embedded.com (accessed October 2026). †
25. Texas Instruments. CC2420 2.4 GHz IEEE 802.15.4 / ZigBee-ready RF Transceiver, datasheet SWRS041. †
