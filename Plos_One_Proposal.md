# ACES-V2: A Formally Verified, Downgrade-Resistant, Context-Adaptive Security Protocol for Multi-Robot Swarms Using Ascon-AEAD128

**Document:** Final working research proposal (consolidated version)
**Target journal:** PLOS ONE (Computer and Information Science; Engineering and Technology)
**Alternative venue:** IEEE Internet of Things Journal
**Planned duration:** 16 weeks (4 months) to submission
**Version date:** 13 October 2026 (H1 reframed to airtime and latency; results to date added)
**Author(s):** [Name, Affiliation]. **Supervisor:** [Name, Affiliation]

---

## Proposal Summary

Multi-robot systems such as drone swarms and warehouse fleets exchange coordination and command messages over open radio links. Securing these links adds bytes to every frame and extra handshakes, which consume shared radio airtime and add latency. The security configuration is usually fixed once and never adapted. Battery state, message importance and current threat level are all ignored.

**ACES-V2** is an adaptive link-security protocol that switches each message between three security levels. It uses only standardised cryptography: **X25519 key agreement through EDHOC (RFC 9528)** and **Ascon-AEAD128 (NIST SP 800-232)**. The scientific contribution is not a new cipher. It is the **adaptation layer**:

- a battery-, priority- and threat-aware level controller;
- a **receiver-enforced minimum-level policy** with **per-level key separation**, which makes downgrade attacks cryptographically impossible;
- a **denial-of-sleep governor** that bounds how much airtime and energy an attacker can force the swarm to spend.

The security properties will be verified in ProVerif. Performance will be evaluated with a discrete-event swarm simulation (N = 10–100 robots) calibrated with real flight logs, real drone energy data, radio datasheets and published cryptographic benchmarks. ACES-V2 will be compared with EDHOC+OSCORE, X25519+ChaCha20-Poly1305, static Ascon-AEAD128 and a Q-learning adaptive scheme. All code, models and data will be released openly.

## Results to Date (13 October 2026)

All parts except the manuscript are complete and public in the project repository (`results/RESULTS.md`, `verification/RESULTS.md`). Simulation results are means over 30–50 seeds with 95 % confidence intervals and paired Wilcoxon tests, Holm-corrected.

| Item | Result |
|---|---|
| Implementation | Ascon-AEAD128, EDHOC method 3 (byte-exact with RFC 9529, interoperable with lakers), framing, replay window, policy, controller, threat estimator, governor; 190 automated tests, reproducible from a fresh clone |
| Formal verification | BAN-logic derivation of goals G1–G4 (`verification/ban_derivation.md`); ProVerif proves session-key secrecy, forward secrecy, agreement, payload secrecy, authenticity and "no critical message below Level 3", even with every Level-1 key leaked; removing per-level keys or the receiver policy produces attacks |
| Controller check | Safety invariant and monotonicity hold on all 1,030,301 grid points (after replacing the Mamdani controller, which failed at 636 points) |
| Airtime (S1) | ACES-V2 uses 3.3 % less airtime than static Level 3 (B3) and about 11 % less than X25519+ChaCha20 (B2), at every swarm size 10–100 (p < 10⁻¹³); it uses 2.9 % more than EDHOC+OSCORE (B1), which carries 64-bit tags on all traffic |
| Critical traffic (S1) | No critical message is ever sent below Level 3; the Q-learning baseline (B4) sends about 92 % of critical commands at Level 1. Critical delivery and latency do not differ significantly from B3 |
| Denial of sleep (S4) | The threat score rises with attack intensity and ACES-V2 escalates gradually (routine traffic at Level 3: 0 % → 37 %) at almost no airtime cost; hysteresis cuts level switching by 13–37 % |
| Jamming (S5) | PHY-only evidence does not trigger escalation, as designed |
| Node capture (S6) | Exposure of a captured robot's critical traffic is limited to a ~30 s window (≈2 % of its critical traffic in a 25-min flight) versus ≈50 % for sessions without re-keying (B1, B2) |
| Ground-robot energy (S8) | Active communication energy is 3.2 % lower than B3 and energy per delivered message 3.8–4.2 % lower; with an always-on radio, idle listening dominates (≈46 of 57 mW), so battery lifetime is the same (≈132 h) for all protocols |
| Sensitivity (S9) | The conclusions hold when path loss (exponent 2–3), position rate (5–20 Hz) or density (4–10 neighbours) change: ACES-V2 always uses 2.2–4.8 % less airtime than B3 and 1.5–3.8 % more than B1; delivery differences stay within ±2 % |

**Hypothesis outcomes.**
- **H1: supported.** Airtime falls by 3.3 % against B3, with a small but significant delivery gain in dense swarms (+0.8 % at 100 robots) and no significant increase in critical latency. The airtime advantage over B3 is modest, and ACES-V2 uses more airtime than OSCORE.
- **H1b: partly supported.** Active energy falls, but battery lifetime does not change unless the radio is duty-cycled.
- **H2: supported**, formally (ProVerif) and in simulation.
- **H3: partly supported.** Escalation costs so little airtime that the governor's default budget is never reached; the governor's cap is verified separately with a tight budget.

No numerical effect-size thresholds were fixed before the main runs (the pilot step of Section 6.8 was not carried out), so results are reported as effect sizes with confidence intervals and corrected p-values.

---

## 1. Introduction

### 1.1 Motivation

Robot swarms operate under four simultaneous constraints:

1. **Shared radio airtime.** All robots in a neighbourhood share one channel. On a 250 kbit/s IEEE 802.15.4 link every byte occupies 32 µs of channel time, and real PX4 telemetry links carry 16–40 MAVLink messages per second per vehicle (Section 6.3). Security overhead competes directly with useful traffic, so in dense swarms it increases collisions, loss and queueing delay.
2. **Latency.** Coordination, formation-keeping and collision-avoidance messages are useful only if delivered within tight deadlines (we use 15–30 ms as the design budget). Handshakes are slow on small processors: X25519 takes about 37 ms on an 80 MHz Cortex-M4 (Section 6.3).
3. **Hostile radio environment.** Links are exposed to eavesdropping, injection, replay, impersonation, jamming and *denial-of-sleep*, which means deliberately making robots waste airtime and energy.
4. **Energy, where it matters.** For multirotor drones, communication energy is negligible next to propulsion: the real flight data used here show 400–650 W of electrical power in flight, while a CC2420-class radio spends about 1.7 µJ per transmitted byte. Communication energy matters for **small ground robots, sensor-class robots and the communication subsystem's own power budget**, and only those are used for energy claims.

Security therefore costs mainly **bytes on air** (tags, sequence numbers, headers) and **handshakes**, not cipher computation. For example, in a neighbourhood of 8 robots each sending 20 coordination messages per second with a 32-byte payload, Level-3 framing occupies about 36% of a 250 kbit/s channel and Level-1 framing about 31%. A protocol that adapts these quantities to context frees airtime and reduces handshake delay without weakening security where it matters.

### 1.2 Research question

> How can a multi-robot swarm adapt its link-security configuration to battery state, message criticality and observed threat, so that it reduces airtime and handshake load and keeps latency within budget, while **provably never weakening protection of critical messages** and **bounding the airtime and energy an attacker can force it to spend**?

### 1.3 Objectives

- **O1.** Design ACES-V2, a three-level adaptive security protocol built entirely on standardised primitives (X25519/EDHOC, Ascon-AEAD128).
- **O2.** Specify a downgrade-resistant level policy (receiver-side minimum levels and per-level key separation) and a denial-of-sleep governor.
- **O3.** Formally verify secrecy, authentication, downgrade resistance and forward secrecy in ProVerif, and check the controller's safety invariant exhaustively.
- **O4.** Evaluate airtime (channel utilisation), latency, delivery ratio, communication energy (ground-robot scenario) and attack resilience against four baselines and ablated variants, using a simulation calibrated with real data.
- **O5.** Publish the full implementation, verification models and data openly, in line with PLOS ONE policy.

### 1.4 Hypotheses

- **H1 (airtime and latency).** Under realistic mixed swarm traffic, ACES-V2 reduces security-related airtime (bytes on air per delivered message and channel utilisation) compared with a static maximum-security configuration (B3), improves the delivery ratio in dense swarms, and does not increase the 95th-percentile latency of critical messages.
- **H1b (energy, ground robots).** In the small ground-robot scenario, the same reduction lowers communication-subsystem energy per delivered message compared with B3.
- **H2 (downgrade safety).** Under active downgrade attacks, the number of critical messages accepted below Level 3 is zero. This is verified formally and confirmed empirically.
- **H3 (denial-of-sleep).** Under a sustained denial-of-sleep attack, the extra airtime and energy ACES-V2 spends are bounded by the governor's budget, and delivery ratio and communication energy degrade less than with an unbounded adaptive scheme (ablation without the governor).

Outcomes are summarised in *Results to Date* above.

---

## 2. Related Work and Research Gap

### 2.1 Reviewed literature (verified against primary sources)

| # | Work | What it does | Limitation relevant to ACES-V2 |
|---|---|---|---|
| [1] | Öztürk et al., *Appl. Sci.* 15:10641 (2025) | Injects Zaslavsky-chaos-generated keys, nonces and constants into Ascon-AEAD128; Raspberry Pi 3B, ROS 2, MQTT; NIST SP 800-22 and statistical tests | Symmetric only, no key establishment; fixed configuration; single-node evaluation; modifies a standardised cipher |
| [2] | Han, Sui & Wu, *Drones* 9:139 (2025) | ECC-based layered swarm communication with batch signature verification; random-oracle security analysis; 60 UAVs: 0.071 s computation, 0.203 s communication | Authentication-focused; static security cost; depends on cluster heads |
| [3] | Algarni, Innab & Algarni, *PLOS ONE* 20(3):e0314475 (2025) | ECC-based authentication and key agreement for Internet of Drones; verified with BAN logic, ProVerif, AVISPA and Scyther; 63.87% lower communication and 66.46% lower computation cost than competitors | Static handshake cost; no payload-level adaptation; no energy awareness |
| [4] | Premakumari et al., *Sensors* 25:2056 (2025) | Deep-learning threat classifier with Q-learning and double Q-learning to select encryption strength in WSNs; MATLAB/Simulink with a synthetic dataset; 30.5% energy reduction | Not robot-specific; no key establishment or authentication; no formal guarantee of minimum security |
| [5] | Saydahd et al., *Iraqi J. Industrial Research* 12(2):157–172 (2025) | Java comparison of RSA+AES, RSA+ChaCha20, ECC+AES and ECC+ChaCha20 on files (PDF, JPG, MP3, MP4, PPTX): key generation, encryption/decryption time, memory | Desktop Java evaluation; no embedded or energy measurement; static primitive pairings only |
| [6] | Almutairi & Sheldon, *Eng* 6:346 (2025) | Systematic review of post-quantum cryptography (ML-KEM, ML-DSA) in MQTT and CoAP over lossy, high-latency networks | Review only. Reports Kyber computation as fast, while cited work reports handshake size growth of up to 7×; network-level costs remain the open issue |
| [7] | Mahdi & Abdullah, *ETASR* 15(2):21812–21821 (2025) | Review of lightweight post-quantum cryptography for IoT (lattice-based Kyber and NTRU) | Review only; no protocol |

**Interpretation for ACES-V2.** Post-quantum key exchange is computationally viable, but larger handshake messages are costly on small-frame radios. ACES-V2 therefore uses classical X25519 now and treats a hybrid X25519 + ML-KEM handshake at Level 3 as future work (Section 9).

### 2.2 Standards and industrial baselines

| Standard | Role | Relevance |
|---|---|---|
| **EDHOC, RFC 9528** (IETF, 2024) | Lightweight authenticated Diffie-Hellman key exchange for constrained devices; negotiates cipher suites with downgrade protection; formally analysed in prior work [11] | ACES-V2 uses EDHOC as its handshake and EDHOC+OSCORE as the main baseline |
| **OSCORE, RFC 8613** | Object security for CoAP; binds algorithm identifiers into external AAD; specifies replay windows and safe sequence-number recovery after reboot | ACES-V2 reuses OSCORE techniques for nonces, replay protection and end-to-end protection |
| **NIST SP 800-232** (Aug 2025) | Standardises Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 | ACES-V2's AEAD and key-derivation primitives |
| **SROS2 / DDS-Security** | ROS 2 security using DDS-Security plugins (PKI-based authentication, DH key agreement, access control) | Heavy for microcontroller-class robots; motivates a lighter link layer |
| **MAVLink 2 message signing** | Drone telemetry authentication with a 48-bit truncated SHA-256-based signature | Shows that short tags are accepted in practice; real message sizes for our traffic model |

### 2.3 Research gap (narrowed)

Existing work either (a) authenticates robots but keeps a static security cost [2,3], (b) adapts encryption with learning methods that give no formal minimum-security guarantee and no key establishment [4], (c) improves or benchmarks ciphers without a complete protocol [1,5], or (d) standardises lightweight static protocols [EDHOC, OSCORE]. **No published protocol combines context-adaptive link security for robot swarms with (i) a formally verified guarantee that critical traffic is never downgraded and (ii) a bounded-cost defence against denial-of-sleep.** This is the gap ACES-V2 targets.

### 2.4 Literature still to be added (Weeks 1–2)

The final manuscript will cite about 40–60 works, including:
- energy cost of cryptography in wireless sensor networks (e.g., Wander et al. 2005 [14]);
- earlier adaptive and energy-aware security schemes for WSN and UAV networks;
- Ascon and X25519 benchmarks on Cortex-M;
- EDHOC formal analyses;
- swarm-robotics security surveys;
- denial-of-sleep attacks on MAC protocols;
- fuzzy control for network adaptation.

---

## 3. System Model and Threat Model

### 3.1 System model

- **Robots:** N ∈ {10, 25, 50, 100} mobile robots (multirotor drones as the primary case) plus one ground control station (GCS).
- **Radio:** IEEE 802.15.4 (250 kbit/s, maximum 127-byte frame) as the primary link. Wi-Fi (802.11) is a secondary configuration for larger robots.
- **Topology:** multi-hop mesh. Each robot keeps pairwise sessions only with its current 1-hop neighbours (typically k ≈ 4–8).
- **Traffic classes:** derived from MAVLink message definitions and PX4 flight logs (Section 6.3):
    - *critical:* flight commands, mission upload, abort, geofence changes;
    - *coordination:* position and velocity sharing, formation data;
    - *routine:* heartbeats, status beacons.

### 3.2 Trust model and provisioning

Before deployment, the operator provisions each robot with a static X25519 identity key pair, the **raw public keys** of all swarm members and the GCS, a robot ID, and the policy table (Section 4.4). No online certificate authority is needed. EDHOC supports raw public keys identified by short key IDs. Revocation is by a GCS-signed revocation message (Section 4.8).

### 3.3 Adversary model

- **Network attacker (Dolev-Yao):** can eavesdrop, inject, modify, replay, delay and drop any radio frame.
- **Jammer:** can raise noise and cause packet loss.
- **Denial-of-sleep attacker:** injects forged or garbage frames and manipulates observable channel conditions to make robots spend energy.
- **Node capture:** can physically capture a robot and extract all its keys (one robot at a time).
- **Out of scope:** hardware side-channel and fault attacks, compromise of the GCS, and quantum adversaries (discussed as future work).

### 3.4 Security goals

| ID | Goal |
|---|---|
| G1 | Confidentiality of payloads |
| G2 | Integrity and authenticity of every accepted frame (injective agreement on sender, type, level, sequence number and payload) |
| G3 | Replay protection |
| G4 | **Downgrade resistance:** no critical message is ever accepted below Level 3, and no frame's level can be altered |
| G5 | Forward secrecy: compromise of long-term keys does not reveal earlier session keys |
| G6 | Containment of node capture: a captured robot exposes only its own links and its current cluster group key |
| G7 | **Bounded denial-of-sleep cost:** attacker-induced extra energy is capped by a configured budget |

---

## 4. ACES-V2 Protocol Design

### 4.1 Primitives

| Function | Primitive | Standard |
|---|---|---|
| Key agreement and mutual authentication | EDHOC with static-DH authentication (method 3) over X25519 | RFC 9528, RFC 7748 |
| Authenticated encryption | Ascon-AEAD128 (128-bit key, 128-bit nonce, 128-bit tag; 64-bit truncated tag at Level 1) | NIST SP 800-232 |
| Key derivation | EDHOC-Exporter, then Ascon-XOF128-based expansion (HKDF-SHA256 as an alternative) | RFC 9528, SP 800-232 |
| Broadcast signatures (rare, GCS only) | Ed25519 | RFC 8032 |

### 4.2 Security levels

The levels differ in **key freshness**, **tag length** and **frame overhead**. Confidentiality always uses full-strength Ascon-AEAD128.

| | Level 3: Maximum | Level 2: Balanced | Level 1: Light |
|---|---|---|---|
| Typical use | Critical commands; confirmed active attack | Coordination traffic; normal operation | Heartbeats and beacons; low battery |
| Key freshness | Fresh EDHOC handshake (new ephemeral X25519) every T3 (default 60 s) | Hash-based key update without new DH every T2 (default 10 min) | Key update every T1 (default 60 min) or 2^20 messages |
| AEAD tag | 128 bits | 128 bits | 64 bits |
| Forward-secrecy window | ≤ T3 | ≤ T2 (old keys erased after update) | ≤ T1 |
| Allowed message classes | all | coordination, routine | routine only |

### 4.3 Frame format

The nonce is **not transmitted**. As in OSCORE and TLS 1.3, it is computed as N = IV_L XOR (zero-padding ‖ sender_ID ‖ seq), where IV_L is derived per level and per direction. Only a partial sequence number is sent; the receiver reconstructs the full 64-bit counter from its replay window.

| Field | Level 3 | Level 2 | Level 1 |
|---|---|---|---|
| Control byte (version 2 b, level 2 b, flags 4 b) | 1 B | 1 B | 1 B |
| Key ID (neighbour-session index) | 1 B | 1 B | 1 B |
| Partial sequence number | 4 B | 3 B | 2 B |
| Authentication tag | 16 B | 16 B | 8 B |
| **Total security overhead per frame** | **22 B** | **21 B** | **12 B** |

The control byte, key ID and sequence number are also passed to Ascon as associated data.

**Realistic expectation.** Take a 32-byte coordination payload on 802.15.4 with about 17 bytes of PHY and MAC overhead (short addressing). A frame is 71 B at Level 3 and 61 B at Level 1, about **14% fewer bytes on air per frame**. The total airtime saving will therefore come from three sources together: (i) shorter Level-1 frames for high-rate routine traffic, (ii) fewer handshakes at Levels 1–2, and (iii) the traffic mix. The size of the saving is an empirical question (H1), not an assumption.

Payloads larger than one 802.15.4 frame are fragmented, and fragmentation overhead is included in the model.

### 4.4 Downgrade-resistance mechanism (core contribution 1)

Three layers together ensure goal G4.

1. **Per-level key separation.** Each level and direction has its own key and IV: (K_L, IV_L) = KDF(session_secret, "ACES-V2" ‖ L ‖ direction ‖ tag_length). A frame whose level bits are changed is processed with the wrong key and fails authentication. Using a separate key for the 64-bit-tag level also follows the practice of never mixing tag lengths under one key.
2. **Header binding.** The control byte, including the level, is part of the AEAD associated data.
3. **Receiver-enforced minimum level.** Every message type has a fixed minimum level, MinLevel(type), in the policy table (critical = 3, coordination = 2, routine = 1). After decryption, the receiver rejects any frame with L < MinLevel(type). The message type is inside the authenticated plaintext, so it cannot be forged.

The sender's choice is L = max(L_controller, MinLevel(type)). This replaces the earlier ⌈3·w_p⌉ formula with an explicit, verifiable rule. If battery falls to 5% or below, the robot executes return-to-launch or a safe landing instead of sending critical traffic at a lower level.

### 4.5 Adaptive controller

- **Inputs:** remaining battery E_rem ∈ [0, 1], message priority w_p ∈ [0, 1] from the policy table, filtered threat score τ ∈ [0, 1].
- **Fuzzy inference:** zero-order Takagi-Sugeno with three linguistic terms per input forming Ruspini partitions (memberships sum to 1), 27 rules with consequents 1–3, product AND and weighted average, giving a score Ω ∈ [1, 3]. Level thresholds are 1.5 and 2.5. This form is monotone by construction: more threat or higher priority never lowers Ω. A Mamdani/centroid design was rejected because the exhaustive check (Section 5.3) found 636 grid steps where a higher threat or priority selected a lower level.
- **Hysteresis and dwell time:**
    - Raising the level happens immediately, which favours security.
    - Lowering the level requires Ω to fall below the threshold minus Δ (Δ = 0.15) and stay there for a dwell time t_d (default 5 s). This prevents chattering.
- **Safety invariant:** the final level never goes below MinLevel(type), whatever the controller output. This is checked exhaustively (Section 5.3).

### 4.6 Threat estimation and denial-of-sleep governor (core contribution 2)

**Evidence sources:**

- PHY: noise floor, clear-channel-assessment busy ratio;
- MAC: loss and retransmission rate;
- Crypto: AEAD failure rate, replay-window hits, unknown key IDs.

**Fusion:** τ_inst = logistic(weighted sum of normalised evidence). The score is smoothed with an exponentially weighted moving average: τ(t) = (1 − γ)·τ(t − 1) + γ·τ_inst(t), with γ = 0.2.

**Escalation policy:**

- Only **crypto and MAC evidence of active injection** raises the level, because fresher keys limit the compromise window.
- **PHY-only evidence (jamming) does not raise the level.** Larger, more frequent handshakes would lower delivery under jamming without improving security.

**Governor.** The smoothing filter only absorbs short spikes; a sustained attacker can saturate it. The governor therefore enforces hard bounds:

1. **Escalation energy budget:** extra energy spent on escalation is capped at ρ·E_mission (default ρ = 10%). Once the budget is exhausted, only MinLevel rules apply.
2. **Handshake rate limit:** at most H_max EDHOC handshakes per neighbour per minute (default 2).
3. **Cheap early rejection:** frames with an unknown key ID, or a sequence number outside the window, are dropped *before* AEAD decryption. Forged traffic then costs only receive energy.
4. **Low-battery rule:** below 15% battery, escalation is allowed only for critical message types.

### 4.7 Neighbourhood keying and mobility

Pairwise EDHOC sessions are kept only with 1-hop neighbours. This needs O(k·N) handshakes instead of the O(N²) needed for all pairs. A session cache with a time-to-live avoids repeated handshakes when neighbours briefly leave and return.

Churn cost (handshakes per robot per minute) will be measured as a function of robot speed and density.

### 4.8 Multi-hop, end-to-end protection and broadcast

- **Hop-by-hop:** link protection as above for swarm coordination traffic between neighbours.
- **End-to-end:** commands between the GCS and a robot are additionally protected end to end with OSCORE-style object security, using keys from a GCS–robot EDHOC session. Relaying robots forward these commands but cannot read or modify them.
- **Cluster broadcast:** routine beacons use a cluster group key, distributed over pairwise channels. The sender ID is part of the nonce so that senders never reuse nonces. Group keys give *group* authentication only, which is acceptable for Level-1 beacons.
- **Swarm-wide critical broadcasts** (e.g., abort, revocation) are rare and signed by the GCS with Ed25519. If signature verification time on the target microcontroller exceeds the latency budget, critical broadcasts fall back to unicast over pairwise channels. No delayed-disclosure scheme (μTESLA) is used, because of the latency budget.

### 4.9 Replay protection and state

- A 64-entry sliding replay window per (neighbour, level key).
- The sequence counter is saved to flash every 2^K messages. After a reboot it resumes at the next saved value, following the OSCORE approach, so nonces are never reused.

### 4.10 Node capture and revocation

A captured robot exposes only its own pairwise keys (at most k links) and its current cluster group key. On detection, the GCS broadcasts a signed revocation. The neighbours delete the affected sessions and the cluster rekeys. The exposed fraction of traffic is a reported metric.

### 4.11 Excluded from the core claims

The earlier 2D integer chaotic stream engine is **excluded** from the core protocol and claims. It may appear only as a clearly labelled exploratory appendix if time permits, with no security claims beyond the tests actually performed.

---

## 5. Formal Verification

### 5.1 ProVerif models (completed)

Verification is split into two models joined by key secrecy, because a single model with unbounded handshakes, per-message loops and a compromise phase did not terminate (over 10 minutes and 1.7 GB of memory):

- **`verification/handshake.pv`**: EDHOC method 3 between honest robots A and B, with unbounded sessions, a dishonest robot C whose key the attacker knows, and both honest long-term keys revealed in phase 1.
- **`verification/record.pv`**: the ACES-V2 record layer on a fresh secret session key per session (the property proved by the handshake model). The attacker chooses which (level, type) the honest sender transmits and is given **every Level-1 key** (pessimistic: 64-bit tags or a shared group key).

**Results (ProVerif 2.05, `verification/RESULTS.md`):**

| Model | Property | Result |
|---|---|---|
| handshake | H1 Session secret stays secret, including forward secrecy (G1, G5) | proved |
| handshake | H2 Responder done with A ⇒ A done with the same session secret | proved |
| handshake | H3 Initiator done with B ⇒ B took part in the same session | proved |
| record | R1 Secrecy of a critical command (G1) | proved |
| record | R2, R3 Critical and coordination messages accepted only with the type, level and payload sent (G2, G4) | proved |
| record | R4, R5 Critical message never accepted at Level 1 or 2 (G4) | proved |

**Ablations** (expected outcomes fixed before running):
- Removing per-level keys and header binding lets the leaked Level-1 key break R1–R3.
- Removing the receiver policy lets a critical message forged under the Level-1 key be accepted (R2–R4 fail).

So both defences are necessary. Key confirmation for the initiator relies on the responder's first ACES-V2 frame (no EDHOC message_4). Prior formal analyses of EDHOC [11] support modelling the handshake abstractly; the new contribution is verifying the adaptive layer on top of it.

### 5.2 BAN logic

A short BAN-logic derivation of mutual key belief is included for readers familiar with that style. BAN logic cannot express forward secrecy or downgrade properties, so ProVerif is the main evidence.

### 5.3 Controller safety check

The safety invariant "L_final ≥ MinLevel(type)" and the hysteresis behaviour are checked in two ways:
- **Exhaustively** on a fine grid of (E_rem, w_p, τ) for every message type, at a resolution of 0.01 per input (1,030,301 points). Result: the invariant holds everywhere and the level is monotone in threat and priority (`verification/CONTROLLER_RESULTS.md`).
- With **property-based tests** that use random input sequences and check for chattering.

---

## 6. Evaluation Methodology

### 6.1 Implementation

- **Reference implementation:** Python.
    - Ascon-AEAD128: reference implementation (pyascon), validated against official test vectors.
    - X25519: the `cryptography` library, validated against RFC 7748 vectors.
    - EDHOC: own implementation of method 3 (static DH), cipher suites 0 (X25519) and 2 (P-256). Verified byte-for-byte against the RFC 9529 Section 3 trace and interoperable in both roles with the independent lakers implementation. With X25519 and one-byte identifiers the handshake is 101 bytes (37 + 45 + 19).
- **Simulator:** discrete-event (SimPy), with a mobility module and a radio-channel module.
- **Hardware track (decision required in Week 1):**
    - **Track A (hardware available):** measure Ascon, X25519 and Ed25519 timing and current on an STM32 Cortex-M4 board with a power monitor, and use the measurements for calibration.
    - **Track B (no hardware):** calibrate from datasheets and published benchmark papers. The paper will state this explicitly as "datasheet- and literature-calibrated".

### 6.2 Simulation parameters

| Parameter | Values |
|---|---|
| Swarm size N | 10, 25, 50, 100 |
| Area and density | Scaled to keep the mean neighbour count k ≈ 4–8 |
| Mobility | Random Waypoint (baseline), Boids flocking, and replayed real trajectories |
| Speeds | 0–15 m/s |
| Radio | 802.15.4 at 250 kbit/s (primary); Wi-Fi (secondary) |
| Channel loss | Log-distance path loss with shadowing, plus Gilbert-Elliott burst loss; average loss 0–40% |
| Robot types | Multirotor drones (airtime and latency results); small ground robots with a separate communication battery (energy results) |
| Mission length | 25 min drone flight; 12 h ground-robot mission |
| Repetitions | 50 independent seeds per scenario |

### 6.3 Data sources and calibration (real data)

| Model input | Source | Use |
|---|---|---|
| Message types and sizes | MAVLink common message specification (mavlink.io) | Exact payload sizes per message class |
| Message rates and traffic mix | Public PX4 flight logs (review.px4.io), parsed with pyulog | Real telemetry and command rates |
| Flight power and battery | Rodrigues et al. 2021, DJI Matrice 100 in-flight energy dataset [12] | Battery capacity, flight power, real trajectories |
| Radio energy | TI CC2420/CC2520 datasheets; Espressif ESP32 datasheet | TX/RX current, voltage, bit rate, start-up energy |
| Cryptographic cost | Ascon benchmarks (official Ascon site, published Cortex-M benchmarks); Fujii & Aranha 2017 for X25519 on Cortex-M4 [13]; eBACS/SUPERCOP for Cortex-A53; or Track A measurements | Cycles per operation and per byte |
| Wireless channel and mobility (optional) | CRAWDAD archive (IEEE DataPort); AERPAW UAV radio measurements | Loss and link-quality realism |
| Attack and threat behaviour | Our attack simulator; checked against WSN-DS [15] and a UAV attack dataset [16] | Realistic threat-evidence patterns |

Every simulation parameter will be listed in the paper with its source.

### 6.4 Energy model

E_frame = E_tx + E_rx + E_cpu + E_startup, where:
- E_tx = V · I_tx · (8 · bytes_on_air / bit_rate), and E_rx is defined the same way with I_rx;
- E_cpu = P_active · t_exec (measured), or N_cycles · E_per_cycle (calibrated);
- handshake energy is computed the same way over all EDHOC messages and X25519 operations.

Compute and radio energy are always **reported separately**.

### 6.5 Baselines and ablations

| ID | Configuration |
|---|---|
| B1 | EDHOC + OSCORE (static, standard configuration) |
| B2 | X25519 + ChaCha20-Poly1305 (static, explicit 12-byte nonce, 16-byte tag) |
| B3 | Static Ascon-AEAD128, always at Level 3 (maximum-security reference) |
| B4 | Q-learning adaptive encryption in the style of Premakumari et al. [4] (our re-implementation; stated as such) |
| A1–A4 | ACES-V2 without hysteresis; without the receiver policy; without the governor; fixed at Level 2 |

### 6.6 Scenarios

| ID | Scenario |
|---|---|
| S1 | Normal mission with real traffic mix |
| S2 | Lossy channel, 0–40% average loss with bursts |
| S3 | Active downgrade attempts (header modification, frame stripping, forged low-level frames) |
| S4 | Sustained denial-of-sleep injection |
| S5 | Jamming |
| S6 | Node capture and revocation |
| S7 | High mobility (neighbour churn) |

### 6.7 Metrics

- Channel utilisation (airtime) and collision rate
- Energy per delivered message (compute and radio shown separately; ground-robot scenario and communication subsystem)
- Security overhead in bytes on air
- Latency (median, 95th and 99th percentile) against the 15–30 ms budget
- Packet delivery ratio and goodput
- Communication-subsystem lifetime for the ground-robot scenario (survival curves)
- Handshakes per robot per minute
- Level distribution over time and level switches per minute (chattering)
- Attack success rate
- Exposed traffic fraction after node capture
- Estimated RAM and flash footprint

### 6.8 Statistical analysis

- Results reported as mean ± 95% confidence interval over 50 seeds.
- Paired comparisons (same seeds): Wilcoxon signed-rank tests. Multi-group comparisons: Kruskal-Wallis tests. Holm correction for multiple comparisons.
- Effect sizes reported alongside p-values.
- The analysis plan and H1/H3 thresholds are fixed after the pilot (Week 9), before the main runs.

---

## 7. Expected Contributions

1. **C1.** A complete adaptive link-security protocol for robot swarms built only on standardised primitives (EDHOC/X25519, Ascon-AEAD128).
2. **C2.** A downgrade-resistance mechanism (per-level key separation, header binding, receiver-enforced minimum levels) with machine-checked proofs in ProVerif.
3. **C3.** A bounded-cost denial-of-sleep governor and the first quantitative evaluation of adaptive-security energy under sustained denial-of-sleep attacks in swarms.
4. **C4.** An open, data-calibrated evaluation framework (traffic, energy, radio and attack models) reusable by other researchers.

Negative or smaller-than-expected airtime or energy savings will be reported honestly. PLOS ONE evaluates technical soundness, not the direction of the results.

---

## 8. Work Plan (16 weeks)

| Weeks | Work package | Deliverables |
|---|---|---|
| 1–2 | Literature expansion (40–60 refs); freeze specification v1.0 (frame formats, policy table, parameters); hardware track decision | Final related-work section; specification document |
| 3–5 | Reference implementation: Ascon-AEAD128, X25519, EDHOC integration, framing, replay window, key update, controller | `protocol/` package with unit tests against official test vectors |
| 5–7 | ProVerif models and controller safety check | `verification/` models, proof logs, invariant-check report |
| 6–9 | Simulator, data calibration (MAVLink/PX4 traffic, DJI energy, datasheets, benchmarks), attack suite; pilot run in Week 9 | `simulation/` package; calibration table; pilot results; fixed analysis plan |
| 9–11 | Baselines B1–B4 and ablations A1–A4 | `comparison/` package |
| 11–13 | Main experiments (7 scenarios × 50 seeds), statistics, figures | `results/data` CSVs; `results/figures` |
| 13–16 | Manuscript, supporting information, data deposit (Zenodo DOI), internal review, submission | PLOS ONE submission package |

### 8.1 Risks and mitigations

| Risk | Mitigation |
|---|---|
| No suitable Python EDHOC library | Resolved: lakers supports only P-256, so EDHOC method 3 was implemented directly and validated against RFC 9529 and lakers |
| ProVerif does not terminate on the full model | Split into handshake and record-layer models; abstract the EDHOC handshake using prior proofs |
| No hardware available | Track B calibration, clearly labelled; limitations section |
| Airtime savings smaller than expected | Report honestly; strengthen the attack-resilience and safety contributions (C2, C3) |
| Ed25519 too slow for the latency budget | Unicast fallback for critical broadcasts (Section 4.8) |
| Schedule slip | Drop the optional appendix and the Wi-Fi configuration first |

---

## 9. Limitations and Future Work

- Classical X25519 is not quantum-resistant. A **hybrid X25519 + ML-KEM handshake used only at Level 3** is planned as future work, motivated by [6,7].
- Without hardware (Track B), energy results are model-based.
- For multirotor drones, communication energy is negligible next to propulsion, so no flight-time claims are made; energy results apply to ground robots and the communication subsystem.
- Hardware side-channel attacks and GCS compromise are out of scope.
- The evaluation is simulation-based. A small physical testbed (e.g., Crazyflie-class drones) is a natural follow-up study.

---

## 10. Repository Structure

```
e:/R_1/
├── protocol/        ascon_aead.py, edhoc_session.py, kdf.py, framing.py,
│                    replay_window.py, policy.py, controller.py, governor.py
├── simulation/      robot_node.py, radio_channel.py, mobility.py,
│                    energy_model.py, traffic_model.py, attack_suite.py, run.py
├── calibration/     mavlink_sizes.csv, px4_rates.csv, radio_params.csv,
│                    crypto_costs.csv, battery_params.csv, SOURCES.md
├── comparison/      b1_edhoc_oscore.py, b2_x25519_chacha.py,
│                    b3_static_ascon.py, b4_qlearning.py, ablations.py
├── verification/    handshake.pv, record.pv, run_proverif.py, RESULTS.md, proverif_logs/,
│                    controller_invariant_check.py
├── results/         data/ (raw CSVs), figures/, stats/
├── paper/           manuscript, supporting information
├── papers/          reference PDFs
└── Plos_One_Proposal.md / .pdf   (this document)
```

---

## 11. PLOS ONE Submission Checklist

- **Data Availability Statement:** all raw data, calibration files, code, ProVerif models and seeds deposited in a public repository with a DOI (Zenodo or Figshare). Mirror the code on GitHub.
- **Ethics:** no human or animal subjects. Public datasets are used under their licences and cited.
- **Reporting:** full methods, all parameters with sources, and statistical methods described in enough detail to reproduce the work.
- **Formatting:** PLOS ONE LaTeX or Word template; Vancouver-style numbered references; figures as TIFF/EPS at the required resolution; supporting information files named S1, S2, ….
- **Declarations:** funding statement, competing-interests statement, author contributions (CRediT).
- **Article processing charge:** check the current PLOS ONE fee and fee-assistance eligibility before submission.

---

## 12. Open Decisions for the Author (to settle in Week 1)

1. Hardware availability (Track A or B).
2. Primary robot type (drones assumed) and primary radio (802.15.4 assumed).
3. Hard deadline (thesis, scholarship or project), and whether a specific journal quartile is required.
4. Whether to keep the optional chaotic-engine appendix.

---

## References

*Entries [1]–[7] were checked against the PDFs in `papers/`. Entries marked † must be checked against the original source before submission.*

1. Öztürk G, Çimen ME, Çavuşoğlu Ü, Eldoğan O, Karayel D. Secure and Efficient Data Encryption for Internet of Robotic Things via Chaos-Based Ascon. Appl Sci. 2025;15(19):10641. doi:10.3390/app151910641
2. Han P, Sui A, Wu J. Lightweight Secure Communication Supporting Batch Authentication for UAV Swarm. Drones. 2025;9(2):139. doi:10.3390/drones9020139
3. Algarni AD, Innab N, Algarni F. A verifiably secure and robust authentication protocol for synergistically-assisted IoD deployment drones. PLoS ONE. 2025;20(3):e0314475. doi:10.1371/journal.pone.0314475
4. Premakumari SBN, Sundaram G, Rivera M, Wheeler P, Pérez Guzmán RE. Reinforcement Q-Learning-Based Adaptive Encryption Model for Cyberthreat Mitigation in Wireless Sensor Networks. Sensors. 2025;25(7):2056. doi:10.3390/s25072056
5. Saydahd SJ, Muhammed RK, Hassan SA, Aladdin AM. A Comparative Performance Evaluation of Hybrid Encryption Techniques Using ECC, RSA, AES, and ChaCha20 for Secure Data Transmission. Iraqi J Ind Res. 2025;12(2):157–172. doi:10.53523/ijoirVol12I2ID598
6. Almutairi M, Sheldon FT. Resilience of Post-Quantum Cryptography in Lightweight IoT Protocols: A Systematic Review. Eng. 2025;6(12):346. doi:10.3390/eng6120346
7. Mahdi LH, Abdullah AA. Fortifying Future IoT Security: A Comprehensive Review on Lightweight Post-Quantum Cryptography. Eng Technol Appl Sci Res. 2025;15(2):21812–21821. doi:10.48084/etasr.10141
8. Selander G, Preuß Mattsson J, Palombini F. Ephemeral Diffie-Hellman Over COSE (EDHOC). RFC 9528. IETF; 2024. †
9. Selander G, Mattsson J, Palombini F, Seitz L. Object Security for Constrained RESTful Environments (OSCORE). RFC 8613. IETF; 2019. †
10. National Institute of Standards and Technology. Ascon-Based Lightweight Cryptography Standards for Constrained Devices. NIST SP 800-232; 2025. †
11. Jacomme C, Klein E, Kremer S, Racouchot M. A comprehensive, formal and automated analysis of the EDHOC protocol. USENIX Security Symposium; 2023. †
12. Rodrigues TA, et al. In-flight positional and energy use data set of a DJI Matrice 100 quadcopter for small package delivery. Sci Data. 2021. †
13. Fujii H, Aranha DF. Curve25519 for the Cortex-M4 and beyond. LATINCRYPT; 2017. †
14. Wander AS, Gura N, Eberle H, Gupta V, Shantz SC. Energy analysis of public-key cryptography for wireless sensor networks. IEEE PerCom; 2005. †
15. Almomani I, Al-Kasasbeh B, Al-Akhras M. WSN-DS: A Dataset for Intrusion Detection Systems in Wireless Sensor Networks. J Sensors. 2016. †
16. Whelan J, et al. UAV Attack Dataset. IEEE DataPort; 2020. †
17. Langley A, Hamburg M, Turner S. Elliptic Curves for Security. RFC 7748. IETF; 2016. †
18. Blanchet B. Modeling and Verifying Security Protocols with the Applied Pi Calculus and ProVerif. Found Trends Priv Secur. 2016;1(1–2):1–135. †
19. MAVLink Development Team. MAVLink common message set and message signing specification. mavlink.io. †
20. Selander G, Preuß Mattsson J, Serafin M, Tiloca M, Vučinić M. Traces of EDHOC. RFC 9529. IETF; 2024. †
