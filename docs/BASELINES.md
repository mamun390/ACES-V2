# Baselines and ablations: definitions, assumptions and limits

All profiles are defined in `simulation/protocols.py`. They run in the same simulator, with the same traffic, radio, MAC, mobility, seeds and CPU timing source (`simulation/params.py`, measured STM32L4A6 benchmarks). Unless stated otherwise, each profile establishes a pairwise session at first contact with a neighbour.

## 1. Summary

| Profile | Security bytes per frame | AEAD (tag) | Handshake (bytes) | Periodic re-key | Level choice | MinLevel floor / receiver policy |
|---|---|---|---|---|---|---|
| ACES-V2 | 22 / 21 / 12 (L3 / L2 / L1) | Ascon-AEAD128 (128 / 128 / 64 bit) | EDHOC 37 + 45 + 19 | Fresh EDHOC 60 s after Level-3 use; L1/L2 key updates cost no traffic | Fuzzy controller + hysteresis + governor | yes / yes |
| B1 EDHOC+OSCORE | 17 | AES-CCM-16-64-128 (64 bit) | EDHOC 37 + 45 + 19 | none | none (one configuration) | n/a |
| B2 X25519+ChaCha20 | 29 | ChaCha20-Poly1305 (128 bit) | 50 + 50 | none | none | n/a |
| B3 Static Ascon L3 | 22 | Ascon-AEAD128 (128 bit) | EDHOC 37 + 45 + 19 | Fresh EDHOC 60 s after use | always Level 3 | yes / yes |
| B4 Q-learning | 22 / 21 / 12 | Ascon-AEAD128 | EDHOC 37 + 45 + 19 | as ACES-V2 | Tabular Q-learning (Section 4) | **no / no** |
| B4F Q-learning + MinLevel | 22 / 21 / 12 | Ascon-AEAD128 | EDHOC 37 + 45 + 19 | as ACES-V2 | Q-learning, raised to MinLevel | yes / yes |
| A1 no hysteresis | as ACES-V2 | | | | hysteresis Δ = 0, dwell 0 s | yes / yes |
| A2 no receiver policy | as ACES-V2 | | | | as ACES-V2 | yes / **no** |
| A3 no governor | as ACES-V2 | | | | no budget, no low-battery rule | yes / yes |
| A4 fixed L2 | as ACES-V2 | | | | Level 2, critical raised to 3 | yes / yes |
| ACES-V2 ρ = x % (S10) | as ACES-V2 | | | | governor budget ρ = x % instead of 10 % | yes / yes |

CPU time per message = (payload + fixed overhead) / throughput:
- Ascon 1.035 MB/s, ChaCha20-Poly1305 0.789 MB/s, AES-CCM 0.365 MB/s (software, STM32L4A6 at 80 MHz, Oryx Embedded).
- Fixed per-message overheads: 48 / 64 / 32 equivalent bytes.
- EDHOC costs 4 X25519 operations per side at 36.6 ms each.

## 2. B1 EDHOC + OSCORE (RFC 9528, RFC 8613)

**Overhead: 17 bytes.**

| Field | Bytes | Basis |
|---|---|---|
| CoAP fixed header | 4 | RFC 7252; no token, no other options |
| OSCORE option header (delta/length) | 1 | RFC 7252 option encoding |
| OSCORE flag byte | 1 | RFC 8613 §6.1 |
| Partial IV | 2 | sequence numbers below 65,536 |
| kid | 1 | one-byte recipient ID |
| AEAD tag | 8 | AES-CCM-16-64-128, the default OSCORE algorithm with EDHOC suites 0/2 |

**Assumptions.** OSCORE carries the same MAVLink payloads as the other profiles. If MAVLink were carried without CoAP, the overhead would be about 13 bytes and B1 would use even less airtime. 17 bytes is therefore not tuned in ACES-V2's favour.

**Security level.** All traffic gets 64-bit tags, including critical commands. Session keys come from one EDHOC run per neighbour and are not refreshed. Key update for OSCORE (e.g. the KUDOS procedure) exists but is not modelled.

**Not modelled.** CoAP message layer, retransmissions, Observe, the OSCORE replay window (its cost is equivalent).

## 3. B2 X25519 + ChaCha20-Poly1305

**Overhead: 29 bytes** = key ID 1 + explicit 12-byte nonce + 16-byte Poly1305 tag (RFC 8439).

**Handshake.** Two 50-byte messages: X25519 public key 32 + 16-byte MAC + 2-byte header.

This profile represents the generic "ECC + ChaCha20" hybrid compared in the literature (e.g. Saydahd et al. 2025). It is **not** a standardised protocol, and its authentication and key-confirmation design is only assumed. It is included as a common reference point, not as a strong competitor.

## 4. B4 Q-learning (in the style of Premakumari et al., Sensors 2025)

This is a **re-implementation of the idea, not the authors' system**:
- the deep-learning anomaly detector is **not** reproduced: B4 uses the same threat score τ as ACES-V2;
- the original cipher set (XOR to AES-256) is replaced by the ACES-V2 levels, so overhead and crypto are identical and only the *level choice* differs.

| Element | Setting |
|---|---|
| Learner | One tabular Q-table per robot, initialised to 0, learned online during the run (no pre-training; training cost not charged) |
| State | (threat bucket min(⌊3τ⌋, 2), battery bucket min(⌊3E⌋, 2)): 9 states |
| Actions | Level 1, 2 or 3 |
| Policy | ε-greedy, ε = 0.1 (constant) |
| Update | Q(s,a) ← Q(s,a) + 0.1 · (r + 0.9 · maxₐ′ Q(s,a′) − Q(s,a)), after every message decision; next state = same state |
| Reward | need = threat bucket + 1; r = −2 · max(need − level, 0) − 0.5 · [level > need]. Under-protection costs 4× more than over-protection. |
| Message class | Not part of the state (the original scheme has no message classes) |
| MinLevel floor / receiver policy | None in B4; both added in B4F |

**Consequence.** With low threat, the learned policy is Level 1 for every class, including critical commands (about 92 % in S1). B4's lower airtime and energy come from this, so **B4 is not a safe operating point**. S11 adds B4F, the same learner with the ACES-V2 floor and policy, to separate the effect of the *learner* from the effect of the *missing floor*.

**S11 result.**
- With the floor (B4F), airtime differs from ACES-V2 by under 0.2 % (normal: ACES-V2 0.16 % lower, Holm p = 0.013; under attack: ACES-V2 0.16 % higher, p = 0.04).
- Coordination and critical delivery do not differ significantly.
- B4's savings therefore come entirely from the missing floor. A floor-constrained learner is as cheap as the ACES-V2 controller; the ACES-V2 controller's advantages are determinism, verified monotonicity and hysteresis, not cost.

## 5. B3 and ablations

B3 is ACES-V2 with the level fixed at 3. It is the "always maximum security" reference for the airtime comparison (H1).

| Ablation | Change | Where its effect is measurable |
|---|---|---|
| A1 | No hysteresis or dwell | Only when the threat score moves (S4) |
| A2 | No receiver policy | Only against forged frames, which the network simulator does not inject. Its effect is shown in S3 (implementation attack test) and in the ProVerif ablation. In S1–S2 it is identical to ACES-V2 by construction. |
| A3 | No governor | Identical to ACES-V2 at the default ρ = 10 %; differences appear for ρ below about 7 % and below 15 % battery (S10) |
| A4 | Fixed Level 2 (critical at 3) | Airtime of the non-adaptive middle setting |

## 6. Limits of the comparison

1. All baselines are **models inside one simulator** (overhead, handshake, crypto time, level policy), not their reference implementations.
2. The comparison measures **airtime, delivery, latency and energy**. It does not show that ACES-V2 is more secure than OSCORE in general: B1 uses shorter tags but is a mature, standardised protocol with formal analyses of its own.
3. Group-key distribution, revocation and OSCORE key update are not modelled for any profile.
4. Reported results:
   - **B1 needs about 3 % less airtime than ACES-V2 in every scenario.**
   - **B4 needs about 9 % less airtime than ACES-V2 because it leaves critical traffic unprotected at Level 1.**
   - ACES-V2's advantage is over B3 (−3.3 % airtime) and B2 (−11 %).
