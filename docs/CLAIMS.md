# Claims and evidence

Every claim the project makes, the evidence for it, and its status:
- **Supported:** the evidence shows it.
- **Partly supported:** true only with the stated qualification.
- **Not supported:** the evidence shows the opposite or no effect.
- **Not claimed:** not shown, so it must not be stated.

Numbers are means over seeds. "Significant" means Holm-corrected paired Wilcoxon p < 0.05. Sources are `results/RESULTS.md` and `results/summary/`.

## 1. Efficiency (airtime, delivery, latency, energy)

| # | Claim | Evidence | Status |
|---|---|---|---|
| E1 | ACES-V2 needs less airtime than static maximum security (B3) | −3.3 % at N = 10–100 (S1, p < 10⁻¹³); −2.2 to −4.8 % in all S9 settings (Holm p ≤ 3 × 10⁻⁵) | **Supported (modest effect)** |
| E2 | ACES-V2 needs less airtime than X25519+ChaCha20 (B2) | about −11 % (S1) | **Supported.** B2 is a non-standard reference with a 29-byte overhead. |
| E3 | ACES-V2 needs less airtime than EDHOC+OSCORE (B1) | B1 is **2.9 % lower** (S1; 1.5–3.8 % across S9) | **Not supported.** B1 uses 64-bit tags on all traffic. |
| E4 | ACES-V2 needs less airtime than Q-learning (B4) | B4 is **about 9 % lower** (S1) | **Not supported.** B4 sends critical traffic at Level 1. |
| E5 | ACES-V2 is cheaper than a learner with the same safety floor (B4F) | Within 0.2 % in both directions (S11) | **Not supported.** The two are equivalent in cost. |
| E6 | ACES-V2 delivers more coordination traffic than B3 | +0.4 to +1.0 % at N ≥ 25 (S1, significant) | **Supported (small)** |
| E7 | ACES-V2 delivers more than B1 | B1 is 0.8–1.4 % higher at N ≥ 25 (significant); no significant difference at N = 10 | **Not supported** |
| E8 | ACES-V2 does not increase critical-message delay versus B3 | No significant difference at any swarm size (S1) | **Supported** |
| E9 | Critical-message delay meets the 15–30 ms design budget | 95th percentile 400–870 ms for **every** protocol (on-demand EDHOC) | **Not supported** for any protocol |
| E10 | Lower active communication energy for ground robots than B3 | −3.2 % active power, −3.8 to −4.2 % energy per delivered message (S8) | **Supported** |
| E11 | Longer battery life | Total power (with always-on radio idle listening) differs by < 0.3 %; ≈132 h for all | **Not supported** without radio duty cycling |
| E12 | Energy saving for flying drones | Communication energy is negligible next to 400–650 W propulsion | **Not claimed** |
| E13 | Results robust to path loss, message rate and density | Same ordering against B1 and B3 in all six S9 settings | **Supported** within the tested ranges |

## 2. Security

| # | Claim | Evidence | Status |
|---|---|---|---|
| S1 | No critical message is *sent* below Level 3 | `below_min_level_sent` = 0 in every ACES-V2 run; exhaustive grid check of the sender rule | **Supported** (by construction, and checked) |
| S2 | No critical message is *accepted* below Level 3 | ProVerif R4–R5 (abstract model); S3: 0 of 2,000 relabelled or leaked-key forgeries accepted (4 attacks × 500) | **Supported** for the model and the tested attacks; not a proof of the implementation |
| S3 | Level and type of accepted critical and coordination messages cannot be altered | ProVerif R2–R3 (non-injective agreement); S3 relabelling attacks 0 / 1,500 | **Supported** as above |
| S4 | Both defences are needed | ProVerif ablations; S3: each defence removed lets specific attacks through (500 / 500), both removed lets all relabelling and forgery through | **Supported** |
| S5 | Payload confidentiality | ProVerif R1, H1 (abstract, perfect cryptography) | **Supported in the model** |
| S6 | Forward secrecy | Session level: ProVerif H1. Epoch level (L1/L2 key updates): implemented and tested, not proved | **Partly supported** |
| S7 | Replay protection | 64-entry window: unit tests, S3 replay 0 / 500. Not in the formal model. | **Supported by tests only** |
| S8 | EDHOC conforms to RFC 9528 | RFC 9529 §3 trace byte-exact; *lakers* interoperability in both roles | **Supported** for method 3 and the tested suites |
| S9 | Level-1 truncated tags comply with SP 800-232 | R4 (one tag length per key) by key schedule; R5 failure limit implemented and tested | **Supported** |
| S10 | Node capture exposes little critical traffic | ≈2 % of the captured robot's critical traffic (≈30 s window) vs ≈50 % without re-keying | **Partly supported:** analytical model; revocation not implemented |
| S11 | Revocation, group keys, Ed25519 broadcasts, end-to-end protection, counter persistence | Specified only | **Not claimed** (design only) |
| S12 | Side-channel resistance, security of the Python code | — | **Not claimed** |

## 3. Adaptation, governor and low-battery behaviour

| # | Claim | Evidence | Status |
|---|---|---|---|
| A1 | Escalation grows with attack intensity | Routine traffic at Level 3: 0 → 9 → 28 → 37 % for 0 / 20 / 50 / 100 forged frames/s (S4) | **Supported** |
| A2 | Escalation costs little airtime | ≤ 1 % airtime change under attack (S4); at most 6.9 % extra bytes by construction | **Supported** |
| A3 | Jamming alone does not trigger escalation | Threat score unchanged under 10–20 dB jamming (S5) | **Partly supported.** The simulator feeds only AEAD failures and receive rate to the estimator, so S5 shows jamming-induced loss does not raise the threat score through these signals. |
| A4 | Hysteresis reduces level switching | −13 to −37 % switches under attack (S4, significant) | **Supported** |
| A5 | The controller never selects a lower level for higher threat or priority | Exhaustive 0.01 grid (1,030,301 points) | **Supported on the grid**; monotone by construction (Takagi-Sugeno with Ruspini partitions) |
| A6 | The governor caps the extra bytes spent on escalation | S10: routine escalation 37 → 27 / 13 / 4 / 0.4 % at ρ = 4 / 2 / 1 / 0.5 % (significant); budget denials logged | **Supported as a configurable cap** |
| A7 | The governor matters at default settings | ρ = 10 % never binds; identical to "no governor" in S1–S9 and S10 (normal battery) | **Not supported.** It is a safety cap, inactive by default. |
| A8 | The governor protects delivery or battery under attack | Airtime saved ≤ 1.3 %; delivery unchanged (S10) | **Not supported** (effect negligible) |
| A9 | Below 15 % battery, non-critical traffic is not escalated | S10 (30 → 5 %): 0 granted vs ≈3,440 granted per run without the governor; critical stays at Level 3 | **Supported** |
| A10 | Return-to-launch at 5 % battery | Constant only; no behaviour implemented | **Not claimed** |
| A11 | Handshake rate limit (2 per neighbour per minute) | Implemented and unit-tested; not called by the simulator; handshake flooding not modelled | **Not claimed** as evaluated behaviour |

## 4. Wording rules for the manuscript

- Do not call ACES-V2 "best", "most efficient", "first" or "provably secure" without qualification.
- Always state the comparison partner: "less airtime than static Level 3", never "less airtime" alone.
- State that EDHOC+OSCORE uses less airtime (with 64-bit tags), and that Q-learning's savings come from unprotected critical traffic.
- Describe the formal results as properties of abstract models (`verification/SCOPE.md`).
- Describe the governor as a configurable cap that is inactive at the default budget.
