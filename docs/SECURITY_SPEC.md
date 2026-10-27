# ACES-V2 security specification

This is the single reference for every security rule of ACES-V2. Each rule states where it is implemented and whether it is tested, simulated, or design only.

**Status labels**
- **Implemented and tested:** in `protocol/`, covered by `tests/`.
- **Implemented, not simulated:** code and unit test exist, but `simulation/` does not exercise it.
- **Modelled in simulation only:** represented by its cost (bytes, time) in `simulation/`; no protocol code.
- **Design only:** specified here, not implemented.

## 1. Primitives

| Item | Rule | Status |
|---|---|---|
| AEAD | Ascon-AEAD128 (NIST SP 800-232): 128-bit key, 128-bit nonce, 128-bit tag | Implemented and tested (`protocol/crypto.py`, vendored reference code; all 1,089 official KATs) |
| KDF | Ascon-CXOF128 (SP 800-232) with customisation strings `ACES-V2-KDF` and `ACES-V2-UPDATE` | Implemented and tested (CXOF KATs) |
| Key agreement | EDHOC (RFC 9528), method 3 (static DH both sides), cipher suite 0 (X25519, AES-CCM-16-64-128, SHA-256, 8-byte MAC) | Implemented and tested (`protocol/edhoc.py`; byte-exact with the RFC 9529 Section 3 trace using suite 2; interoperates with *lakers* in both roles) |
| Tag check | Constant-time comparison (`hmac.compare_digest`) | Implemented. The rest of the Python code is **not** constant-time; see `verification/SCOPE.md`. |

## 2. Identities and key provisioning

| Rule | Status |
|---|---|
| Before deployment, each robot gets a static X25519 key pair and the raw public keys of all swarm members and the ground station, as CWT Claims Set (CCS) credentials identified by a one-byte `kid` | Implemented: `edhoc.make_identity`, `ccs_credential`; a robot accepts only peers in its `trusted` table |
| Connection identifiers and `kid`s are one byte with a one-byte CBOR integer encoding (48 values: 0x00–0x17, 0x20–0x37). This keeps messages at their minimum size and limits a deployment to 48 credentials per namespace | Implemented (`edhoc.encode_id`); larger identifiers are design only |
| No online certificate authority | By design |

## 3. Session establishment

| Rule | Status |
|---|---|
| Neighbours run EDHOC method 3: message_1 / message_2 / message_3 = 37 / 45 / 19 bytes with X25519 and one-byte identifiers. message_4 is not sent | Implemented and tested |
| Session secret S = EDHOC_Exporter(label 32833, context `ACES-V2`, 32 bytes). Label 32833 lies in the RFC 9528 Private Use range (32768–65535) | Implemented |
| The initiator gets key confirmation from the responder's first authenticated ACES-V2 frame (no message_4) | Implemented (implicitly, by the first successful `Session.open`); argued in `verification/ban_derivation.md` |
| The session key ID (`kid` in the frame) is the responder's connection identifier C_R | Implemented (`tests/test_edhoc.py::test_edhoc_to_aces_session_end_to_end`) |
| Re-keying is make-before-break: the old session stays valid until the new handshake completes | Modelled in simulation only (`simulation/engine.py`) |

## 4. Key schedule

```
level secret     S_L       = S || L                                       (L = 1, 2, 3)
traffic keys     (K, IV)   = Ascon-CXOF128(S_L,e || L || dir || tag_len || e,
                                           32 bytes, "ACES-V2-KDF")       K = 16 B, IV = 16 B
key update       S_L,e+1   = Ascon-CXOF128(S_L,e, 32 bytes, "ACES-V2-UPDATE")
```

`dir` is 0 for initiator→responder and 1 for the reverse; `e` is the epoch (4 bytes). Each level and direction has its own key, so:
- (a) a frame whose level bits are changed is decrypted with the wrong key and fails;
- (b) a key is only ever used with one tag length (SP 800-232 R4).

| Level | Freshness | Max messages per key | Status |
|---|---|---|---|
| 3 | New EDHOC handshake after T3 = 60 s (`Session.needs_handshake`) | 2³² | Implemented; the simulator re-keys a pair 60 s after Level-3 use |
| 2 | One-way key update every T2 = 600 s or 2²⁴ messages | 2²⁴ | Implemented and tested |
| 1 | One-way key update every T1 = 3600 s or 2²⁰ messages | 2²⁰ | Implemented and tested |

**Key-update signalling.** The sender updates its key when T_L elapses or the message limit is reached, then flips flag bit 0 (*key phase*). When the receiver sees a changed phase bit, it tries the next epoch's key and switches only after successful authentication, so the first frame of a new epoch may be lost (tested). The previous secret is overwritten. This gives forward secrecy at epoch granularity.

## 5. Frame format and nonces

```
| control (1) | key ID (1) | partial seq (4 / 3 / 2) | ciphertext (n) | tag (16 / 16 / 8) |
control = version (2 bits) | level (2 bits) | flags (4 bits, bit 0 = key phase)
```

Security overhead per frame: Level 3 = 22 B, Level 2 = 21 B, Level 1 = 12 B. The first plaintext byte is the message type; in a MAVLink deployment the MAVLink message ID plays this role.

| Rule | Status |
|---|---|
| Associated data = control byte, key ID and partial sequence number | Implemented and tested |
| Implicit nonce: N = IV_L XOR (7 zero bytes ‖ sender_id (1 B) ‖ seq (8 B)). Nonces are unique per key because seq is a per-key counter that resets only with a new key (SP 800-232 R3) | Implemented and tested |
| Partial sequence number; the receiver reconstructs the full 64-bit value closest to highest + 1 (RFC 9000 A.3). Recovery fails after 2¹⁵ consecutive losses at Level 1 (2²³ at L2, 2³¹ at L3) | Implemented and tested (40 % loss with reordering; wrap of the 16-bit field) |
| Sequence counters persist across a reboot (save every 2ᴷ messages and skip ahead on restart, as in OSCORE) | **Design only.** The implementation keeps counters in memory; a reboot needs a new handshake. |

## 6. Receiver processing order

1. Parse the frame. Reject on bad version or length (`parse`).
2. Unknown key ID: reject before any cryptography (`unknown_kid`).
3. Reconstruct seq. Outside or already in the 64-entry replay window: reject before AEAD (`replay`).
4. Key exhausted (decryption-failure limit, Section 7): reject (`key_exhausted`).
5. AEAD decryption with the level's key; failure increments the key's failure counter (`auth`).
6. Record seq in the replay window.
7. Receiver policy: reject if level < MinLevel(message type) (`policy`).

**Status:** implemented and tested (`tests/test_session.py`). Steps 2–3 are the cheap early rejection used against denial-of-sleep attacks.

## 7. Tag truncation (Level 1)

| Rule | Basis | Status |
|---|---|---|
| Level 1 sends the leftmost 64 bits of the Ascon-AEAD128 tag | SP 800-232 §4.2.1 (truncation option) | Implemented and tested |
| Tag length ≥ 32 bits; lengths below 64 bits only after risk analysis; constant over the key's lifetime | SP 800-232 R4: 64-bit tags; one tag length per key by the key schedule | Satisfied |
| At most 2³² decryption failures per key; then the key is no longer used and a new handshake is required | SP 800-232 R5 | Implemented and tested (`MAX_DECRYPT_FAILURES`) |
| At most 2⁵⁴ bytes per key | SP 800-232 R6 | Satisfied by the message limits in Section 4 |
| Forgery probability ≈ 2⁻⁶⁴ per attempt at Level 1; Level 1 carries routine traffic only (MinLevel) | — | — |

## 8. Message classes and receiver policy

| Class | Examples (MAVLink IDs) | MinLevel | Priority w_p |
|---|---|---|---|
| Routine | HEARTBEAT (0), SYS_STATUS (1), BATTERY_STATUS (147) | 1 | 0.1 |
| Coordination | LOCAL_POSITION_NED (32), GLOBAL_POSITION_INT (33), SET_POSITION_TARGET_LOCAL_NED (84) | 2 | 0.5 |
| Critical | COMMAND_LONG (76), MISSION_ITEM_INT (73), abort (200), revocation (201) | 3 | 0.9 |
| Unknown type | — | 3 (fail safe) | — |

- The sender uses L = max(L_controller, MinLevel(type)).
- The receiver rejects L < MinLevel(type).
- **Status:** implemented and tested (`protocol/policy.py`). The exhaustive grid check confirms the sender rule.

## 9. Adaptive controller

| Rule | Status |
|---|---|
| Zero-order Takagi-Sugeno inference: inputs battery, priority, threat; 3 Ruspini terms each; 27 rules; output Ω ∈ [1, 3]; thresholds 1.5 / 2.5. Monotone in threat and priority by construction | Implemented and tested; exhaustive 0.01-grid check (`verification/CONTROLLER_RESULTS.md`) |
| Hysteresis: raise immediately; lower only after Ω < threshold − 0.15 for 5 s | Implemented and tested; effect measured in S4 |

## 10. Threat estimation

| Rule | Status |
|---|---|
| Evidence per 1 s window: AEAD failures, replay hits and unknown key IDs (crypto); receive-rate ratio and loss (MAC); noise rise and channel-busy ratio (PHY) | Implemented (`protocol/threat.py`). The simulator supplies AEAD failures and receive-rate ratio only. |
| Logistic fusion, then EWMA (γ = 0.2) | Implemented and tested |
| Only crypto and MAC evidence raises the level; PHY-only evidence (jamming) is reported but never escalates | Implemented and tested; S5 confirms |
| Weights | Hand-set. Only the receive-rate weight is motivated by data (Ping-DoS raised receive rate 100–1000×, `data/calibration/attack_signatures_summary.csv`). The weights are **not** fitted. |

## 11. Denial-of-sleep governor and low-battery rules

| Rule | Status |
|---|---|
| **Escalation budget:** total extra bytes sent above MinLevel ≤ ρ × (application bytes expected over the mission); default ρ = 10 % | Implemented and simulated. At the default traffic mix, escalating *all* routine and coordination traffic costs at most 6.9 % extra bytes (35 of 510 B/s per robot), so ρ = 10 % never binds. The budget only takes effect for ρ below about 7 %; see S10. |
| **Low-battery rule:** below 15 % battery, only critical traffic may be escalated above its MinLevel | Implemented and simulated in S10 (battery 30 % → 5 %) |
| **Handshake rate limit:** at most 2 EDHOC handshakes per neighbour per minute | **Implemented, not simulated.** `Governor.allow_handshake` is unit-tested, but neither `Session` nor the simulator calls it, and handshake flooding is not modelled. |
| **5 % battery: return-to-launch / safe landing** instead of sending critical traffic at a lower level | **Design only.** `controller.BATTERY_RTL` documents the interface for the flight controller; no code acts on it. Critical traffic is never sent below Level 3 in any case (MinLevel). |

## 12. Group communication, revocation and end-to-end protection

| Rule | Status |
|---|---|
| Routine and coordination broadcasts use a per-sender (or per-cluster) group key distributed over pairwise sessions; the sender ID is in the nonce | **Design only.** The simulator sends broadcasts as single frames and charges the same per-frame overhead; group-key distribution traffic is not modelled. |
| Swarm-wide critical broadcasts (abort, revocation) are signed by the ground station with Ed25519, or fall back to unicast if verification is too slow (60 ms on an 80 MHz Cortex-M4) | **Design only.** |
| Revocation of a captured robot: the GCS sends a signed revocation; neighbours delete its sessions and re-key | **Design only.** S6 assumes a 5 s revocation delay analytically. |
| End-to-end (GCS ↔ robot) object security on top of hop-by-hop link security | **Design only.** |

## 13. Out of scope

Hardware side channels, fault attacks, compromise of the ground station, quantum adversaries (a hybrid X25519 + ML-KEM handshake at Level 3 is future work), and radio-level jamming countermeasures.
