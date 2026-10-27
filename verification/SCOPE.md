# What the formal verification does and does not establish

The ProVerif results (`RESULTS.md`) are proofs about **abstract symbolic models**, not about the Python code or a deployed system. This file separates the two and lists what supports each part instead.

## 1. Proved in the abstract models (ProVerif 2.05)

| Model | Property | Under these assumptions |
|---|---|---|
| `handshake.pv` | H1 The session secret S of honest A and B stays secret, also after both long-term keys are revealed (forward secrecy) | Dolev-Yao attacker; perfect cryptography; unbounded sessions; A only initiates and B only responds; attacker plays a dishonest robot C whose key is trusted |
| `handshake.pv` | H2 If B completes with A, A completed with B on the same S | as above |
| `handshake.pv` | H3 If A completes with B, B took part in the same run (same gˣ, gʸ) | as above; full key confirmation for A is *not* claimed |
| `record.pv` | R1 A critical command sent at Level 3 stays secret | fresh secret S per session (the H1 property); every Level-1 key given to the attacker |
| `record.pv` | R2, R3 Critical and coordination messages are accepted only with the type, level and payload that were sent (non-injective agreement) | as above |
| `record.pv` | R4, R5 A critical message is never accepted at Level 1 or 2 | as above |
| ablations | Removing per-level keys and header binding, or removing the receiver policy, produces attacks | same models with one defence removed |

## 2. Abstractions: how the models differ from the implementation

| Implementation feature | In the model |
|---|---|
| EDHOC CBOR encoding, connection identifiers, cipher-suite negotiation, error messages, EAD | Omitted. Transcript hashes are tuples; identities are public keys. |
| KEYSTREAM_2 XOR encryption | Symmetric encryption `senc` |
| EDHOC_Extract / EDHOC_KDF / Exporter, Ascon-CXOF128 | One-way functions (random-oracle-like) |
| Ascon-AEAD128, AES-CCM | Perfect AEAD (`aenc` / `adec`) |
| 64-bit truncated tags at Level 1 | Not modelled. Instead the whole Level-1 key is given to the attacker, which is stronger. |
| Sequence numbers, replay window, partial-sequence reconstruction | Not modelled. Sequence numbers are fresh names, so replay protection is **not** proved and agreement is non-injective. |
| Level-1/2 key updates (epochs), key-phase bit | Not modelled; one key per level per session |
| Decryption-failure limit (SP 800-232 R5) | Not modelled |
| Controller, threat estimator, governor, low-battery rule | Not modelled. The attacker chooses the (level, type) the sender uses, which covers *any* controller output that respects MinLevel. |
| Group keys, revocation, Ed25519 broadcasts | Not modelled (not implemented either; `docs/SECURITY_SPEC.md` §12) |
| Make-before-break re-keying, reboots, counter persistence | Not modelled |
| Robots acting as both initiator and responder | Not modelled (roles fixed to A initiator, B responder) |
| Composition of handshake and record layer | Argued, not proved: `record.pv` assumes the fresh secret S that `handshake.pv` proves secret |

## 3. Not established by the formal verification

- **Correctness of the Python implementation.** ProVerif does not check code.
- Computational security (the models are symbolic), concrete bounds, and the security of Ascon, X25519 or SHA-256 themselves.
- Replay protection, forward secrecy at epoch granularity, and the R5 failure limit.
- Side-channel resistance. Apart from the tag comparison, the Python code is not constant-time, and the vendored Ascon reference code is not hardened.
- Availability: denial of service, jamming, channel contention.
- Anything about a real deployment: radios, MCUs, firmware, key storage, provisioning procedures.

## 4. Evidence for the implementation instead

| Evidence | What it shows |
|---|---|
| 1,089 official Ascon-AEAD128 KATs, XOF/CXOF KATs, RFC 7748 X25519 vectors (`tests/test_crypto_vectors.py`) | The primitives compute the standard functions |
| RFC 9529 Section 3 trace reproduced byte for byte; interoperability with *lakers* in both roles (`tests/test_edhoc.py`) | EDHOC method 3 matches the standard and an independent implementation |
| Session tests: level rewriting, forged low-level critical frames, bit flips, replays, unknown key IDs, 40 % loss with reordering, sequence wrap, key update with lost frames, decryption-failure limit (`tests/test_session.py`) | The record layer behaves as specified on these inputs |
| S3 attack harness (`results/downgrade_attack.py`): 7 attacks × 500 attempts against the real `Session`, with and without each defence | The implemented defences stop relabelling, leaked-key forgery and replay, and removing either defence lets specific attacks through, matching the ProVerif ablations |
| Exhaustive controller check (`controller_invariant_check.py`) | MinLevel invariant and monotonicity hold on a 0.01 grid (1,030,301 points) |

Tests show behaviour on the inputs tried. They are not proofs.
