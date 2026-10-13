# BAN-logic derivation for the ACES-V2 handshake (EDHOC method 3)

This derivation complements the ProVerif proofs in `handshake.pv` and `record.pv`. BAN logic shows *why* each side ends up believing in a shared session key. It cannot express forward secrecy, secrecy against an active attacker, or downgrade resistance. Those properties are established by ProVerif only (see `RESULTS.md`).

## Notation

| Symbol | Meaning |
|---|---|
| P ⊨ X | P believes X |
| P ◁ X | P sees (receives) X |
| P ∼ X | P once said X |
| #(X) | X is fresh |
| P ↔ᴷ Q | K is a good key shared only by P and Q (and principals they trust) |
| →ᵍʳ Q | gʳ is Q's static Diffie-Hellman public key |
| ⟨X⟩ₖ | X authenticated with key K (MAC) |
| {X}ₖ | X encrypted with key K |

Principals: initiator **I** (static key i, public gⁱ), responder **R** (static key r, public gʳ).

## Idealised protocol

The idealisation follows RFC 9528. Transcript hashes TH₂, TH₃, TH₄ bind every earlier message, and KDF is EDHOC_KDF / EDHOC_Exporter.

- **M1** I → R: gˣ
- **M2** R → I: gʸ, {R, ⟨R, TH₂⟩_K₂ₘ}_KS₂
  - K₂ₘ = KDF(gˣʸ, gʳˣ, TH₂) (PRK_3e2m)
  - KS₂ = KDF(gˣʸ, TH₂) (KEYSTREAM_2)
- **M3** I → R: {I, ⟨I, TH₃⟩_K₃ₘ}_K₃
  - K₃ₘ = KDF(gˣʸ, gʳˣ, gⁱʸ, TH₃) (PRK_4e3m)
  - K₃ = KDF(K₂ₘ, TH₃)
- **Session secret:** S = KDF(K₃ₘ, TH₄) (PRK_out, then the ACES-V2 exporter)

## Assumptions

| # | Assumption | Basis |
|---|---|---|
| A1 | I ⊨ →ᵍʳ R | R's raw public key is pre-provisioned in I's trusted table (Section 3.2 of the proposal) |
| A2 | R ⊨ →ᵍⁱ I | same, for I's key |
| A3 | I ⊨ #(x), R ⊨ #(y) | fresh ephemeral keys per handshake |
| A4 | I ⊨ #(gˣ), R ⊨ #(gʸ) | follows from A3 |
| A5 | Only R knows r; only I knows i; only the generator knows x or y | key secrecy (CDH assumption) |
| A6 | KDF and MAC are one-way and unforgeable | random-oracle / PRF assumption |

**DH key rule (BAN extension for Diffie-Hellman).** If P ⊨ →ᵍᵠ Q, P chose a fresh exponent e, and K = KDF(gᵉᵠ, …), then P ⊨ P ↔ᴷ Q. Only someone holding e or q can compute K. This is the usual extension used when BAN logic is applied to Diffie-Hellman protocols. It is an assumption, not a classic BAN rule.

## Derivation for the initiator

1. I generated x (A3) and receives M2: I ◁ gʸ, {R, ⟨R, TH₂⟩_K₂ₘ}_KS₂.
2. From A1, A3 and the DH key rule applied to gʳˣ: **I ⊨ I ↔^K₂ₘ R**. K₂ₘ also depends on gˣʸ, which binds it to this run.
3. I decrypts M2 and sees ⟨R, TH₂⟩_K₂ₘ. Message-meaning rule (shared key): I ⊨ I ↔^K₂ₘ R and I ◁ ⟨X⟩_K₂ₘ ⊢ **I ⊨ R ∼ (R, TH₂)**.
4. TH₂ contains H(M1), which contains the fresh gˣ (A4), so I ⊨ #(TH₂). Nonce-verification: **I ⊨ R ⊨ (R, TH₂)**. R is alive in *this* run. This is ProVerif property H3.
5. I computes gⁱʸ from its static key and the gʸ it received, then K₃ₘ and S. S depends on gʳˣ, which only R can also compute (A5), and on the fresh x. By the DH key rule: **I ⊨ I ↔ˢ R** (goal G1).

## Derivation for the responder

6. R generated y (A3) and receives M3: R ◁ {I, ⟨I, TH₃⟩_K₃ₘ}_K₃.
7. From A2, A3 and the DH key rule applied to gⁱʸ: **R ⊨ R ↔^K₃ₘ I**.
8. Message-meaning on ⟨I, TH₃⟩_K₃ₘ: **R ⊨ I ∼ (I, TH₃)**.
9. TH₃ contains TH₂, which contains the fresh gʸ (A4), so R ⊨ #(TH₃). Nonce-verification: **R ⊨ I ⊨ (I, TH₃)**.
10. S = KDF(K₃ₘ, TH₄), with TH₄ fully determined by TH₃ and M3. Therefore **R ⊨ R ↔ˢ I** (goal G2).
11. I said MAC₃ under K₃ₘ, from which S follows deterministically, and the message is fresh. Hence **R ⊨ I ⊨ I ↔ˢ R** (goal G3, key confirmation for R). This is ProVerif property H2.

## Key confirmation for the initiator

12. After M3 alone, I has no evidence that R derived S, so G4 (I ⊨ R ⊨ I ↔ˢ R) does **not** hold yet.
13. G4 is reached when I accepts R's first ACES-V2 frame. That frame is AEAD-protected under a key derived from S, and its header is authenticated: message-meaning plus freshness of S (it depends on the fresh x) give **I ⊨ R ⊨ I ↔ˢ R**. EDHOC message_4 would give the same result. ACES-V2 omits it to save one message.

## Summary

| Goal | Statement | Reached after |
|---|---|---|
| G1 | I ⊨ I ↔ˢ R | M2 (step 5) |
| G2 | R ⊨ R ↔ˢ I | M3 (step 10) |
| G3 | R ⊨ I ⊨ I ↔ˢ R | M3 (step 11) |
| G4 | I ⊨ R ⊨ I ↔ˢ R | first authenticated ACES-V2 frame from R (step 13) |

**Limitations.** BAN logic assumes perfect cryptography. It also needs the DH key rule above, which is not part of classic BAN, and it says nothing about secrecy against an active attacker, compromise of long-term keys, or multi-session interleavings. Those are covered by ProVerif.
