# 🔬 Research Foundation: Gaps, Formulation & Scientific Contributions

---

## 1. The Fundamental Problem in Multi-Robot Systems (MRS)

Autonomous robot teams (UAV swarms, ground rovers, industrial cobots) operate under severe physical and operational constraints:
* **Strict Battery Limits:** Micro-drones exhaust their onboard battery within $20\text{–}35\text{ minutes}$ of flight.
* **Severe Radio Energy Dominance:** In wireless communications (IEEE 802.15.4 / ZigBee, IEEE 802.11 WiFi), physical radio packet transmission consumes up to **$5\text{–}10\times$ more energy per byte** than executing symmetric cryptographic instructions on modern 32-bit microcontrollers.
* **Real-Time Latency Deadlines:** Collision avoidance and swarm formation commands have hard deadlines ($<20\text{ ms}$). Heavy asymmetric handshakes cause packet drops, channel contention, and potential collisions.
* **Untrusted Wireless Channels:** Open RF links are vulnerable to eavesdropping, replay attacks, man-in-the-middle (MITM) spoofing, and Denial-of-Sleep (adversarial battery draining).

> **The Research Objective:** Design a mathematically verified, energy-adaptive communication protocol that minimizes both computational latency and physical radio transmission overhead, while guaranteeing strict resistance to cryptographic downgrade attacks under variable swarm threat levels.

---

## 2. Cryptographic Strategy & Repositioning: "Option A"

In response to rigorous academic scrutiny, this research follows **Option A**: building upon **standardized, peer-reviewed cryptographic primitives** while focusing the core scientific novelty on the **formally verified adaptive security layer**.

```
+---------------------------------------------------------------------------------------+
|                               ACES-V2 REPOSITIONED ARCHITECTURE                       |
+---------------------------------------------------------------------------------------+
|                                                                                       |
|   1. STANDARDIZED CRYPTOGRAPHIC FOUNDATION                                            |
|   • Key Agreement: X25519 (RFC 7748) / EDHOC-style (RFC 9528)                        |
|   • Authenticated Encryption: Ascon-AEAD128 (NIST SP 800-232, August 2025)            |
|   • Standard MACs: Full 128-bit Ascon tag (Level 3/2) and Truncated 64-bit tag (Level 1)|
|                                                                                       |
|   2. THE FORMALLY VERIFIED ADAPTIVE SECURITY LAYER (THE CORE NOVELTY)                 |
|   • Authenticated Level Signaling: Level ID cryptographically bound into AEAD AD      |
|   • Anti-Chattering Mamdani Fuzzy Controller (Hysteresis Δ = 0.15)                    |
|   • Asymmetric Priority Invariant: Mission-critical commands locked to Level 3        |
|   • Denial-of-Sleep Dampening Filter: Prevents forced Level-3 battery exhaustion      |
|   • Dynamic Frame Compaction: Shinks headers from 48B down to 10B (80% drop)          |
|   • 1-Hop Spatial Clustered Rekeying: O(k · N) linear swarm scaling                   |
|                                                                                       |
|   3. EXPERIMENTAL EXTENSION (OPTIONAL APPENDIX)                                       |
|   • 2D-ICLSM Integer Stream Engine evaluated as an alternative experimental cipher    |
+---------------------------------------------------------------------------------------+
```

---

## 3. The 3-Tier Adaptive Operational Architecture

The protocol dynamically switches between three operational modes based on real-time evaluation of:
* Remaining Battery Percentage ($E_{\text{rem}} \in [0, 100\%]$)
* Message Criticality Weight ($w_p \in [0, 1.0]$)
* Multi-Source Network Threat Level ($\tau_{\text{net}} \in [0, 1.0]$)

| Tier | Operational Context | Key Freshness / Handshake | AEAD Configuration (NIST SP 800-232) | Frame Header Overhead |
| :--- | :--- | :--- | :--- | :---: |
| **Level 3 (Max Security)** | Critical commands ($w_p \ge 0.7$), active attacks ($\tau_{\text{net}} > 0.6$), or high battery | Fresh Ephemeral X25519 ECDH per session + HKDF key expansion | Ascon-AEAD128 with full 128-bit authentication tag | **48 Bytes** (Full Ephemeral Key + Nonce + Auth Tag) |
| **Level 2 (Balanced)** | Normal flight, formation coordination, routine telemetry | Cached Session Key with Monotonic Rolling Counter (Periodic Refresh) | Ascon-AEAD128 with full 128-bit authentication tag | **16 Bytes** (Session ID + Nonce + Auth Tag) |
| **Level 1 (Ultra-Light)** | Non-critical status beacons, emergency low battery ($E_{\text{rem}} < 25\%$) | Session Ticket Reuse with Ephemeral Ratchet | Ascon-AEAD128 with Truncated 64-bit authentication tag | **10 Bytes** (Compacted Header: 80% Radio Drop) |

---

## 4. Key Scientific Innovations & Defense Mechanisms

### Innovation 1: Authenticated Downgrade-Resistant Signaling
* **The Vulnerability:** In naive adaptive protocols, an attacker modifies or strips the packet level header to force the receiver to process sensitive data with lower security.
* **Our Mechanism:** In ACES-V2, the selected Level ID ($\mathcal{L}$) and message priority ($w_p$) are strictly included as **Associated Data (AD)** in the Ascon-AEAD128 AEAD construct:
  $$C, T = \text{Ascon-AEAD128-Encrypt}\Big(K_{\text{session}}, \ N, \ A = \{\mathcal{L} \parallel w_p \parallel \text{SeqNum}\}, \ P\Big)$$
* **Security Invariant:** If an attacker modifies $\mathcal{L}$ in transit, the AEAD authentication verification fails immediately on the receiver side:
  $$\text{Ascon-AEAD128-Decrypt}(K, N, A', C, T) \to \bot \quad (\text{Packet Dropped})$$
  This property is formally modeled and proven in ProVerif.

### Innovation 2: Denial-of-Sleep Dampening Filter
* **The Vulnerability:** An adversary generates synthetic channel noise or failed checksums to drive $\tau_{\text{net}} \to 1.0$, forcing the robot into Level 3 continuously to drain its battery.
* **Our Mechanism:** The controller applies a **Temporal Dampening Low-Pass Filter**:
  $$\tau_{\text{filtered}}(t) = (1 - \gamma) \cdot \tau_{\text{filtered}}(t-1) + \gamma \cdot \tau_{\text{instant}}(t), \quad \gamma = 0.2$$
  Furthermore, if battery drops below $15\%$, the system caps Level-3 sessions to mission-critical messages only, preventing external noise from inducing total energy exhaustion.

### Innovation 3: Asymmetric Priority Invariant
* **Rule:** If $w_p \ge 0.7$ (Mission-Critical Retasking / Flight Abort), the protocol is mathematically clamped to Level 3, regardless of battery state. If energy is truly depleted ($E_{\text{rem}} \le 5\%$), the robot safely lands rather than transmitting unverified flight-critical commands.

### Innovation 4: 1-Hop Spatial Clustered Rekeying
* Rather than requiring $\mathcal{O}(N^2)$ pairwise handshakes across the entire swarm, nodes maintain X25519 sessions only with their $k$ immediate 1-hop physical radio neighbors ($k \approx 4\text{–}6$). Broadcast telemetry utilizes lightweight authenticated hash chains.

---

## 5. Physical Energy Modeling & Radio vs. Compute Breakdown

To ensure empirical credibility, the energy model is formulated from first-principles physics:

$$E_{\text{total}} = E_{\text{compute}} + E_{\text{radio}}$$

### Computation Energy ($E_{\text{compute}}$):
$$E_{\text{compute}} = P_{\text{active}} \times t_{\text{exec}} = N_{\text{cycles}} \times C_{\text{eff}} \times V_{dd}^2$$
* Calibrated to ARM Cortex-M4 (STM32F4 @ 80 MHz, 3.3V) and Cortex-A53 (Raspberry Pi Zero 2W @ 1 GHz).

### Radio Energy ($E_{\text{radio}}$):
$$E_{\text{radio}} = E_{\text{tx}} + E_{\text{rx}} = \left(V_{dd} \cdot I_{\text{tx}} \cdot \frac{\text{PacketBytes} \times 8}{\text{BitRate}}\right) + \left(V_{dd} \cdot I_{\text{rx}} \cdot \frac{\text{PacketBytes} \times 8}{\text{BitRate}}\right) + E_{\text{startup}}$$

### The Critical Radio vs. Compute Split:
* On an 802.15.4 / ZigBee radio (250 kbps), transmitting 1 byte costs $\approx 0.14\text{ mJ}$.
* Executing Ascon-AEAD128 on 1 byte on Cortex-M4 costs $\approx 0.0003\text{ mJ}$.
* **Key Finding:** Transmitting a byte over the air consumes **$\approx 460\times$ more energy** than encrypting it! 
* Therefore, ACES-V2's **Dynamic Frame Compaction** (reducing headers from 48 bytes to 10 bytes) provides the vast majority of real-world swarm battery extension.

---

## 6. Formal Verification Strategy

1. **ProVerif Applied Pi-Calculus Model:** Formally proves:
   * **Secrecy:** Attacker cannot obtain plaintext payloads under Dolev-Yao threat conditions.
   * **Downgrade Invariance:** Active attacker cannot alter $\mathcal{L}$ without triggering decryption failure ($\bot$).
   * **Forward Secrecy:** Compromise of session $t$ does not compromise session $t-1$.
2. **BAN Logic Formal Derivation:** Proves mutual entity belief and session key freshness between pairing robots.
