# 📋 Work Plan: ACES-V2 Research & Publication Roadmap

---

## 1. Project Title & Target Venue
* **Working Title:** *"An Energy-Aware, Downgrade-Resilient Adaptive Cryptographic Protocol for Multi-Robot Swarms Using Formally Verified Key-Compaction and Ascon-AEAD128"*
* **Target Journal:** *PLOS ONE* (Section: Computer and Information Science / Cyber-Physical Systems & Robotics)
* **Secondary Venues:** *IEEE Internet of Things Journal* / *IEEE Transactions on Dependable and Secure Computing (TDSC)*

---

## 2. Standardized Architectural Foundation (Option A)
* **Asymmetric Key Exchange:** X25519 (RFC 7748) / EDHOC-style (RFC 9528)
* **Authenticated Encryption:** Ascon-AEAD128 (NIST SP 800-232, August 2025)
* **Core Novelty:** Formally verified downgrade-resistant adaptive controller, dynamic frame compaction, and denial-of-sleep dampening for multi-robot swarms.

---

## 3. Directory Layout

```
e:/R_1/
├── protocol/
│   ├── ascon_aead.py           # NIST SP 800-232 Ascon-AEAD128 Core
│   ├── x25519_manager.py       # X25519 ECDH & HKDF Key Exchange
│   ├── adaptive_controller.py  # Fuzzy Logic Engine + Priority Invariant
│   ├── framing_manager.py      # Authenticated Level Binding & Header Compaction
│   └── experimental_chaos.py   # Optional Experimental 2D Integer Map (Appendix)
├── simulation/
│   ├── robot_node.py           # Swarm Node State Machine & Radio Transceiver
│   ├── energy_model.py         # Calibrated Physical Compute + Radio Energy Equations
│   ├── network_simulator.py    # Ad-hoc Mesh, RF Fading, 1-Hop Spatial Clustering
│   └── attack_simulator.py     # Downgrade, Replay, MITM, DoS Attack Suites
├── comparison/
│   ├── baseline_edhoc_oscore.py# IETF EDHOC + OSCORE Baseline
│   ├── baseline_x25519_chacha.py# X25519 + ChaCha20-Poly1305 Baseline
│   ├── baseline_static_ascon.py# Static Ascon-AEAD128 Baseline
│   ├── baseline_q_learning.py  # Premakumari Q-Learning Adaptive Baseline
│   └── benchmark_runner.py     # Automated Benchmark Execution Harness
├── verification/
│   ├── aces_downgrade_model.pv # ProVerif Formal Pi-Calculus Model
│   ├── ban_logic_proof.md      # Step-by-Step Mathematical Derivations
│   └── proverif_logs/          # Generated Verification Output Logs
├── results/
│   ├── generate_figures.py     # Publication-Quality Plotter (PDF/PNG)
│   ├── figures/                # Vector Figures
│   └── data/                   # Raw Benchmark CSVs
├── paper/
│   └── manuscript.md           # Full PLOS ONE Formatted Article
├── papers/                     # Reference PDFs
├── final_proposal.md           # Detailed Research Proposal
├── final_proposal.pdf          # Formatted Proposal PDF
├── requirements.txt            # Python Dependencies
└── build_perfect_pdfs.py       # Headless Automated PDF Builder
```

---

## 4. Phase-by-Phase Roadmap (Realistic 3–4 Month Timeline)

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ Month 1: Protocol Architecture, Primitives & ProVerif Formal Verification              │
│ • Phase 1.1: Implement Ascon-AEAD128 (NIST SP 800-232) and X25519 key derivation       │
│ • Phase 1.2: Implement Adaptive Fuzzy Controller with Asymmetric Priority Invariant   │
│ • Phase 1.3: Draft and execute ProVerif applied pi-calculus model proving downgrade    │
│              resistance and payload secrecy under Dolev-Yao threat model               │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ Month 2: Multi-Robot Swarm Simulator & Energy Calibration                              │
│ • Phase 2.1: Implement discrete-event mesh network simulator (N = 10 to 100 robots)    │
│ • Phase 2.2: Calibrate energy model (first-principles compute + radio physical split)  │
│ • Phase 2.3: Implement adversarial attack suites (forced downgrade, replay, jamming)   │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ Month 3: Baseline Implementations & Comparative Benchmarking                           │
│ • Phase 3.1: Implement baselines: EDHOC+OSCORE, X25519+ChaCha20, Static Ascon, Q-Learn │
│ • Phase 3.2: Run Monte Carlo trials (n = 50 runs per scenario) across payloads & drops │
│ • Phase 3.3: Statistical data extraction, latency/energy breakdown, 95% confidence int │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ Month 4: Paper Writing, Figure Generation & Submission Preparation                     │
│ • Phase 4.1: Generate high-resolution publication charts (energy split, survival curve)│
│ • Phase 4.2: Draft PLOS ONE manuscript (Intro, Related Work, Method, Proofs, Results)  │
│ • Phase 4.3: Peer-review internal audit, compile final PDF, and prepare open data repo │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Primary Benchmark Comparison Matrix

| Baseline Protocol | Representation | Metrics Evaluated |
| :--- | :--- | :--- |
| **IETF EDHOC (RFC 9528) + OSCORE** | Gold standard lightweight IETF protocol for constrained IoT. | Handshake latency, header size, radio energy. |
| **X25519 + ChaCha20-Poly1305** | Standard high-speed classical hybrid (RFC 8439). | Computational throughput, CPU cycles, RAM footprint. |
| **Static Ascon-AEAD128 (SP 800-232)**| NIST lightweight standard running with fixed parameters. | Dynamic energy savings from adaptive level tuning. |
| **Q-Learning Adaptive Model** | Machine learning adaptive encryption (Premakumari et al., 2025). | Decision-making overhead, convergence, memory usage. |
| **ACES-V2 (Proposed)** | Formally verified adaptive framework with frame compaction. | Compute vs. radio energy breakdown, swarm survival time. |
