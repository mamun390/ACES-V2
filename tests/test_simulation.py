"""Sanity tests for the swarm simulator (small, fast configurations)."""
import numpy as np
import pytest

from simulation import params as P, radio
from simulation.engine import Simulation
from simulation.params import SimConfig
from simulation.protocols import PROFILES


def run(name, **kw):
    cfg = SimConfig(**{"n_robots": 10, "duration": 20.0, "warmup": 5.0, "seed": 3, **kw})
    sim = Simulation(cfg, PROFILES[name])
    return sim, sim.run()


def test_prr_monotone_and_sensitivity():
    snr = np.linspace(-5, 10, 50)
    p = radio.prr(10 ** (snr / 10), 30)
    assert np.all(np.diff(p) >= -1e-12)
    # CC2420 sensitivity: -95 dBm gives about 1 % PER for a 20-byte PSDU
    s = radio.dbm_to_mw(-95.0) / radio.dbm_to_mw(P.NOISE_FLOOR_DBM)
    assert radio.prr(s, 20 + P.PHY_OVERHEAD)[0] > 0.97


def test_comm_range_reasonable():
    assert 150 < radio.comm_range(100) < 300


def test_deterministic_for_same_seed():
    _, a = run("ACES-V2")
    _, b = run("ACES-V2")
    assert a == b


def test_security_overhead_accounting():
    sim, _ = run("B3 Static Ascon L3")
    assert sim.m["sec_bytes"] > 0
    assert sim.m["sec_bytes"] % 22 == 0          # every data frame carries exactly 22 B at Level 3
    assert sim.m["sec_bytes"] < sim.m["bytes_data"]


def test_aces_uses_less_security_overhead_than_static_l3():
    _, aces = run("ACES-V2")
    _, b3 = run("B3 Static Ascon L3")
    assert aces["sec_share_of_bytes"] < b3["sec_share_of_bytes"]


def test_minlevel_floor_respected_but_not_by_qlearning():
    _, aces = run("ACES-V2", duration=40.0)
    assert aces["below_min_level_sent"] == 0
    _, q = run("B4 Q-learning", duration=40.0)
    assert q["share_L1_cls3"] + q["share_L2_cls3"] > 0 or q["below_min_level_sent"] > 0


def test_dos_raises_threat_and_escalates():
    kw = dict(n_attackers=2, dos_rate=40.0, duration=40.0)
    _, calm = run("ACES-V2", duration=40.0)
    _, aces = run("ACES-V2", **kw)
    assert aces["forged_rejected"] > 0
    assert aces["mean_tau"] > 0.3 > calm["mean_tau"]
    assert aces["share_L3_cls1"] > calm["share_L3_cls1"]


def test_governor_caps_escalation_with_tight_budget():
    import dataclasses
    kw = dict(n_attackers=2, dos_rate=40.0, duration=40.0)
    tight = dataclasses.replace(PROFILES["ACES-V2"], extra={"rho": 0.001})
    cfg = SimConfig(n_robots=10, duration=40.0, warmup=5.0, seed=3, n_attackers=2, dos_rate=40.0)
    capped = Simulation(cfg, tight).run()
    _, nogov = run("A3 no governor", **kw)
    assert capped["share_L3_cls1"] < nogov["share_L3_cls1"]
    assert capped["below_min_level_sent"] == 0
