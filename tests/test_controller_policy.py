"""Controller safety invariant, hysteresis, threat estimator and governor."""
import itertools

from protocol import controller, policy
from protocol.governor import Governor
from protocol.policy import MsgClass
from protocol.threat import Evidence, ThreatEstimator

GRID = [i / 20 for i in range(21)]


def test_27_rules():
    assert len(controller.RULES) == 27


def test_safety_invariant_on_grid():
    """L_final >= MinLevel(type) for every input combination and every message type."""
    for e, w, t in itertools.product(GRID, GRID, GRID):
        lvl = controller.raw_level(controller.fuzzy_score(e, w, t))
        assert 1 <= lvl <= 3
        for msg_type in policy.MSG_TYPES:
            final = policy.sender_level(lvl, msg_type)
            assert final >= policy.min_level(msg_type)
            assert policy.receiver_accepts(final, msg_type)


def test_level_monotone_in_threat_and_priority():
    """More threat or higher priority never selects a lower level.

    The crisp score itself is not strictly monotone (centroid defuzzification; dips up to
    ~0.16 on this grid), but the quantised level is, which is the safety-relevant property.
    """
    lvl = lambda e, w, t: controller.raw_level(controller.fuzzy_score(e, w, t))
    for e in GRID:
        for w in GRID:
            levels = [lvl(e, w, t) for t in GRID]
            assert levels == sorted(levels)
        for t in GRID:
            levels = [lvl(e, w, t) for w in GRID]
            assert levels == sorted(levels)


def test_expected_corners():
    assert controller.raw_level(controller.fuzzy_score(0.9, 0.1, 0.0)) == 1   # routine, calm
    assert controller.raw_level(controller.fuzzy_score(0.9, 0.5, 0.0)) == 2   # coordination, calm
    assert controller.raw_level(controller.fuzzy_score(0.9, 0.9, 0.0)) == 3   # critical
    assert controller.raw_level(controller.fuzzy_score(0.9, 0.1, 1.0)) == 3   # routine under attack


def test_unknown_type_is_critical():
    assert policy.min_level(250) == 3


def test_hysteresis_no_chattering():
    sel = controller.LevelSelector(initial=2)
    boundary = controller.THRESHOLDS[0]
    switches, last = 0, sel.level
    for k in range(1000):                               # oscillate just around the 1|2 boundary
        omega = boundary + (0.05 if k % 2 else -0.05)
        lvl = sel.update(omega, now=k * 0.1)
        switches += lvl != last
        last = lvl
    assert switches == 0


def test_hysteresis_downgrade_after_dwell_and_immediate_upgrade():
    sel = controller.LevelSelector(initial=3)
    assert sel.update(1.0, 0.0) == 3
    assert sel.update(1.0, controller.DWELL_S - 0.1) == 3
    assert sel.update(1.0, controller.DWELL_S) == 2
    assert sel.update(2.9, controller.DWELL_S + 0.1) == 3


def test_threat_escalates_on_injection_not_on_jamming():
    est = ThreatEstimator()
    for _ in range(30):
        est.update(Evidence(noise_rise_db=20, cca_busy=0.9, loss_rate=0.0))
    assert est.tau < 0.1 and est.jamming > 0.9
    est = ThreatEstimator()
    for _ in range(30):
        est.update(Evidence(rx_rate_ratio=300, aead_fail_rate=0.3))
    assert est.tau > 0.9


def test_threat_filter_ignores_single_spike():
    est = ThreatEstimator()
    est.update(Evidence(aead_fail_rate=1.0, rx_rate_ratio=1000))
    assert est.tau < 0.25


def test_governor_budget_and_low_battery():
    g = Governor(mission_budget=100.0)          # 10 units of escalation budget
    assert g.apply(3, 1, battery=0.8, cls=MsgClass.ROUTINE, cost_per_level=4) == 3   # spends 8
    assert g.apply(3, 1, battery=0.8, cls=MsgClass.ROUTINE, cost_per_level=4) == 1   # budget exhausted
    g2 = Governor(mission_budget=100.0)
    assert g2.apply(2, 1, battery=0.10, cls=MsgClass.ROUTINE, cost_per_level=1) == 1
    assert g2.apply(3, 3, battery=0.10, cls=MsgClass.CRITICAL, cost_per_level=1) == 3


def test_governor_handshake_rate_limit():
    g = Governor(mission_budget=1.0)
    assert g.allow_handshake(5, 0) and g.allow_handshake(5, 10)
    assert not g.allow_handshake(5, 20)
    assert g.allow_handshake(5, 61)
