"""Adaptive level controller (proposal Section 4.5).

Zero-order Takagi-Sugeno fuzzy inference over battery E_rem, priority w_p and filtered
threat tau: 3 terms per input forming Ruspini partitions (memberships sum to 1), 27 rules
with consequents 1..3, product AND, weighted average. This gives a score Omega in [1, 3]
that is monotone non-decreasing in threat and in priority by construction.

(A Mamdani/centroid version was rejected: the exhaustive 0.01-grid check in
verification/controller_invariant_check.py found 636 steps where a higher threat or
priority selected a lower level.)

A hysteresis selector turns Omega into a level: raising the level is immediate; lowering it
needs Omega below (threshold - DELTA) for DWELL_S seconds. The final level is
max(controller level, MinLevel(type)) - see policy.sender_level.
"""
from itertools import product

BATTERY_RTL = 0.05      # intended mission-level trigger (return-to-launch / safe landing); NOT used by the
                        # protocol code or the simulator - documented interface only (docs/SECURITY_SPEC.md)
THRESHOLDS = (1.5, 2.5)  # Omega boundaries between levels 1|2 and 2|3
DELTA = 0.15
DWELL_S = 5.0


def trap(x, a, b, c, d):
    if x < a or x > d:
        return 0.0
    if b <= x <= c:
        return 1.0
    return (x - a) / (b - a) if x < b else (d - x) / (d - c)


def tri(x, a, b, c):
    return trap(x, a, b, b, c)


BATTERY = {
    "low": lambda x: trap(x, -1, 0, 0.2, 0.5),
    "medium": lambda x: tri(x, 0.2, 0.5, 0.8),
    "high": lambda x: trap(x, 0.5, 0.8, 1, 2),
}
PRIORITY = {
    "routine": lambda x: trap(x, -1, 0, 0.2, 0.5),
    "normal": lambda x: tri(x, 0.2, 0.5, 0.8),
    "critical": lambda x: trap(x, 0.5, 0.8, 1, 2),
}
THREAT = {
    "low": lambda x: trap(x, -1, 0, 0.2, 0.5),
    "elevated": lambda x: tri(x, 0.2, 0.5, 0.8),
    "high": lambda x: trap(x, 0.5, 0.8, 1, 2),
}

_P_BASE = {"routine": 1, "normal": 2, "critical": 3}
_T_ADJ = {"low": 0, "elevated": 1, "high": 2}
_B_ADJ = {"low": -1, "medium": 0, "high": 0}

# 27 rules: (battery term, priority term, threat term) -> consequent level
RULES = {
    (b, p, t): max(1, min(3, _P_BASE[p] + _T_ADJ[t] + _B_ADJ[b]))
    for b, p, t in product(BATTERY, PRIORITY, THREAT)
}


def fuzzy_score(battery: float, priority: float, threat: float) -> float:
    """Return the crisp score Omega in [1, 3] (weighted average of rule consequents)."""
    mb = {k: f(battery) for k, f in BATTERY.items()}
    mp = {k: f(priority) for k, f in PRIORITY.items()}
    mt = {k: f(threat) for k, f in THREAT.items()}
    num = den = 0.0
    for (b, p, t), out in RULES.items():
        w = mb[b] * mp[p] * mt[t]
        num += w * out
        den += w
    return num / den if den > 0 else 2.0


def raw_level(omega: float) -> int:
    return 1 if omega < THRESHOLDS[0] else 2 if omega < THRESHOLDS[1] else 3


class LevelSelector:
    """Hysteresis + dwell time; one instance per link."""

    def __init__(self, initial: int = 2, delta: float = DELTA, dwell_s: float = DWELL_S):
        self.level = initial
        self.delta = delta
        self.dwell_s = dwell_s
        self._below_since = None

    def update(self, omega: float, now: float) -> int:
        target = raw_level(omega)
        if target > self.level:            # raise immediately
            self.level, self._below_since = target, None
        elif target < self.level:
            boundary = THRESHOLDS[self.level - 2]  # boundary below the current level
            if omega < boundary - self.delta:
                if self._below_since is None:
                    self._below_since = now
                if now - self._below_since >= self.dwell_s:
                    self.level, self._below_since = self.level - 1, None
            else:
                self._below_since = None
        else:
            self._below_since = None
        return self.level
