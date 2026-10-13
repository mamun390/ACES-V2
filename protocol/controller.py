"""Adaptive level controller (proposal Section 4.5).

Mamdani fuzzy inference over battery E_rem, priority w_p and filtered threat tau
(3 terms each, 27 rules, min/max inference, centroid defuzzification) gives a score
Omega in [1, 3]. A hysteresis selector turns Omega into a level: raising the level is
immediate; lowering it needs Omega below (threshold - DELTA) for DWELL_S seconds.
The final level is max(controller level, MinLevel(type)) - see policy.sender_level.

Note: the centroid score is not strictly monotone in threat or priority (dips up to ~0.16
on a 0.05 grid), but the quantised level is monotone (checked in tests).
"""
from itertools import product

BATTERY_RTL = 0.05      # at or below: return-to-launch / safe landing instead of weakening security
THRESHOLDS = (1.5, 2.5)  # Omega boundaries between levels 1|2 and 2|3
DELTA = 0.15
DWELL_S = 5.0
_GRID = [1.0 + 2.0 * i / 200 for i in range(201)]


def trap(x, a, b, c, d):
    if x < a or x > d:
        return 0.0
    if b <= x <= c:
        return 1.0
    return (x - a) / (b - a) if x < b else (d - x) / (d - c)


def tri(x, a, b, c):
    return trap(x, a, b, b, c)


BATTERY = {
    "low": lambda x: trap(x, -1, 0, 0.15, 0.35),
    "medium": lambda x: tri(x, 0.2, 0.5, 0.8),
    "high": lambda x: trap(x, 0.65, 0.85, 1, 2),
}
PRIORITY = {
    "routine": lambda x: trap(x, -1, 0, 0.2, 0.4),
    "normal": lambda x: tri(x, 0.25, 0.5, 0.75),
    "critical": lambda x: trap(x, 0.6, 0.8, 1, 2),
}
THREAT = {
    "low": lambda x: trap(x, -1, 0, 0.2, 0.4),
    "elevated": lambda x: tri(x, 0.3, 0.5, 0.7),
    "high": lambda x: trap(x, 0.6, 0.8, 1, 2),
}
OUTPUT = {
    1: lambda x: tri(x, 0.0, 1.0, 2.0),
    2: lambda x: tri(x, 1.5, 2.0, 2.5),
    3: lambda x: tri(x, 2.0, 3.0, 4.0),
}

_P_BASE = {"routine": 1, "normal": 2, "critical": 3}
_T_ADJ = {"low": 0, "elevated": 1, "high": 2}
_B_ADJ = {"low": -1, "medium": 0, "high": 0}

# 27 rules: (battery term, priority term, threat term) -> output level
RULES = {
    (b, p, t): max(1, min(3, _P_BASE[p] + _T_ADJ[t] + _B_ADJ[b]))
    for b, p, t in product(BATTERY, PRIORITY, THREAT)
}


def fuzzy_score(battery: float, priority: float, threat: float) -> float:
    """Return the crisp score Omega in [1, 3]."""
    mb = {k: f(battery) for k, f in BATTERY.items()}
    mp = {k: f(priority) for k, f in PRIORITY.items()}
    mt = {k: f(threat) for k, f in THREAT.items()}
    strength = {1: 0.0, 2: 0.0, 3: 0.0}
    for (b, p, t), out in RULES.items():
        w = min(mb[b], mp[p], mt[t])
        if w > strength[out]:
            strength[out] = w
    num = den = 0.0
    for x in _GRID:
        mu = max(min(strength[o], OUTPUT[o](x)) for o in (1, 2, 3))
        num += x * mu
        den += mu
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
