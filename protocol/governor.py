"""Denial-of-sleep governor (proposal Section 4.6).

Bounds that a sustained attacker cannot push past:
  1. escalation budget: extra bytes sent above the policy minimum <= rho * mission budget
  2. low-battery rule: below 15 % battery only critical traffic may be escalated
  3. handshake rate limit per neighbour (allow_handshake)
(Cheap early rejection of forged frames is in session.py.)

Status: 1 and 2 are used by the simulator (simulation/protocols.py) and evaluated in S10.
3 is implemented and unit-tested but NOT called by the simulator, which does not model
handshake-flooding attacks.
"""
from collections import defaultdict, deque

from .policy import MsgClass

RHO = 0.10
HANDSHAKES_PER_MIN = 2
LOW_BATTERY = 0.15


class Governor:
    def __init__(self, mission_budget: float, rho: float = RHO, handshakes_per_min: int = HANDSHAKES_PER_MIN):
        self.budget = rho * mission_budget
        self.spent = 0.0
        self.granted = 0
        self.denied_budget = 0
        self.denied_low_battery = 0
        self.handshakes_per_min = handshakes_per_min
        self._handshakes = defaultdict(deque)

    @property
    def budget_left(self) -> float:
        return max(0.0, self.budget - self.spent)

    def allow_escalation(self, battery: float, cls: MsgClass, extra_cost: float) -> bool:
        """May a message be sent above its MinLevel? Charges the cost if allowed."""
        if battery < LOW_BATTERY and cls != MsgClass.CRITICAL:
            self.denied_low_battery += 1
            return False
        if extra_cost > self.budget_left:
            self.denied_budget += 1
            return False
        self.spent += extra_cost
        self.granted += 1
        return True

    def allow_handshake(self, peer: int, now: float) -> bool:
        q = self._handshakes[peer]
        while q and now - q[0] >= 60.0:
            q.popleft()
        if len(q) >= self.handshakes_per_min:
            return False
        q.append(now)
        return True

    def apply(self, desired_level: int, min_level: int, battery: float, cls: MsgClass, cost_per_level: float) -> int:
        """Return the level actually used: desired if the governor allows, else the policy minimum."""
        if desired_level <= min_level:
            return min_level
        extra = (desired_level - min_level) * cost_per_level
        return desired_level if self.allow_escalation(battery, cls, extra) else min_level
