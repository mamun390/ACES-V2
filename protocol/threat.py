"""Threat estimation (proposal Section 4.6).

Evidence per observation window (all rates are fractions of received frames, or ratios):
  crypto: AEAD failures, replay-window hits, unknown key IDs
  mac:    receive-rate ratio vs. baseline, loss rate
  phy:    noise-floor rise, clear-channel busy ratio
Only crypto and MAC evidence drive level escalation. PHY-only evidence (jamming) is
reported separately and does not raise the level.

Default weights are placeholders until calibrated against data/calibration/attack_signatures*.csv.
"""
import math
from dataclasses import dataclass

GAMMA = 0.2


@dataclass
class Evidence:
    aead_fail_rate: float = 0.0
    replay_rate: float = 0.0
    unknown_kid_rate: float = 0.0
    rx_rate_ratio: float = 1.0
    loss_rate: float = 0.0
    noise_rise_db: float = 0.0
    cca_busy: float = 0.0


@dataclass
class Weights:
    aead_fail: float = 12.0
    replay: float = 8.0
    unknown_kid: float = 6.0
    rx_rate_log10: float = 1.5   # Ping DoS raised the mean receive rate 100-500x in the attack dataset
    loss: float = 2.0
    bias: float = 3.0
    noise_db: float = 0.4
    cca: float = 4.0
    phy_bias: float = 4.0


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


def injection_score(e: Evidence, w: Weights = Weights()) -> float:
    """Instant score from crypto + MAC evidence (drives escalation)."""
    x = (w.aead_fail * e.aead_fail_rate + w.replay * e.replay_rate + w.unknown_kid * e.unknown_kid_rate
         + w.rx_rate_log10 * math.log10(max(e.rx_rate_ratio, 1.0)) + w.loss * e.loss_rate - w.bias)
    return _sigmoid(x)


def jamming_score(e: Evidence, w: Weights = Weights()) -> float:
    """Instant PHY score (reported, never used for escalation)."""
    return _sigmoid(w.noise_db * e.noise_rise_db + w.cca * e.cca_busy - w.phy_bias)


class ThreatEstimator:
    """EWMA-filtered threat score tau used by the controller."""

    def __init__(self, gamma: float = GAMMA, weights: Weights = Weights()):
        self.gamma = gamma
        self.weights = weights
        self.tau = 0.0
        self.jamming = 0.0

    def update(self, e: Evidence) -> float:
        g = self.gamma
        self.tau = (1 - g) * self.tau + g * injection_score(e, self.weights)
        self.jamming = (1 - g) * self.jamming + g * jamming_score(e, self.weights)
        return self.tau
