"""IEEE 802.15.4 (2.4 GHz O-QPSK) physical-layer model."""
import math

import numpy as np

from . import params as P

_K = np.arange(2, 17)
_COEF = ((-1.0) ** _K) * np.array([math.comb(16, int(k)) for k in _K])


def dbm_to_mw(dbm):
    return 10.0 ** (np.asarray(dbm, dtype=float) / 10.0)


def mw_to_dbm(mw):
    return 10.0 * np.log10(np.maximum(mw, 1e-30))


def path_loss_db(d, n: float = None):
    n = P.PATH_LOSS_EXP if n is None else n
    return P.PL0_DB + 10.0 * n * np.log10(np.maximum(d, 1.0))


def ber(sinr_linear):
    """IEEE 802.15.4-2020 Annex (2.4 GHz O-QPSK): BER = 8/15 * 1/16 * sum_{k=2}^{16} (-1)^k C(16,k) e^{20 SINR (1/k - 1)}."""
    s = np.atleast_1d(np.asarray(sinr_linear, dtype=float))[..., None]
    terms = _COEF * np.exp(20.0 * s * (1.0 / _K - 1.0))
    return np.clip((8.0 / 15.0) * (1.0 / 16.0) * terms.sum(axis=-1), 0.0, 0.5)


def prr(sinr_linear, frame_bytes: int):
    """Packet reception ratio for a frame of `frame_bytes` (PHY + MAC + payload)."""
    return (1.0 - ber(sinr_linear)) ** (8 * frame_bytes)


def mean_prr_at(d: float, frame_bytes: int = 100, n: float = None) -> float:
    rx = P.TX_POWER_DBM - path_loss_db(d, n)
    return float(prr(dbm_to_mw(rx) / dbm_to_mw(P.NOISE_FLOOR_DBM), frame_bytes)[0])


def comm_range(frame_bytes: int = 100, target: float = 0.9, n: float = None) -> float:
    """Largest distance at which the mean PRR (no interference, no shadowing) is >= target."""
    lo, hi = 1.0, 5000.0
    for _ in range(60):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if mean_prr_at(mid, frame_bytes, n) >= target else (lo, mid)
    return lo


class GilbertElliott:
    """Per directed link two-state burst loss (bad state drops every frame)."""

    def __init__(self, n: int, mean_loss: float, burst_len: float, rng: np.random.Generator):
        self.on = mean_loss > 0
        self.p_bg = 1.0 / max(burst_len, 1.0)
        pi_b = min(mean_loss, 0.95)
        self.p_gb = pi_b * self.p_bg / (1.0 - pi_b) if self.on else 0.0
        self.bad = rng.random((n, n)) < pi_b if self.on else np.zeros((n, n), bool)
        self.rng = rng

    def step(self, src: int, receivers: np.ndarray) -> np.ndarray:
        """Advance the chains of links src->receivers by one frame; return True where the frame is lost."""
        if not self.on or receivers.size == 0:
            return np.zeros(receivers.size, bool)
        bad = self.bad[src, receivers]
        u = self.rng.random(receivers.size)
        bad = np.where(bad, u >= self.p_bg, u < self.p_gb)
        self.bad[src, receivers] = bad
        return bad
