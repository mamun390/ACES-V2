"""Simulation parameters. Every value cites its source (see data/calibration/calibration_parameters.csv)."""
from dataclasses import dataclass, field

# --------------------------------------------------------------------------- radio (CC2420)
BIT_RATE = 250_000            # bit/s, IEEE 802.15.4 2.4 GHz O-QPSK (CC2420 datasheet)
BYTE_TIME = 8 / BIT_RATE      # 32 us per byte
V_SUPPLY = 3.0                # V, nominal (CC2420 regulator input 2.1-3.6 V)
I_TX = 17.4e-3                # A at 0 dBm (CC2420 datasheet)
I_RX = 18.8e-3                # A (CC2420 datasheet)
TX_POWER_DBM = 0.0
NOISE_FLOOR_DBM = -96.0       # set so that the CC2420 sensitivity (-95 dBm, 1 % PER, 20-byte PSDU) is reproduced
CCA_THRESHOLD_DBM = -77.0     # CC2420 default energy-detection threshold
SENSITIVITY_DBM = -95.0       # CC2420 datasheet; CCA mode 3 also reports busy on a valid 802.15.4 signal
PHY_OVERHEAD = 6              # preamble 4 + SFD 1 + PHR 1
MAC_OVERHEAD = 11             # FCF 2 + seq 1 + PAN 2 + dst 2 + src 2 + FCS 2 (short addressing)
MAX_PSDU = 127
ACK_BYTES = 11                # PHY 6 + MAC 5

# --------------------------------------------------------------------------- MAC (802.15.4 unslotted CSMA/CA)
UNIT_BACKOFF = 320e-6         # aUnitBackoffPeriod (20 symbols)
CCA_TIME = 128e-6             # 8 symbols
TURNAROUND = 192e-6           # aTurnaroundTime (12 symbols)
ACK_WAIT = 864e-6             # macAckWaitDuration (54 symbols)
MIN_BE, MAX_BE = 3, 5
MAX_CSMA_BACKOFFS = 4
MAX_FRAME_RETRIES = 3
QUEUE_LIMIT = 32

# --------------------------------------------------------------------------- propagation
PL0_DB = 40.0                 # free-space loss at 1 m, 2.4 GHz
PATH_LOSS_EXP = 2.4           # open-area air-to-air / ground robots (assumption, varied in sensitivity runs)
SHADOWING_DB = 4.0            # log-normal shadowing sigma (per frame)

# --------------------------------------------------------------------------- MCU (STM32L4A6 @ 80 MHz)
MCU_POWER = 3.3 * 9.44e-3     # W, run mode, all peripherals off (ST datasheet Table 26)
AEAD_THROUGHPUT = {           # bytes/s, measured (Oryx Embedded, STM32L4A6 @ 80 MHz)
    "ascon": 1.035e6,
    "chacha20poly1305": 0.789e6,
    "aesccm": 0.365e6,
}
AEAD_FIXED_BYTES = {          # per-message cost expressed in equivalent bytes (initialisation + finalisation)
    "ascon": 48,              # 2 x 12-round permutation ~ 3 data blocks (16 B, 8 rounds)
    "chacha20poly1305": 64,   # one extra ChaCha20 block for the Poly1305 key
    "aesccm": 32,             # CBC-MAC + CTR on the B0/A0 blocks
}
X25519_TIME = 36.6e-3         # s, portable C on STM32L4A6 @ 80 MHz (Oryx Embedded)
EDHOC_X25519_OPS = 4          # per side for method 3: key generation + 3 shared secrets
EDHOC_MSG_BYTES = (37, 45, 19)  # measured with protocol/edhoc.py (X25519, one-byte identifiers)


def aead_time(suite: str, n_bytes: int) -> float:
    return (n_bytes + AEAD_FIXED_BYTES[suite]) / AEAD_THROUGHPUT[suite]


# --------------------------------------------------------------------------- traffic (MAVLink 2, PX4 rates)
@dataclass(frozen=True)
class Stream:
    name: str
    msg_id: int
    size: int             # MAVLink 2 unsigned wire size (data/calibration/mavlink_message_sizes.csv)
    rate: float           # messages per second per robot
    cls: int              # 1 routine, 2 coordination, 3 critical
    unicast: bool = False
    poisson: bool = False


STREAMS = (
    Stream("GLOBAL_POSITION_INT", 33, 40, 10.0, 2),
    Stream("HEARTBEAT", 0, 21, 1.0, 1),
    Stream("SYS_STATUS", 1, 55, 1.0, 1),
    Stream("BATTERY_STATUS", 147, 66, 0.5, 1),
    Stream("COMMAND_LONG", 76, 45, 1 / 60, 3, unicast=True, poisson=True),  # PX4 logs: 0.3-1.1 cmds/min
)


@dataclass
class SimConfig:
    n_robots: int = 25
    duration: float = 120.0           # s simulated (after warm-up)
    warmup: float = 10.0
    mean_neighbours: float = 6.0      # sets the arena size
    comm_range: float = 0.0           # filled in by the engine (PRR >= 0.9 for a 100-byte frame)
    mobility: str = "rwp"             # rwp | flock | static
    speed: tuple = (2.0, 8.0)         # m/s
    extra_loss: float = 0.0           # mean Gilbert-Elliott loss added per link
    burst_len: float = 3.0            # mean bad-state length (frames)
    battery_start: float = 1.0
    battery_end: float = 0.4          # linear depletion over the run (flight battery)
    streams: tuple = STREAMS
    # attacks
    dos_rate: float = 0.0             # forged frames per second injected by each attacker
    n_attackers: int = 0
    jam_rise_db: float = 0.0          # noise-floor rise inside the jamming disk
    jam_radius: float = 0.0
    downgrade_attempts: float = 0.0   # relabel/forge attempts per second
    # sensitivity parameters
    path_loss_exp: float = PATH_LOSS_EXP
    pos_rate: float = 10.0            # coordination (position) messages per second per robot
    seed: int = 1
    extra: dict = field(default_factory=dict)
