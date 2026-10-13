"""Message classes and the receiver-enforced minimum-level policy (proposal Section 4.4, layer 3).

The first plaintext byte of every message is its type. MinLevel(type) is fixed in the policy
table; the sender uses L = max(L_controller, MinLevel(type)) and the receiver rejects any
message with L < MinLevel(type).
"""
from enum import IntEnum


class MsgClass(IntEnum):
    ROUTINE = 1        # heartbeats, status beacons
    COORDINATION = 2   # position/velocity sharing, formation data
    CRITICAL = 3       # flight commands, mission upload, abort, geofence, revocation


# Message types (first plaintext byte). Values follow MAVLink IDs where one exists.
MSG_TYPES = {
    0: ("HEARTBEAT", MsgClass.ROUTINE),
    1: ("SYS_STATUS", MsgClass.ROUTINE),
    147: ("BATTERY_STATUS", MsgClass.ROUTINE),
    32: ("LOCAL_POSITION_NED", MsgClass.COORDINATION),
    33: ("GLOBAL_POSITION_INT", MsgClass.COORDINATION),
    84: ("SET_POSITION_TARGET_LOCAL_NED", MsgClass.COORDINATION),
    76: ("COMMAND_LONG", MsgClass.CRITICAL),
    73: ("MISSION_ITEM_INT", MsgClass.CRITICAL),
    200: ("ACES_ABORT", MsgClass.CRITICAL),
    201: ("ACES_REVOCATION", MsgClass.CRITICAL),
}

# Priority weight w_p given to the controller for each class.
PRIORITY = {MsgClass.ROUTINE: 0.1, MsgClass.COORDINATION: 0.5, MsgClass.CRITICAL: 0.9}


def msg_class(msg_type: int) -> MsgClass:
    """Unknown types are treated as critical (fail safe)."""
    entry = MSG_TYPES.get(msg_type)
    return entry[1] if entry else MsgClass.CRITICAL


def min_level(msg_type: int) -> int:
    return int(msg_class(msg_type))


def sender_level(controller_level: int, msg_type: int) -> int:
    return max(controller_level, min_level(msg_type))


def receiver_accepts(level: int, msg_type: int) -> bool:
    return level >= min_level(msg_type)
