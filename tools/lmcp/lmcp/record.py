"""Identity records, roles and node names, in the byte layout the boards use."""

import re
import struct

RECORD_SIZE = 103
SIGNED_SIZE = RECORD_SIZE - 64  # the root signs every field before its signature

ROLE_RELAY = 0x01
ROLE_ADMINISTRATOR = 0x02
ROLE_ENDPOINT = 0x04
ROLE_BITS = {"relay": ROLE_RELAY, "admin": ROLE_ADMINISTRATOR, "endpoint": ROLE_ENDPOINT}

MAX_NAMES = 16  # LMCP_MAX_NAMES on the board
NAME_PATTERN = re.compile(r"[a-z0-9_-]{1,16}")


def role_bits(roles):
    bits = 0
    for role in roles:
        bits |= ROLE_BITS[role]
    return bits


def role_names(bits):
    return [name for name, bit in ROLE_BITS.items() if bits & bit]


def build_record(network_id, node_id, roles, version, public_key, sign):
    """Return the 103-byte identity record. sign(bytes) -> 64-byte Ed25519 signature."""
    if len(public_key) != 32:
        raise ValueError("public key must be 32 bytes")
    if not 0 < node_id < 0xFFFF or not 0 < network_id < 0xFFFF or not 0 < version <= 0xFFFF:
        raise ValueError("Node ID, Network ID or version out of range")
    fields = struct.pack(">HHBH", network_id, node_id, roles, version) + bytes(public_key)
    signature = sign(fields)
    assert len(fields) == SIGNED_SIZE and len(signature) == 64
    return fields + signature


def read_record(record):
    """Return (network_id, node_id, roles, version, public_key, signature)."""
    if len(record) != RECORD_SIZE:
        raise ValueError("an identity record is 103 bytes")
    network_id, node_id, roles, version = struct.unpack(">HHBH", record[:7])
    return network_id, node_id, roles, version, record[7:39], record[39:]


def normalize_name(name):
    """Return the stored (lowercase) form of a node name, or None if it is not allowed."""
    name = name.strip().lower()
    return name if NAME_PATTERN.fullmatch(name) else None


def names_blob(nodes):
    """Encode (node_id, name) pairs as stored on the board: uint16 ID, uint8 length, name."""
    blob = bytearray()
    for node_id, name in nodes[:MAX_NAMES]:
        encoded = name.encode("ascii")
        blob += struct.pack(">HB", node_id, len(encoded)) + encoded
    return bytes(blob)
