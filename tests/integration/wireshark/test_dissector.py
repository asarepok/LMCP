#!/usr/bin/env python3
"""Check the Lua dissector with TShark and LMCP library-generated packets."""

import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from wireshark_test_helpers import check_lua_errors, lua_arguments
import lmcp_extcap

ROOT = Path(__file__).resolve().parents[3]
PLUGIN = ROOT / "tests/integration/wireshark/lmcp.lua"


def header(kind):
    return struct.pack(">BBHHHHHBH", 1, kind, 0x1234, 1, 3, 2, 1, 3, 0x0100)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", default=str(ROOT / "build/lmcp_packet_fixture"))
    parser.add_argument("--tshark", default=shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark")
    args = parser.parse_args()
    fixture = Path(args.fixture)
    if not fixture.is_file():
        raise RuntimeError(f"Packet fixture not found: {fixture}. Build lmcp_packet_fixture first.")

    def packet(name):
        return bytes.fromhex(subprocess.check_output([str(fixture), name], text=True).strip())

    rreq, data = packet("rreq"), packet("data")
    packets = [
        rreq, data,
        header(3) + bytes(119), header(4) + bytes(215), header(5) + bytes(96),
        header(7) + bytes.fromhex("0102030405"),
        header(9) + bytes(2 + 4 + 12), header(10) + bytes.fromhex("1234abcd"),
        header(11) + bytes(103),
        header(12) + bytes(4 + 103) + bytes([2]) + bytes.fromhex("00010003") + bytes(range(64)),
        header(13) + bytes(4 + 12), header(14) + bytes(2 + 4 + 12),
        header(2) + bytes(1 + 4 + 12), header(0x99) + b"\x01",
        header(6) + bytes(6), b"\x01\x06", b"hello",
        header(12) + bytes(4 + 103) + bytes([1]) + bytes(66),
    ]
    fields = ("_ws.col.Protocol", "lmcp.type", "lmcp.source", "lmcp.destination", "lmcp.sequence",
              "lmcp.original_packet", "lmcp.encryption_counter", "lmcp.encrypted_body", "lmcp.malformed",
              "lmcp.admin_signature")
    with tempfile.TemporaryDirectory(prefix="lmcp-wireshark-") as directory:
        capture = Path(directory) / "packets.pcap"
        with capture.open("wb") as stream:
            stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147))
            for index, payload in enumerate(packets):
                stream.write(struct.pack("<IIII", index + 1, 0, len(payload), len(payload)))
                stream.write(payload)
        command = [args.tshark, "-n", "-r", str(capture)] + lua_arguments(args.tshark, [PLUGIN]) + [
                   "-T", "fields", "-E", "separator=|"]
        for field in fields:
            command.extend(("-e", field))
        result = subprocess.run(command, text=True, capture_output=True, check=True)
    check_lua_errors(result)
    rows = [line.split("|") for line in result.stdout.splitlines()]
    assert len(rows) == len(packets), f"Expected {len(packets)} packets, got {len(rows)}"
    assert rows[0][0] == "LMCP" and rows[0][1] == "0x06" and rows[0][4] == "1", rows[0]
    assert rows[0][2:4] == ["0x0001", "0xffff"], rows[0]
    assert rows[1][1] == "0x01" and rows[1][6] == "0" and rows[1][7], rows[1]
    assert rows[6][1] == "0x09" and not rows[6][5] and rows[6][7], rows[6]
    assert rows[7][1] == "0x0a" and rows[7][5] == "0xabcd", rows[7]
    assert rows[9][9].replace(":", "") == bytes(range(64)).hex(), rows[9]
    assert all(rows[i][0] == "LMCP" for i in range(14)), rows
    assert rows[14][8] and rows[15][8] and rows[17][8], rows
    assert rows[16][0] != "LMCP", rows[16]
    print(f"PASS: {len(packets)} LMCP and malformed packet cases")
    check_decrypted_messages(args.tshark)
    check_logged_session_keys(args.tshark, fixture)


def check_decrypted_messages(tshark):
    """Decrypted frames from the simulation show the application messaging header (§8)."""
    def frame(source, destination, plaintext):
        header = struct.pack(">BBHHHHHBH", 1, 1, 0x1234, source, destination, 2, 2, 1, 7)
        return header + plaintext

    telemetry = 0x6f50
    hash_ = 0x811C9DC5
    for byte in b"battery":
        hash_ = ((hash_ ^ byte) * 0x01000193) & 0xFFFFFFFF
    battery = (hash_ >> 16) ^ (hash_ & 0xFFFF)
    terms = struct.pack(">II", 3000, 8000)
    messages = [
        frame(1, 3, bytes([0x02, 0x01]) + struct.pack(">H", battery) + bytes([0])),
        frame(3, 1, bytes([0x02, 0x02]) + struct.pack(">H", battery) + bytes([0, 0x00, 0x0F, 0xA0])),
        frame(1, 3, bytes([0x02, 0x03]) + struct.pack(">H", telemetry) + bytes([1]) + terms),
        frame(3, 1, bytes([0x02, 0x02]) + struct.pack(">H", telemetry) + bytes([1, 0x00]) + terms),
        frame(3, 1, bytes([0x02, 0x04]) + struct.pack(">H", telemetry) + bytes([4, 0xA1, 44, 87])),
        frame(1, 3, bytes([0x00, 0x42, 0x10])),
        # Eight bytes of ordinary response content are not mistaken for granted terms.
        frame(3, 1, bytes([0x02, 0x02]) + struct.pack(">H", battery) + bytes([0, 0x00]) + bytes(8)),
    ]
    fields = ("lmcp.msg.kind", "lmcp.msg.topic_name", "lmcp.msg.token", "lmcp.msg.sequence",
              "lmcp.msg.status", "lmcp.msg.interval", "lmcp.msg.lease", "lmcp.msg.content",
              "lmcp.flags.messaging", "lmcp.encrypted_body")
    with tempfile.TemporaryDirectory(prefix="lmcp-wireshark-") as directory:
        capture = Path(directory) / "decrypted.pcapng"
        with capture.open("wb") as stream:
            lmcp_extcap.write_header(stream)
            for index, payload in enumerate(messages):
                lmcp_extcap.write_packet(stream, lmcp_extcap.DECRYPTED, (index + 1) * 1_000_000,
                                         0, 2, payload)
        command = [tshark, "-n", "-r", str(capture)] + lua_arguments(tshark, [PLUGIN]) + [
                   "-T", "fields", "-E", "separator=|"]
        for field in fields:
            command.extend(("-e", field))
        result = subprocess.run(command, text=True, capture_output=True, check=True)
    check_lua_errors(result)
    rows = [line.split("|") for line in result.stdout.splitlines()]
    assert len(rows) == len(messages), rows
    assert rows[0][:3] == ["0x01", "battery", "0"], rows[0]
    assert rows[1][0] == "0x02" and rows[1][4] == "0x00" and rows[1][7].replace(":", "") == "0fa0", rows[1]
    assert rows[2][:2] == ["0x03", "telemetry"] and rows[2][5:7] == ["3000", "8000"], rows[2]
    assert rows[3][0] == "0x02" and rows[3][5:7] == ["3000", "8000"], rows[3]
    assert rows[4][0] == "0x04" and rows[4][3] == "4" and not rows[4][2], rows[4]
    assert not rows[5][0] and rows[5][8] == "False", rows[5]
    assert rows[6][0] == "0x02" and not rows[6][5], rows[6]
    assert not any(row[9] for row in rows), rows
    print(f"PASS: {len(messages)} decrypted application messaging cases")


def check_logged_session_keys(tshark, fixture):
    """Radio frames decrypt with logged session keys and show their messaging header."""
    output = subprocess.check_output([str(fixture), "session"], text=True)
    record, subscribe, response = (bytes.fromhex(line) for line in output.splitlines())
    tampered = bytearray(subscribe)
    tampered[-1] ^= 1
    frames = [
        (lmcp_extcap.SESSION_KEYS, record),
        (0, subscribe), (0, response),
        (0, bytes(tampered)),
    ]
    fields = ("lmcp.decrypted", "lmcp.msg.kind", "lmcp.msg.topic_name", "lmcp.msg.token",
              "lmcp.msg.status", "lmcp.msg.interval", "lmcp.msg.lease", "lmcp.keys.initiator",
              "_ws.col.Info")
    with tempfile.TemporaryDirectory(prefix="lmcp-wireshark-") as directory:
        capture = Path(directory) / "keys.pcapng"
        with capture.open("wb") as stream:
            lmcp_extcap.write_header(stream)
            for index, (interface, payload) in enumerate(frames):
                lmcp_extcap.write_packet(stream, interface, (index + 1) * 1_000_000, 0, 2, payload)
        command = [tshark, "-n", "-r", str(capture)] + lua_arguments(tshark, [PLUGIN]) + [
                   "-T", "fields", "-E", "separator=|"]
        for field in fields:
            command.extend(("-e", field))
        result = subprocess.run(command, text=True, capture_output=True, check=True)
    check_lua_errors(result)
    rows = [line.split("|") for line in result.stdout.splitlines()]
    assert len(rows) == len(frames), rows
    assert rows[0][7] == "0x0001" and "Session keys" in rows[0][8], rows[0]
    assert rows[1][:4] == ["True", "0x03", "telemetry", "1"] and rows[1][5:7] == ["3000", "8000"], rows[1]
    assert rows[2][:2] == ["True", "0x02"] and rows[2][4] == "0x00", rows[2]
    assert rows[2][5:7] == ["3000", "8000"] and "granted" in rows[2][8], rows[2]
    # A wrong tag is not decrypted.
    assert not rows[3][0] and not rows[3][1], rows[3]
    print("PASS: 3 radio frames decrypted with logged session keys, 1 rejected")


if __name__ == "__main__":
    main()
