#!/usr/bin/env python3
"""Check the Lua dissector with TShark and LMCP library-generated packets."""

import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from wireshark_test_helpers import check_lua_errors, lua_arguments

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


if __name__ == "__main__":
    main()
