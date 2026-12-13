#!/usr/bin/env python3
"""Check that integration scenarios reach one live capture and are decoded."""

import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent / "wireshark"))
from wireshark_test_helpers import check_lua_errors, lua_arguments

ROOT = Path(__file__).resolve().parents[2]
INTEGRATION = ROOT / "tests/integration"


def complete_packets(path):
    if not path.exists():
        return 0
    data = path.read_bytes()
    offset = 0
    count = 0
    while offset + 12 <= len(data):
        kind, length = struct.unpack_from("<II", data, offset)
        if length < 12 or offset + length > len(data):
            break
        if kind == 6:
            count += 1
        offset += length
    return count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", default=str(ROOT / "build/lmcp_packet_fixture"))
    parser.add_argument("--tshark", default=shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="lmcp-live-") as directory:
        capture = Path(directory) / "live.pcapng"
        socket = Path(directory) / "capture.sock"
        env = os.environ.copy()
        env["LMCP_CAPTURE_SOCKET"] = str(socket)
        process = subprocess.Popen([sys.executable, str(INTEGRATION / "wireshark/lmcp_extcap.py"), "--capture",
                                    "--extcap-interface", "lmcp-ns3", "--fifo", str(capture)], env=env)
        try:
            deadline = time.monotonic() + 10
            while not socket.exists():
                if process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("Capture source did not start")
                time.sleep(0.05)
            for name in ("rreq", "data"):
                subprocess.run([sys.executable, str(INTEGRATION / "run_scenario.py"), "--packet", name,
                                "--fixture", args.fixture], env=env, check=True)
            subprocess.run([sys.executable, str(INTEGRATION / "run_scenario.py"), "routing"],
                           env=env, check=True)
            subprocess.run([sys.executable, str(INTEGRATION / "run_scenario.py"), "secure"],
                           env=env, check=True)
            subprocess.run([sys.executable, str(INTEGRATION / "run_scenario.py"), "static"],
                           env=env, check=True)
            deadline = time.monotonic() + 10
            while complete_packets(capture) < 118:
                if process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("Capture did not receive all packet events")
                time.sleep(0.05)
        finally:
            process.terminate()
            process.wait(timeout=10)
        command = [args.tshark, "-n", "-r", str(capture)] + lua_arguments(
                   args.tshark, [INTEGRATION / "wireshark/lmcp.lua"]) + [
                   "-T", "fields", "-E", "separator=|", "-e", "_ws.col.Protocol",
                   "-e", "lmcp.type", "-e", "lmcp.source", "-e", "lmcp.current_sender",
                   "-e", "lmcp.hop_limit", "-e", "lmcp.hop_count", "-e", "lmcp.encrypted_body",
                   "-e", "lmcp.encryption_counter", "-e", "lmcp.tag", "-e", "_ws.col.Source",
                   "-e", "_ws.col.Destination", "-e", "frame.comment"]
        result = subprocess.run(command, text=True, capture_output=True, check=True)
        check_lua_errors(result)
        rows = [line.split("|", 11) for line in result.stdout.splitlines()]
        assert len(rows) == 118, rows
        initial, routing, secure, static = rows[:8], rows[8:23], rows[23:73], rows[73:]
        assert all(row[0] == "LMCP" and row[2] == "0x0001" for row in initial), initial
        assert [row[1] for row in initial] == ["0x06"] * 4 + ["0x01"] * 4, initial
        assert [row[3] for row in initial] == ["0x0001", "0x0001", "0x0002", "0x0002"] * 2, initial
        assert [row[4] for row in initial] == ["3", "3", "2", "2"] * 2, initial
        assert [row[5] for row in initial[:4]] == ["0", "0", "1", "1"], initial
        assert initial[4][6] and initial[4][8] and all(row[6:9] == initial[4][6:9] for row in initial[4:]), initial
        assert [row[9] for row in initial] == ["Node A", "Node A", "Node B", "Node B"] * 2, initial
        assert [row[10] for row in initial] == ["Broadcast", "Node B", "Broadcast", "Node C"] * 2, initial
        sent = [row for row in routing if row[11].endswith("transmit")]
        assert [row[1] for row in sent] == ["0x06", "0x06", "0x07", "0x0a", "0x07", "0x0a"], sent
        assert [row[9] for row in sent] == ["Node A", "Node B", "Node C", "Node B", "Node B", "Node A"], sent
        assert routing[1][10] == "Node B" and all(row[10] != "Node C" for row in routing[:2]), routing
        secureSent = [row for row in secure if row[11].endswith("transmit")]
        assert [row[1] for row in secureSent] == [
            "0x06", "0x06", "0x07", "0x0a", "0x07", "0x0a",
            "0x03", "0x03", "0x04", "0x04", "0x05", "0x05",
            "0x09", "0x09", "0x01", "0x0a", "0x01", "0x0a", "0x09", "0x09",
        ], secureSent
        dataSent = [row for row in secureSent if row[1] == "0x01"]
        assert len(dataSent) == 2 and all(row[6] and row[7] and row[8] for row in dataSent), dataSent
        assert dataSent[0][6:9] == dataSent[1][6:9], dataSent
        assert [row[9] for row in dataSent] == ["Node A", "Node B"], dataSent
        staticSent = [row for row in static if row[11].endswith("transmit")]
        assert [row[1] for row in staticSent] == [
            "0x0c", "0x0c",
            "0x03", "0x03", "0x04", "0x04", "0x05", "0x05", "0x09", "0x09",
            "0x0d", "0x0a", "0x0d", "0x0a", "0x0e", "0x0a", "0x0e", "0x0a",
        ], staticSent
        assert not any(row[1] in ("0x06", "0x07") for row in static), static
        pings = [row for row in staticSent if row[1] == "0x0d"]
        pongs = [row for row in staticSent if row[1] == "0x0e"]
        assert [row[9] for row in pings] == ["Node A", "Node B"], pings
        assert [row[9] for row in pongs] == ["Node C", "Node B"], pongs
        assert all(row[7] and row[8] for row in pings + pongs), pings + pongs
        assert all(row[11].startswith("LMCP-SIM") for row in rows), rows
        print("PASS: routing, authentication, encrypted DATA, and static PING/PONG reached one live capture")


if __name__ == "__main__":
    main()
