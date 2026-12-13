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


def settled_count(path, process, quiet=0.5, limit=30):
    """Wait until the capture stops growing, then return its packet count."""
    deadline = time.monotonic() + limit
    count, changed = complete_packets(path), time.monotonic()
    while time.monotonic() - changed < quiet:
        if process.poll() is not None or time.monotonic() > deadline:
            raise RuntimeError("Capture did not settle")
        time.sleep(0.05)
        current = complete_packets(path)
        if current != count:
            count, changed = current, time.monotonic()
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
            # Record where each run's packets end, so each part can be checked alone.
            boundaries = [0]
            runs = [["--packet", "rreq", "--fixture", args.fixture],
                    ["--packet", "data", "--fixture", args.fixture],
                    ["routing"], ["secure"], ["static"], ["messaging"], ["stack"]]
            for run in runs:
                subprocess.run([sys.executable, str(INTEGRATION / "run_scenario.py")] + run,
                               env=env, check=True)
                boundaries.append(settled_count(capture, process))
        finally:
            process.terminate()
            process.wait(timeout=10)
        command = [args.tshark, "-n", "-r", str(capture)] + lua_arguments(
                   args.tshark, [INTEGRATION / "wireshark/lmcp.lua"]) + [
                   "-T", "fields", "-E", "separator=|", "-e", "_ws.col.Protocol",
                   "-e", "lmcp.type", "-e", "lmcp.source", "-e", "lmcp.current_sender",
                   "-e", "lmcp.hop_limit", "-e", "lmcp.hop_count", "-e", "lmcp.encrypted_body",
                   "-e", "lmcp.encryption_counter", "-e", "lmcp.tag", "-e", "_ws.col.Source",
                   "-e", "_ws.col.Destination", "-e", "lmcp.msg.kind", "-e", "lmcp.msg.topic_name",
                   "-e", "frame.comment"]
        result = subprocess.run(command, text=True, capture_output=True, check=True)
        check_lua_errors(result)
        rows = [line.split("|", 13) for line in result.stdout.splitlines()]
        assert len(rows) == boundaries[-1], (len(rows), boundaries)
        parts = [rows[boundaries[i]:boundaries[i + 1]] for i in range(len(runs))]
        initial = parts[0] + parts[1]
        routing, secure, static, messaging, stack = parts[2:]
        COMMENT = 13

        def sent(part):
            return [row for row in part if row[COMMENT].endswith("transmit")]

        def decrypted(part):
            return [row for row in part if row[COMMENT].endswith("decrypted")]

        assert len(initial) == 8, initial
        assert all(row[0] == "LMCP" and row[2] == "0x0001" for row in initial), initial
        assert [row[1] for row in initial] == ["0x06"] * 4 + ["0x01"] * 4, initial
        assert [row[3] for row in initial] == ["0x0001", "0x0001", "0x0002", "0x0002"] * 2, initial
        assert [row[4] for row in initial] == ["3", "3", "2", "2"] * 2, initial
        assert [row[5] for row in initial[:4]] == ["0", "0", "1", "1"], initial
        assert initial[4][6] and initial[4][8] and all(row[6:9] == initial[4][6:9] for row in initial[4:]), initial
        assert [row[9] for row in initial] == ["Node A", "Node A", "Node B", "Node B"] * 2, initial
        assert [row[10] for row in initial] == ["Broadcast", "Node B", "Broadcast", "Node C"] * 2, initial

        # B forwards the RREP without HACK; C hears the forward instead (§5.3.3).
        routingSent = sent(routing)
        assert [row[1] for row in routingSent] == ["0x06", "0x06", "0x07", "0x07", "0x0a"], routingSent
        assert [row[9] for row in routingSent] == ["Node A", "Node B", "Node C", "Node B", "Node A"], routingSent
        assert routing[1][10] == "Node B" and all(row[10] != "Node C" for row in routing[:2]), routing

        secureSent = sent(secure)
        assert [row[1] for row in secureSent] == [
            "0x06", "0x06", "0x07", "0x07", "0x0a",
            "0x03", "0x03", "0x04", "0x04", "0x05", "0x05",
            "0x09", "0x09", "0x01", "0x01", "0x0a", "0x09", "0x09",
        ], secureSent
        dataSent = [row for row in secureSent if row[1] == "0x01"]
        assert len(dataSent) == 2 and all(row[6] and row[7] and row[8] for row in dataSent), dataSent
        assert dataSent[0][6:9] == dataSent[1][6:9], dataSent
        assert [row[9] for row in dataSent] == ["Node A", "Node B"], dataSent
        assert len(decrypted(secure)) == 1 and not decrypted(secure)[0][11], decrypted(secure)

        staticSent = sent(static)
        assert [row[1] for row in staticSent] == [
            "0x0c", "0x0c",
            "0x03", "0x03", "0x04", "0x04", "0x05", "0x05", "0x09", "0x09",
            "0x0d", "0x0d", "0x0a", "0x0e", "0x0e", "0x0a",
        ], staticSent
        assert not any(row[1] in ("0x06", "0x07") for row in static), static
        pings = [row for row in staticSent if row[1] == "0x0d"]
        pongs = [row for row in staticSent if row[1] == "0x0e"]
        assert [row[9] for row in pings] == ["Node A", "Node B"], pings
        assert [row[9] for row in pongs] == ["Node C", "Node B"], pongs
        assert all(row[7] and row[8] for row in pings + pongs), pings + pongs
        assert not decrypted(static), static

        # Application messaging (§8): request, subscription with renewals, five
        # updates, unsubscribe. Relays see only encrypted DATA and DATAI.
        messages = [(row[11], row[12]) for row in decrypted(messaging)]
        kinds = [kind for kind, _ in messages]
        assert messages[:2] == [("0x01", "battery"), ("0x02", "battery")], messages
        assert messages[2:4] == [("0x03", "telemetry"), ("0x02", "telemetry")], messages
        assert kinds.count("0x04") == 5 and kinds.count("0x03") >= 2, messages
        assert messages[-2:] == [("0x05", "telemetry"), ("0x02", "telemetry")], messages
        assert all(name in ("battery", "telemetry") for _, name in messages), messages
        messagingSent = sent(messaging)
        assert any(row[1] == "0x02" and row[9] == "Node C" for row in messagingSent), messagingSent
        # With the logged session keys, the dissector decrypts the radio frames too.
        dataFrames = [row for row in messagingSent if row[1] in ("0x01", "0x02")]
        assert dataFrames and all(row[11] for row in dataFrames), dataFrames
        originals = [(row[11], row[12]) for row in dataFrames if row[2] == row[3]]
        assert originals[:4] == messages[:4], originals
        for part in (secure, static, messaging, stack):
            assert any(row[COMMENT].endswith("keys") for row in part), part

        # Complete Stack nodes (drone, relay, ground): the ground station's
        # request and subscription start route discovery and authentication on
        # their own, then messaging runs over the relay (§6, §4.2, §8).
        stackSent = sent(stack)
        assert [row[1] for row in stackSent[:5]] == ["0x06", "0x06", "0x07", "0x07", "0x0a"], stackSent
        assert stackSent[0][2] == "0x0003", stackSent[0]
        assert [row[1] for row in stackSent[5:9]] == ["0x03", "0x03", "0x04", "0x04"], stackSent
        stackMessages = {(row[11], row[12]) for row in stackSent if row[11]}
        assert {("0x01", "battery"), ("0x02", "battery"), ("0x03", "telemetry"),
                ("0x02", "telemetry"), ("0x04", "telemetry")} <= stackMessages, stackMessages
        publishes = [row for row in stackSent if row[11] == "0x04" and row[2] == row[3]]
        assert len(publishes) >= 8, publishes
        assert all(row[COMMENT].startswith("LMCP-SIM") for row in rows), rows
        print("PASS: routing, authentication, encrypted DATA, static PING/PONG, application "
              "messaging, and complete Stack nodes reached one live capture")


if __name__ == "__main__":
    main()
