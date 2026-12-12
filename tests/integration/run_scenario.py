#!/usr/bin/env python3
"""Run one three-node integration scenario and stream its events to Wireshark."""

import os
import argparse
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
NS3 = ROOT / ".deps" / "ns-3"
SOCKET_PATH = os.environ.get("LMCP_CAPTURE_SOCKET", f"/tmp/lmcp-ns3-{os.getuid()}.sock")
AUTH_FIXTURE = ROOT / "build" / "lmcp_authentication_fixture"


def run_authentication_scenario():
    if not AUTH_FIXTURE.is_file():
        raise RuntimeError("Build the fixture first: cmake --build build --target lmcp_authentication_fixture")
    events = subprocess.check_output([str(AUTH_FIXTURE)], text=True).splitlines()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        try:
            connection.connect(SOCKET_PATH)
        except OSError as error:
            raise RuntimeError("Start the LMCP ns-3 simulation capture in Wireshark first") from error
        for index, line in enumerate(events):
            parts = line.split(" ", 4)
            if len(parts) != 5 or parts[0] != "AUTH_EVENT":
                raise RuntimeError("Authentication scenario produced an invalid event")
            interface, source, destination, payload = parts[1:]
            connection.sendall(
                f"LMCP_CAPTURE {interface} {index * 250_000_000} {source} {destination} {payload}\n".encode("ascii")
            )
            time.sleep(0.25)
    print("Authentication scenario sent AUTHA, AUTHREP, AUTHO, and protected ACK events")


def main():
    parser = argparse.ArgumentParser(description="Run one LMCP integration scenario")
    parser.add_argument("scenario", nargs="?", choices=("rreq", "data", "authentication"), default=None)
    parser.add_argument("--packet", choices=("rreq", "data"), help=argparse.SUPPRESS)
    parser.add_argument("--fixture", type=Path, default=ROOT / "build" / "lmcp_packet_fixture")
    args = parser.parse_args()
    scenario = args.scenario or args.packet or "rreq"
    if scenario == "authentication":
        run_authentication_scenario()
        return 0
    source = ROOT / "tests" / "integration" / "ns3" / "direct_lora.cc"
    target = NS3 / "scratch" / "direct_lora.cc"
    fixture = args.fixture.resolve()
    if not (NS3 / "ns3").is_file():
        raise RuntimeError(f"ns-3 not found at {NS3}")
    if not fixture.is_file():
        raise RuntimeError("Build the packet fixture first: cmake --build build --target lmcp_packet_fixture")
    payload = subprocess.check_output([str(fixture), scenario], text=True).strip()

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        try:
            connection.connect(SOCKET_PATH)
        except OSError as error:
            raise RuntimeError("Start the LMCP ns-3 simulation capture in Wireshark first") from error
        if not target.exists() or source.read_bytes() != target.read_bytes():
            shutil.copyfile(source, target)
        process = subprocess.Popen(
            [str(NS3 / "ns3"), "run", f"direct_lora --extcap=1 --payload={payload}"],
            cwd=NS3, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
        try:
            for line in process.stdout:
                if line.startswith("LMCP_CAPTURE "):
                    connection.sendall(line.encode("ascii"))
                else:
                    print(line, end="", flush=True)
            return process.wait()
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError) as error:
        print(f"LMCP simulation: {error}", file=sys.stderr)
        sys.exit(1)
