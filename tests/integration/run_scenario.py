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


def stream_fixture_events(fixture, marker, name):
    if not fixture.is_file():
        raise RuntimeError(f"Build the fixture first: cmake --build build --target {fixture.name}")
    events = subprocess.check_output([str(fixture)], text=True).splitlines()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        try:
            connection.connect(SOCKET_PATH)
        except OSError as error:
            raise RuntimeError("Start the LMCP ns-3 simulation capture in Wireshark first") from error
        for index, line in enumerate(events):
            parts = line.split(" ", 4)
            if len(parts) != 5 or parts[0] != marker:
                raise RuntimeError(f"{name} scenario produced an invalid event")
            interface, source, destination, payload = parts[1:]
            connection.sendall(
                f"LMCP_CAPTURE {interface} {index * 250_000_000} {source} {destination} {payload}\n".encode("ascii")
            )
            time.sleep(0.25)
    print(f"{name} scenario sent {len(events)} packet events")


def run_live_scenario(secure=False, static=False, messaging=False, bench=False, stack=False):
    if not (ROOT / "build" / "liblmcp.a").is_file():
        raise RuntimeError("Build the library first: cmake --build build --target lmcp")
    if not (NS3 / "ns3").is_file():
        raise RuntimeError(f"ns-3 not found at {NS3}")
    scenario = "live_stack" if stack else "live_routing"
    source = ROOT / "tests" / "integration" / "ns3" / scenario
    target = NS3 / "scratch" / f"lmcp_{scenario}"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        try:
            connection.connect(SOCKET_PATH)
        except OSError as error:
            raise RuntimeError("Start the LMCP ns-3 simulation capture in Wireshark first") from error
        shutil.copytree(source, target, dirs_exist_ok=True)
        program = ("live_stack" if stack else
                   "live_routing --messaging=1" if messaging else
                   "live_routing --static=1" if static else
                   "live_routing --secure=1" if secure else "live_routing")
        if bench:
            program += " --bench=1"
        process = subprocess.Popen(
            [str(NS3 / "ns3"), "run", program],
            cwd=NS3, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
        try:
            count = 0
            for line in process.stdout:
                if line.startswith("LMCP_CAPTURE "):
                    connection.sendall(line.encode("ascii"))
                    count += 1
                else:
                    print(line, end="", flush=True)
            result = process.wait()
            if result == 0:
                name = ("Stack" if stack else "Messaging" if messaging else "Static" if static else
                        "Secure" if secure else "Routing")
                print(f"{name} scenario delivered {count} radio events")
            return result
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait()


def main():
    parser = argparse.ArgumentParser(description="Run one LMCP integration scenario")
    parser.add_argument("scenario", nargs="?", choices=("rreq", "data", "authentication", "routing", "secure", "static", "messaging", "stack"), default=None)
    parser.add_argument("--packet", choices=("rreq", "data"), help=argparse.SUPPRESS)
    parser.add_argument("--fixture", type=Path, default=ROOT / "build" / "lmcp_packet_fixture")
    parser.add_argument("--bench", action="store_true",
                        help="Put all radios in range; A and C ignore each other")
    args = parser.parse_args()
    scenario = args.scenario or args.packet or "rreq"
    if scenario == "authentication":
        stream_fixture_events(AUTH_FIXTURE, "AUTH_EVENT", "Authentication")
        return 0
    if scenario in ("routing", "secure", "static", "messaging", "stack"):
        return run_live_scenario(secure=scenario == "secure", static=scenario == "static",
                                 messaging=scenario == "messaging", bench=args.bench,
                                 stack=scenario == "stack")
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
