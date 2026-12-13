#!/usr/bin/env python3
"""Expose ns-3 radio events as a Wireshark capture source."""

import argparse
import os
from pathlib import Path
import signal
import socket
import struct
import sys
import time


INTERFACE = "lmcp-ns3"
LINK_TYPE = 147  # USER0: raw simulated radio payload, not Ethernet or IP.
NAMES = ("Radio transmit 1", "Radio receive 1", "Radio transmit 2", "Radio receive 2",
         "Decrypted at receiver (simulation only)", "Session keys (simulation only)")
DECRYPTED = 4
SESSION_KEYS = 5
SOCKET_PATH = os.environ.get("LMCP_CAPTURE_SOCKET", f"/tmp/lmcp-ns3-{os.getuid()}.sock")


def block(kind, body):
    size = len(body) + 12
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


def option(kind, value):
    padding = b"\0" * (-len(value) % 4)
    return struct.pack("<HH", kind, len(value)) + value + padding


def write_header(stream):
    stream.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
    for name in NAMES:
        body = struct.pack("<HHI", LINK_TYPE, 0, 65535)
        body += option(2, name.encode("utf-8")) + option(0, b"")
        stream.write(block(1, body))
    stream.flush()


def node_name(node):
    if node == -1:
        return "Broadcast"
    if node == -2:
        return "Unknown"
    if 0 <= node < 26:
        return f"Node {chr(ord('A') + node)}"
    return f"Node {node}"


def write_packet(stream, interface, nanoseconds, source, destination, payload):
    microseconds = nanoseconds // 1000
    data = payload + b"\0" * (-len(payload) % 4)
    header = struct.pack("<IIIII", interface, microseconds >> 32,
                         microseconds & 0xFFFFFFFF, len(payload), len(payload))
    event = ("decrypted" if interface == DECRYPTED else "keys" if interface == SESSION_KEYS
             else "transmit" if interface in (0, 2) else "receive")
    comment = (f"LMCP-SIM|{node_name(source)}|{node_name(destination)}|{event}").encode("utf-8")
    stream.write(block(6, header + data + option(1, comment) + option(0, b"")))
    stream.flush()


def capture(fifo):
    def stop(_signum, _frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        try:
            listener.bind(SOCKET_PATH)
        except OSError as error:
            raise RuntimeError(f"Cannot open {SOCKET_PATH}: {error}. "
                               "Another capture may already be running.") from error
        try:
            os.chmod(SOCKET_PATH, 0o600)
            listener.listen(1)
            with open(fifo, "wb", buffering=0) as stream:
                write_header(stream)
                last_timestamp = 0
                while True:
                    connection, _ = listener.accept()
                    origin = max(time.time_ns(), last_timestamp + 1000)
                    with connection, connection.makefile("r", encoding="ascii") as messages:
                        for line in messages:
                            parts = line.strip().split(" ", 5)
                            if len(parts) != 6 or parts[0] != "LMCP_CAPTURE":
                                raise RuntimeError("Invalid packet event from the simulation")
                            interface, nanoseconds = int(parts[1]), int(parts[2])
                            if not 0 <= interface < len(NAMES) or nanoseconds < 0:
                                raise RuntimeError("Invalid packet event from the simulation")
                            source, destination = int(parts[3]), int(parts[4])
                            last_timestamp = origin + nanoseconds
                            write_packet(stream, interface, last_timestamp, source, destination,
                                         bytes.fromhex(parts[5]))
        finally:
            os.unlink(SOCKET_PATH)


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--extcap-interfaces", action="store_true")
    parser.add_argument("--extcap-dlts", action="store_true")
    parser.add_argument("--extcap-config", action="store_true")
    parser.add_argument("--extcap-interface")
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--fifo")
    args, _ = parser.parse_known_args()

    if args.extcap_interfaces:
        print("extcap {version=1.0}{display=LMCP simulation}")
        print(f"interface {{value={INTERFACE}}}{{display=LMCP ns-3 simulation}}")
    elif args.extcap_dlts and args.extcap_interface == INTERFACE:
        print(f"dlt {{number={LINK_TYPE}}}{{name=USER0}}{{display=Simulated LoRa payload}}")
    elif args.extcap_config and args.extcap_interface == INTERFACE:
        pass
    elif args.capture and args.extcap_interface == INTERFACE and args.fifo:
        capture(args.fifo)
    else:
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError) as error:
        print(f"LMCP capture: {error}", file=sys.stderr)
        sys.exit(1)
