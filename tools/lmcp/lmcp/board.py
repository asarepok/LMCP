"""Finding boards on serial ports and talking the LMCP provisioning lines."""

import os
import time
from dataclasses import dataclass

import serial
from serial.tools import list_ports

BAUD = 115200
CHUNK = 64          # bytes written at a time
CHUNK_PAUSE = 0.02  # seconds between pieces

# USB chips found on ESP32 boards, most likely first.
KNOWN_USB = {0x303A: "Espressif USB", 0x10C4: "CP210x USB", 0x1A86: "CH340 USB", 0x0403: "FTDI USB"}

ERRORS = {
    "format": "the board did not understand the message",
    "record": "the identity record was refused",
    "signature": "the board could not verify the network signature",
    "wrong-board": "the record was made for a different board",
    "lease": "the lease value was refused",
    "names": "the node-name list was refused",
    "root": "the board belongs to a different network; wipe it first",
    "node": "the board is a different node",
    "version": "the board already has this record or a newer one",
    "storage": "the board could not save to its flash",
    "not-provisioned": "the board is not provisioned yet",
    "unknown-command": "the board's LMCP library is too old for this tool",
    "not-supported": "the board's sketch cannot broadcast records",
    "not-started": "the board's node is not running (no radio?), so it cannot broadcast",
    "refused": "the board's node refused the record (an older version, or its send queue is full)",
}


class BoardError(Exception):
    pass


@dataclass
class Info:
    state: str                # "waiting" or "provisioned"
    public_key: bytes
    node_id: int = 0
    network_id: int = 0
    version: int = 0


def parse_line(line):
    """Parse a HELLO or INFO line. Returns Info, or None for any other line."""
    words = line.split()
    if len(words) < 3 or words[0] != "LMCP" or words[2] != "v1":
        return None
    fields = dict(w.split("=", 1) for w in words[3:] if "=" in w)
    try:
        public_key = bytes.fromhex(fields["pub"])
        if len(public_key) != 32:
            return None
        if words[1] == "HELLO":
            return Info("waiting", public_key)
        if words[1] == "INFO" and fields.get("state") == "waiting":
            return Info("waiting", public_key)
        if words[1] == "INFO" and fields.get("state") == "provisioned":
            return Info("provisioned", public_key, int(fields["node"], 16), int(fields["net"], 16),
                        int(fields["version"]))
    except (KeyError, ValueError):
        return None
    return None


def candidate_ports():
    """USB serial ports, known ESP32 USB chips first. Returns [(device, description)]."""
    ports = [p for p in list_ports.comports() if p.vid is not None]
    ports.sort(key=lambda p: (p.vid not in KNOWN_USB, list(KNOWN_USB).index(p.vid) if p.vid in KNOWN_USB else 0,
                              p.device))
    return [(p.device, KNOWN_USB.get(p.vid, p.description or "USB serial")) for p in ports]


class Board:
    """An open connection to one board."""

    def __init__(self, device):
        self.device = device
        connection = serial.Serial()
        connection.port = device
        connection.baudrate = BAUD
        connection.timeout = 0.1
        connection.write_timeout = 2
        try:
            connection.exclusive = True  # catches some other programs holding the port
        except (AttributeError, ValueError):
            pass
        try:
            connection.open()
        except (serial.SerialException, OSError) as error:
            if not os.path.exists(device):
                raise BoardError(f"there is no port {device}. Check the name: plugged-in boards "
                                 "are found automatically without --port") from None
            raise BoardError(f"cannot open {device}: it may be in use, for example by the "
                             f"Arduino Serial Monitor. Close it and try again. ({error})") from None
        # On ESP32 boards DTR and RTS drive reset and boot mode. The port opens with
        # both high, which is harmless. Lower RTS first: DTR low while RTS is high
        # resets an ESP32-C3 or S3 through its built-in USB, and a board that is not
        # provisioned yet makes a new key pair at every reset.
        for line in ("rts", "dtr"):
            try:
                setattr(connection, line, False)
            except (serial.SerialException, OSError):
                pass  # not every port has these lines
        self.connection = connection
        self.buffer = b""

    def close(self):
        self.connection.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def send(self, line):
        try:
            # In pieces: an ESP32's USB receive buffer holds 256 bytes, and a board
            # that reads it every few milliseconds loses the end of a long line sent
            # at once. No flush(): it waits until the other side reads, maybe forever.
            data = line.encode("ascii") + b"\n"
            for start in range(0, len(data), CHUNK):
                if start:
                    time.sleep(CHUNK_PAUSE)
                self.connection.write(data[start:start + CHUNK])
        except (serial.SerialException, OSError) as error:
            raise BoardError(f"cannot write to {self.device}: {error}") from None

    def read_line(self, deadline):
        """Next line before the deadline (time.monotonic()), or None."""
        while time.monotonic() < deadline:
            if b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                return line.decode("ascii", "replace").strip()
            try:
                chunk = self.connection.read(256)
            except (serial.SerialException, OSError) as error:
                raise BoardError(f"cannot read from {self.device}: {error}") from None
            self.buffer = (self.buffer + chunk)[-4096:]
        return None

    def info(self, timeout=2.5):
        """Ask the board who it is. Returns Info, or None if no LMCP board answers."""
        deadline = time.monotonic() + timeout
        heard = None
        next_send = time.monotonic()
        while time.monotonic() < deadline:
            if time.monotonic() >= next_send:  # ask again each second: a board may still be starting
                self.send("LMCP INFO")
                next_send = time.monotonic() + 1.0
            line = self.read_line(min(deadline, next_send))
            if line is None:
                continue
            info = parse_line(line)
            if info is not None and line.startswith("LMCP INFO"):
                return info
            heard = heard or info  # a HELLO while the INFO answer is on its way
        return heard

    def command(self, line, timeout=5.0):
        """Send a command and return the words after OK. Raises BoardError on ERROR."""
        self.send(line)
        deadline = time.monotonic() + timeout
        while True:
            reply = self.read_line(deadline)
            if reply is None:
                raise BoardError(f"the board on {self.device} did not answer")
            if reply.startswith("LMCP OK"):
                return dict(w.split("=", 1) for w in reply.split()[2:] if "=" in w)
            if reply.startswith("LMCP ERROR"):
                reason = reply.split()[2] if len(reply.split()) > 2 else "unknown"
                raise BoardError(ERRORS.get(reason, f"the board answered: {reply}"))

    def provision(self, record, root_public_key, lease_ms, names):
        line = f"LMCP PROVISION rec={record.hex()} root={root_public_key.hex()} lease={lease_ms}"
        if names:
            line += f" names={names.hex()}"
        return int(self.command(line)["node"], 16)


def probe(device):
    """Returns (Info or None, error text or None) for one port."""
    try:
        with Board(device) as board:
            return board.info(), None
    except BoardError as error:
        return None, str(error)
