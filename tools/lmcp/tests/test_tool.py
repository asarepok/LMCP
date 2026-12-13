"""Tests for the lmcp tool. Run from tools/lmcp: python3 -m unittest discover -s tests

The end-to-end tests run lmcp add against lmcp_board_fixture, which runs the
boards' own provisioning code on a pseudo-terminal. Set LMCP_BOARD_FIXTURE to
its path, or build it in <repo>/build; without it those tests are skipped.
"""

import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import time
import tty
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

TOOL = Path(__file__).resolve().parents[1]
REPO = TOOL.parents[1]
sys.path.insert(0, str(TOOL))

from lmcp.board import Board, BoardError, parse_line  # noqa: E402
from lmcp.flash import FlashError, erase_settings, find_nvs  # noqa: E402
from lmcp.network import Network, NetworkError  # noqa: E402
from lmcp.record import build_record, names_blob, normalize_name, read_record, role_bits, SIGNED_SIZE  # noqa: E402

FIXTURE = Path(os.environ.get("LMCP_BOARD_FIXTURE") or REPO / "build/lmcp_board_fixture")


class TemporaryHome(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.saved = os.environ.get("LMCP_HOME")
        os.environ["LMCP_HOME"] = self.home.name

    def tearDown(self):
        if self.saved is None:
            os.environ.pop("LMCP_HOME", None)
        else:
            os.environ["LMCP_HOME"] = self.saved
        self.home.cleanup()


class RecordTest(unittest.TestCase):
    def test_layout_and_signature(self):
        root = Ed25519PrivateKey.generate()
        key = bytes(range(32))
        record = build_record(0x1234, 0x0007, role_bits(["endpoint", "relay"]), 2, key, root.sign)
        self.assertEqual(len(record), 103)
        self.assertEqual(record[:7].hex(), "12340007050002")
        self.assertEqual(record[7:39], key)
        root.public_key().verify(record[39:], record[:SIGNED_SIZE])  # raises if wrong
        self.assertEqual(read_record(record)[:4], (0x1234, 7, 0x05, 2))

    def test_rejects_reserved_ids(self):
        sign = Ed25519PrivateKey.generate().sign
        for network_id, node_id in ((0, 1), (1, 0), (0xFFFF, 1), (1, 0xFFFF)):
            with self.assertRaises(ValueError):
                build_record(network_id, node_id, 4, 1, bytes(32), sign)

    def test_names(self):
        self.assertEqual(normalize_name(" Drone "), "drone")
        self.assertEqual(normalize_name("relay_1-a"), "relay_1-a")
        for bad in ("", "a" * 17, "drone one", "dröne", "a.b"):
            self.assertIsNone(normalize_name(bad), bad)
        self.assertEqual(names_blob([(1, "drone"), (0x0102, "gs")]).hex(), "000105" + b"drone".hex() + "010202" +
                         b"gs".hex())
        self.assertEqual(len(names_blob([(i, "n") for i in range(1, 30)])), 16 * 4)


class NetworkTest(TemporaryHome):
    def test_create_load_unlock(self):
        network, key = Network.create("drone-net", "correct horse")
        self.assertTrue(0 < network.network_id < 0xFFFF)
        directory = Path(self.home.name) / "drone-net"
        self.assertEqual(stat.S_IMODE((directory / "root.key").stat().st_mode), 0o600)
        self.assertNotIn("PRIVATE", (directory / "network.json").read_text())
        loaded = Network.load("drone-net")
        self.assertEqual(loaded.root_public_key, network.root_public_key)
        self.assertEqual(loaded.unlock("correct horse").sign(b"x"), key.sign(b"x"))
        with self.assertRaisesRegex(NetworkError, "wrong password"):
            loaded.unlock("wrong")
        with self.assertRaises(NetworkError):
            Network.create("drone-net", "correct horse")

    def test_node_ids_and_names(self):
        network, _ = Network.create("n", "password1")
        self.assertEqual(network.next_node_id(), 1)
        network.add_node("drone", 1, ["endpoint"], 1, bytes(32), bytes(103))
        network.add_node("relay", 3, ["relay"], 1, bytes([1]) * 32, bytes(103))
        self.assertEqual(network.next_node_id(), 2)
        with self.assertRaisesRegex(NetworkError, "already"):
            network.check_new_name("DRONE")
        self.assertEqual(network.check_new_name("Ground"), "ground")
        self.assertEqual(Network.load("n").find_key(bytes([1]) * 32)["name"], "relay")


class LineTest(unittest.TestCase):
    PUB = "ab" * 32

    def test_parse(self):
        self.assertEqual(parse_line(f"LMCP HELLO v1 pub={self.PUB}").state, "waiting")
        self.assertEqual(parse_line(f"LMCP INFO v1 state=waiting pub={self.PUB}").state, "waiting")
        info = parse_line(f"LMCP INFO v1 state=provisioned node=0007 net=12ab version=3 pub={self.PUB}")
        self.assertEqual((info.state, info.node_id, info.network_id, info.version), ("provisioned", 7, 0x12AB, 3))
        self.assertEqual(info.public_key, bytes.fromhex(self.PUB))
        for other in ("LMCP: ready as drone", "LMCP HELLO v2 pub=" + self.PUB, "LMCP HELLO v1 pub=abcd",
                      "LMCP INFO v1 state=provisioned pub=" + self.PUB, "hello", ""):
            self.assertIsNone(parse_line(other), other)


def partition_table(*entries):
    """A partition table image: (type, subtype, offset, size, label) entries."""
    table = b"".join(struct.pack("<HBBII16sI", 0x50AA, *entry, 0) for entry in entries)
    table += struct.pack("<H", 0xEBEB) + b"\xff" * 30  # the checksum entry
    return table + b"\xff" * (0xC00 - len(table))


class WipeTest(unittest.TestCase):
    ARDUINO = partition_table((1, 2, 0x9000, 0x5000, b"nvs"), (1, 0, 0xE000, 0x2000, b"otadata"),
                              (0, 0x10, 0x10000, 0x140000, b"app0"))

    def test_real_table(self):
        # Read from an ESP32-C3 with the Arduino core's default partitions.
        table = bytes.fromhex(
            "aa50010200900000005000006e76730000000000000000000000000000000000"
            "aa50010000e00000002000006f74616461746100000000000000000000000000"
            "aa50001000000100000014006170703000000000000000000000000000000000"
            "ebebffffffffffffffffffffffffffff972dae2ff872a0142d60bad124c0666b")
        self.assertEqual(find_nvs(table + b"\xff" * 32), (0x9000, 0x5000))

    def test_find_nvs(self):
        self.assertEqual(find_nvs(self.ARDUINO), (0x9000, 0x5000))
        moved = partition_table((0, 0, 0x10000, 0x100000, b"factory"), (1, 2, 0x310000, 0x6000, b"nvs"))
        self.assertEqual(find_nvs(moved), (0x310000, 0x6000))
        # A second NVS partition for the sketch's own use: Preferences uses the one named nvs.
        two = partition_table((1, 2, 0x9000, 0x4000, b"app_data"), (1, 2, 0xD000, 0x5000, b"nvs"))
        self.assertEqual(find_nvs(two), (0xD000, 0x5000))
        unnamed = partition_table((1, 2, 0x9000, 0x4000, b"settings"))
        self.assertEqual(find_nvs(unnamed), (0x9000, 0x4000))
        with self.assertRaises(FlashError):
            find_nvs(partition_table((0, 0, 0x10000, 0x100000, b"factory")))
        with self.assertRaises(FlashError):
            find_nvs(b"\xff" * 0xC00)  # erased or unreadable table

    def test_erases_only_the_nvs_partition(self):
        calls = []

        def run(port, *arguments):
            calls.append(arguments)
            if "read-flash" in arguments:
                Path(arguments[-1]).write_bytes(self.ARDUINO)
            return ""

        self.assertEqual(erase_settings("/dev/x", run), (0x9000, 0x5000))
        self.assertEqual(calls[0][:5], ("--after", "no-reset", "read-flash", "0x8000", "0xc00"))
        self.assertEqual(calls[1], ("erase-region", "0x9000", "0x5000"))


@unittest.skipUnless(FIXTURE.is_file(), f"build lmcp_board_fixture first ({FIXTURE})")
class EndToEndTest(TemporaryHome):
    """lmcp add against boards running the real provisioning code."""

    def setUp(self):
        super().setUp()
        self.boards = []

    def tearDown(self):
        for process, master, slave in self.boards:
            process.kill()
            process.wait()
            os.close(master)
            os.close(slave)
        super().tearDown()

    def board(self, seed, running=True):
        """Start a board. Returns the serial device to open."""
        master, slave = os.openpty()
        tty.setraw(slave)
        process = subprocess.Popen([str(FIXTURE), str(seed)] + ([] if running else ["stopped"]),
                                   stdin=master, stdout=master)
        self.boards.append((process, master, slave))
        return os.ttyname(slave)

    def lmcp(self, *args, password="drone-net-pw"):
        env = dict(os.environ, LMCP_PASSWORD=password, PYTHONPATH=str(TOOL))
        result = subprocess.run([sys.executable, "-m", "lmcp", *args], env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=30)
        return result.returncode, result.stdout + result.stderr

    def stored(self, device):
        """The values the board saved, read through its test-only DUMP line."""
        with Board(device) as board:
            board.send("TEST DUMP")
            values, deadline = {}, time.monotonic() + 5
            while True:
                line = board.read_line(deadline)
                self.assertIsNotNone(line, "no dump")
                if line == "TEST END":
                    return values
                if line.startswith("TEST broadcast="):
                    values.setdefault("broadcasts", []).append(line[15:])
                elif line.startswith("TEST "):
                    key, _, value = line[5:].partition("=")
                    values[key] = value

    def test_add_two_boards(self):
        drone = self.board(1)
        code, output = self.lmcp("add", "--port", drone, "--name", "Drone", "--roles", "endpoint",
                                 "--network", "drone-net")
        self.assertEqual(code, 0, output)
        self.assertIn("No network yet", output)
        self.assertIn("drone is node 1.", output)

        network = Network.load("drone-net")
        stored = self.stored(drone)
        record = bytes.fromhex(stored["rec"])
        network_id, node_id, roles, version, key, _ = read_record(record)
        self.assertEqual((network_id, node_id, roles, version), (network.network_id, 1, 0x04, 1))
        Ed25519PublicKey.from_public_bytes(network.root_public_key).verify(record[39:], record[:SIGNED_SIZE])
        self.assertEqual(stored["root"], network.root_public_key.hex())
        self.assertEqual(stored["lease"], "000493e0")  # 300000 ms
        self.assertEqual(stored["names"], names_blob([(1, "drone")]).hex())
        self.assertEqual(network.nodes, [{"name": "drone", "id": 1, "roles": ["endpoint"], "version": 1,
                                          "public_key": key.hex(), "record": record.hex(), "delivered": True}])

        relay = self.board(100)
        code, output = self.lmcp("add", "--port", relay, "--name", "relay1", "--roles", "relay,endpoint")
        self.assertEqual(code, 0, output)
        self.assertNotIn("No network yet", output)
        self.assertIn("relay1 is node 2.", output)
        stored = self.stored(relay)
        self.assertEqual(read_record(bytes.fromhex(stored["rec"]))[2], 0x05)
        self.assertEqual(stored["names"], names_blob([(1, "drone"), (2, "relay1")]).hex())

        # The first board is no longer waiting.
        code, output = self.lmcp("add", "--port", drone, "--name", "other", "--roles", "endpoint")
        self.assertEqual(code, 1)
        self.assertIn("already provisioned as drone (node 1)", output)

    def test_refusals_leave_the_board_waiting(self):
        Network.create("drone-net", "drone-net-pw")
        device = self.board(1)
        code, output = self.lmcp("add", "--port", device, "--name", "drone", "--roles", "endpoint",
                                 password="wrong")
        self.assertEqual(code, 1)
        self.assertIn("wrong password", output)
        Network.load("drone-net").add_node("drone", 1, ["endpoint"], 1, bytes(32), bytes(103))
        code, output = self.lmcp("add", "--port", device, "--name", "DRONE", "--roles", "endpoint")
        self.assertEqual(code, 1)
        self.assertIn("already a node named drone", output)
        code, output = self.lmcp("add", "--port", device, "--name", "ground", "--roles", "pilot")
        self.assertEqual(code, 1)
        self.assertIn("roles are endpoint, relay and admin", output)
        self.assertNotIn("rec", self.stored(device))
        code, output = self.lmcp("add", "--port", device, "--name", "ground", "--roles", "ground")
        self.assertEqual(code, 0, output)
        self.assertIn("ground is node 2.", output)
        self.assertEqual(read_record(bytes.fromhex(self.stored(device)["rec"]))[2], 0x06)

    def test_replace_a_board(self):
        old = self.board(1)
        code, output = self.lmcp("add", "--port", old, "--name", "drone", "--roles", "endpoint",
                                 "--network", "drone-net")
        self.assertEqual(code, 0, output)
        new = self.board(150)  # a wiped or replacement board has a new key
        code, output = self.lmcp("add", "--port", new, "--name", "drone", "--roles", "endpoint")
        self.assertEqual(code, 1)
        self.assertIn("--replace", output)
        code, output = self.lmcp("add", "--port", new, "--name", "Drone", "--replace")
        self.assertEqual(code, 0, output)
        self.assertIn("drone is node 1.", output)
        network_id, node_id, roles, version, key, _ = read_record(bytes.fromhex(self.stored(new)["rec"]))
        self.assertEqual((node_id, roles, version), (1, 0x04, 2))  # same ID and roles, newer version
        node = Network.load("drone-net").nodes
        self.assertEqual(len(node), 1)
        self.assertEqual((node[0]["version"], node[0]["public_key"]), (2, key.hex()))

    def record_on(self, device):
        return read_record(bytes.fromhex(self.stored(device)["rec"]))

    def test_roles_revoke_sync_and_list(self):
        drone, ground, relay = self.board(1), self.board(100), self.board(50, running=False)
        for device, name, roles in ((drone, "drone", "endpoint"), (ground, "ground", "ground"),
                                    (relay, "relay1", "relay")):
            code, output = self.lmcp("add", "--port", device, "--name", name, "--roles", roles,
                                     "--network", "drone-net")
            self.assertEqual(code, 0, output)

        # The node's own board gets its new record directly; its node applies and broadcasts it.
        code, output = self.lmcp("roles", "drone", "relay,endpoint", "--port", drone)
        self.assertEqual(code, 0, output)
        self.assertIn("drone: now endpoint, relay (version 2)", output)
        self.assertEqual(self.record_on(drone)[2:4], (0x05, 2))
        v2 = Network.load("drone-net").find_name("drone")["record"]
        self.assertEqual(self.stored(drone)["broadcasts"], ["own:" + v2])

        # Through another running board, it is broadcast.
        code, output = self.lmcp("roles", "drone", "endpoint", "--port", ground)
        self.assertEqual(code, 0, output)
        self.assertIn("drone: broadcast through ground", output)
        v3 = Network.load("drone-net").find_name("drone")
        self.assertEqual((v3["version"], v3["delivered"]), (3, True))
        self.assertEqual(self.stored(ground)["broadcasts"], ["any:" + v3["record"]])
        self.assertEqual(self.record_on(drone)[3], 2)  # the drone's board itself still has version 2

        # sync gives the drone's board its newest record and every board the names.
        code, output = self.lmcp("sync", "--port", drone)
        self.assertEqual(code, 0, output)
        self.assertEqual(self.record_on(drone)[2:4], (0x04, 3))
        self.assertEqual(self.stored(drone)["names"],
                         names_blob([(1, "drone"), (2, "ground"), (3, "relay1")]).hex())

        # A board whose node is not running cannot broadcast: the record waits.
        code, output = self.lmcp("revoke", "drone", "--port", relay)
        self.assertEqual(code, 1)
        self.assertIn("--yes", output)
        code, output = self.lmcp("revoke", "drone", "--yes", "--port", relay)
        self.assertEqual(code, 0, output)
        self.assertIn("not running", output)
        self.assertIn("drone: not delivered yet", output)
        code, output = self.lmcp("list")
        self.assertEqual(code, 0, output)
        self.assertRegex(output, r"drone\s+1\s+4\s+revoked\s+\(not delivered yet")
        self.assertRegex(output, r"ground\s+2\s+1\s+admin, endpoint\n")
        code, output = self.lmcp("sync", "--port", ground)
        self.assertEqual(code, 0, output)
        self.assertIn("drone: broadcast through ground", output)
        revoked = Network.load("drone-net").find_name("drone")
        self.assertTrue(revoked["delivered"])
        self.assertEqual(read_record(bytes.fromhex(revoked["record"]))[2:4], (0, 4))

        # A revoked name can be given to a new board, which is asked for roles again.
        code, output = self.lmcp("add", "--port", self.board(200), "--name", "drone", "--replace")
        self.assertEqual(code, 1)
        self.assertIn("roles", output)

        code, output = self.lmcp("roles", "nobody", "relay")
        self.assertEqual(code, 1)
        self.assertIn("no node named nobody", output)

    def test_no_board_on_port(self):
        master, slave = os.openpty()
        try:
            code, output = self.lmcp("add", "--port", os.ttyname(slave), "--name", "x", "--roles", "endpoint")
        finally:
            os.close(master)
            os.close(slave)
        self.assertEqual(code, 1)
        self.assertIn("no LMCP board answered", output)


if __name__ == "__main__":
    unittest.main()
