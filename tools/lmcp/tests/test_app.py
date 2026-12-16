"""Tests for the network view (lmcp.health), the app's controller (lmcp.link) and the app.

Run from tools/lmcp: python3 -m unittest discover -s tests
The app test needs textual; without it that test is skipped.
"""

import asyncio
import queue
import struct
import sys
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOL))

from lmcp.health import (COUNTERS, NO_SNR, Network, delta, parse_report, signed_delta,  # noqa: E402
                         topic_id)
from lmcp.link import CHAT, HEALTH_ID, Controller  # noqa: E402

DRONE, RELAY1, RELAY2, GROUND = 1, 2, 3, 4


def report_bytes(uptime=100, counters=None, routes=(), neighbours=()):
    """A §9.2 report. neighbours: (node, heard, rssi total, snr total, lowest, since, sends, tx, failures)."""
    values = [0] * len(COUNTERS)
    for name, value in (counters or {}).items():
        values[COUNTERS.index(name)] = value
    out = bytes([1]) + struct.pack(">I", uptime) + struct.pack(">9I", *values)
    out += bytes([len(routes)]) + b"".join(struct.pack(">HHB", *r) for r in routes)
    out += bytes([len(neighbours)]) + b"".join(struct.pack(">HIiibHIII", *n) for n in neighbours)
    return out


def neighbour(node, heard, rssi, snr_db, since=1, sends=0, tx=0, failures=0):
    """Totals for heard packets that all had this RSSI and SNR."""
    quarter = int(snr_db * 4)
    return (node, heard, rssi * heard, quarter * heard, quarter if heard else NO_SNR, since, sends, tx, failures)


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class ReportTest(unittest.TestCase):
    def test_topic_ids(self):
        self.assertEqual(topic_id("lmcp.health"), 0x1558)
        self.assertEqual(topic_id("telemetry"), 0x6F50)
        self.assertEqual(topic_id("LMCP.Health"), 0x1558)
        self.assertEqual(HEALTH_ID, 0x1558)

    def test_parse(self):
        data = report_bytes(uptime=4242, counters={"sent": 7, "channel_busy": 3},
                            routes=[(DRONE, RELAY2, 3), (RELAY2, RELAY2, 1)],
                            neighbours=[neighbour(RELAY2, 10, -91, 6.0, sends=4, tx=5, failures=1)])
        self.assertEqual(len(data), 43 + 2 * 5 + 29)
        report = parse_report(data)
        self.assertEqual(report.uptime, 4242)
        self.assertEqual(report.counters["sent"], 7)
        self.assertEqual(report.counters["channel_busy"], 3)
        self.assertEqual(report.routes, [(DRONE, RELAY2, 3), (RELAY2, RELAY2, 1)])
        n = report.neighbours[0]
        self.assertEqual((n.node, n.heard, n.rssi_total, n.snr_total, n.lowest_snr), (RELAY2, 10, -910, 240, 24))
        self.assertEqual((n.hop_sends, n.hop_transmissions, n.hop_failures), (4, 5, 1))

    def test_malformed(self):
        good = report_bytes(neighbours=[neighbour(RELAY2, 1, -90, 5)])
        for bad in (b"", good[:42], bytes([2]) + good[1:], good[:-1], good + b"\0"):
            with self.assertRaises(ValueError):
                parse_report(bad)

    def test_wrapping_counters(self):
        self.assertEqual(delta(5, 0xFFFFFFFE), 7)
        self.assertEqual(signed_delta(0x00000010, 0xFFFFFFF0), 0x20)
        self.assertEqual(signed_delta(-100 & 0xFFFFFFFF, 0), -100)


class NetworkTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.net = Network(GROUND, {DRONE: "drone", RELAY1: "relay1", RELAY2: "relay2", GROUND: "ground"},
                           spreading_factor=7, interval=10, clock=self.clock)

    def feed(self, node, uptime, routes=(), neighbours=()):
        self.net.add_report(node, parse_report(report_bytes(uptime, routes=routes, neighbours=neighbours)))

    def two_reports(self, node, first, second, routes=()):
        """A baseline report, then one 10 s later; returns nothing, advances the clock."""
        self.feed(node, 100, routes, first)
        self.clock.now += 10
        self.feed(node, 110, routes, second)

    def test_first_report_is_the_baseline(self):
        self.feed(GROUND, 100, neighbours=[neighbour(RELAY2, 50, -91, 6)])
        d = self.net.directions[(RELAY2, GROUND)]
        self.assertIsNone(d.averages(self.clock.now))
        self.assertEqual(self.net.direction_state(d, self.clock.now)[0], "unknown")

    def test_averages_from_changes(self):
        # 50 packets at -91 dBm / 6 dB, then 10 more at -101 dBm / 2 dB.
        first = (RELAY2, 50, -91 * 50, 24 * 50, 24, 1, 0, 0, 0)
        second = (RELAY2, 60, -91 * 50 - 101 * 10, 24 * 50 + 8 * 10, 8, 1, 0, 0, 0)
        self.two_reports(GROUND, [first], [second])
        rssi, snr, lowest, heard = self.net.directions[(RELAY2, GROUND)].averages(self.clock.now)
        self.assertEqual(heard, 10)
        self.assertAlmostEqual(rssi, -101)
        self.assertAlmostEqual(snr, 2.0)
        self.assertAlmostEqual(lowest, 2.0)

    def test_restart_uses_values_as_they_are(self):
        self.feed(RELAY2, 500, neighbours=[neighbour(GROUND, 900, -91, 6)])
        self.clock.now += 10
        self.feed(RELAY2, 3, neighbours=[neighbour(GROUND, 4, -95, 5)])
        self.assertEqual(self.net.node(RELAY2).restarts, 1)
        averages = self.net.directions[(GROUND, RELAY2)].averages(self.clock.now)
        self.assertEqual(averages[3], 4)
        self.assertAlmostEqual(averages[0], -95)

    def test_link_states(self):
        # Strong both ways: good. SF7 limit is -7.5 dB, so 6 dB is a 13.5 dB margin.
        self.two_reports(GROUND, [neighbour(RELAY2, 10, -91, 6)], [neighbour(RELAY2, 20, -91, 6)])
        self.two_reports(RELAY2, [neighbour(GROUND, 10, -91, 6)], [neighbour(GROUND, 20, -91, 6)])
        self.assertEqual(self.net.link_state(GROUND, RELAY2), "good")
        # A weak direction makes the link poor: routes need both directions.
        self.two_reports(GROUND, [neighbour(RELAY1, 10, -124, -8)], [neighbour(RELAY1, 20, -124, -8)])
        self.two_reports(RELAY1, [neighbour(GROUND, 10, -90, 6)], [neighbour(GROUND, 20, -90, 6)])
        self.assertEqual(self.net.link_state(GROUND, RELAY1), "poor")

    def test_lost_and_stale(self):
        self.two_reports(GROUND, [neighbour(RELAY2, 10, -91, 6)], [neighbour(RELAY2, 20, -91, 6)])
        d = self.net.directions[(RELAY2, GROUND)]
        self.assertEqual(self.net.direction_state(d, self.clock.now)[0], "good")
        # The receiver reports not hearing the sender for 40 s: lost.
        self.clock.now += 10
        self.feed(GROUND, 120, neighbours=[neighbour(RELAY2, 20, -91, 6, since=40)])
        self.assertEqual(self.net.direction_state(d, self.clock.now)[0], "lost")
        # No report from the receiver for over three intervals: stale, not lost.
        self.clock.now += 40
        self.assertEqual(self.net.direction_state(d, self.clock.now)[0], "stale")
        # Its first report after the gap still says "not heard for 40 s": that
        # describes the gap, so the link is not called lost yet.
        self.feed(GROUND, 160, neighbours=[neighbour(RELAY2, 20, -91, 6, since=40)])
        self.assertEqual(self.net.direction_state(d, self.clock.now)[0], "stale")
        self.clock.now += 10
        self.feed(GROUND, 170, neighbours=[neighbour(RELAY2, 30, -91, 6, since=1)])
        self.assertEqual(self.net.direction_state(d, self.clock.now)[0], "good")

    def test_paths_from_route_tables(self):
        self.feed(GROUND, 100, routes=[(DRONE, RELAY2, 3), (RELAY2, RELAY2, 1)])
        self.feed(RELAY2, 100, routes=[(DRONE, RELAY1, 2)])
        self.feed(RELAY1, 100, routes=[(DRONE, DRONE, 1)])
        self.assertEqual(self.net.path(GROUND, DRONE), [GROUND, RELAY2, RELAY1, DRONE])
        self.assertEqual(self.net.path(GROUND, RELAY2), [GROUND, RELAY2])
        self.assertIsNone(self.net.path(GROUND, RELAY1))
        # A loop in the tables is no path.
        self.feed(RELAY1, 101, routes=[(DRONE, RELAY2, 2)])
        self.assertIsNone(self.net.path(GROUND, DRONE))

    def test_one_report_without_a_route_is_normal(self):
        self.feed(GROUND, 100, routes=[(RELAY2, RELAY2, 1)])
        self.feed(RELAY2, 100)
        self.clock.now += 10
        self.feed(GROUND, 110)
        self.feed(RELAY2, 110)
        self.assertFalse(self.net.route_missing(RELAY2))
        self.assertNotIn("no route to relay2", self.net.assess()[1])
        self.clock.now += 10
        self.feed(GROUND, 120)
        self.feed(RELAY2, 120)
        self.assertTrue(self.net.route_missing(RELAY2))
        self.assertIn("no route to relay2", self.net.assess()[1])

    def test_assessment(self):
        self.assertEqual(self.net.assess()[0], "starting")
        for node in (DRONE, RELAY1, RELAY2):
            self.feed(node, 100)
        self.feed(GROUND, 100, routes=[(DRONE, DRONE, 1), (RELAY1, RELAY1, 1), (RELAY2, RELAY2, 1)])
        self.assertEqual(self.net.assess()[0], "healthy")
        self.clock.now += 11   # a failed send well after the drone's last report
        self.net.unreachable(DRONE)
        state, reasons = self.net.assess()
        self.assertEqual(state, "critical")
        self.assertIn("drone unreachable", reasons)
        self.net.reachable(DRONE)
        self.assertEqual(self.net.node(DRONE).unreachable_since, 0.0)
        # A late failure from a send started before the drone came back.
        self.net.unreachable(DRONE)
        self.assertEqual(self.net.node(DRONE).unreachable_since, 0.0)
        self.assertTrue(any("is back after" in text for _, text in self.net.events))
        # Reports stop: late, then unreachable.
        self.clock.now += 19
        self.assertEqual(self.net.status(DRONE), "late")
        self.clock.now += 20
        self.assertEqual(self.net.status(DRONE), "unreachable")
        # A ping answer before its reports resume: late, not unreachable.
        self.net.reachable(DRONE)
        self.assertEqual(self.net.status(DRONE), "late")

    def test_single_point_of_failure(self):
        # ground - relay2 - relay1 - drone, all links good: relay2 and relay1 are cuts.
        heard_by = {GROUND: [RELAY2], RELAY2: [GROUND, RELAY1], RELAY1: [RELAY2, DRONE], DRONE: [RELAY1]}
        for count, uptime in ((10, 100), (20, 110)):
            for node, senders in heard_by.items():
                self.feed(node, uptime, neighbours=[neighbour(n, count, -90, 6) for n in senders])
            self.clock.now += 10
        self.assertEqual(sorted(self.net.single_points()), [RELAY1, RELAY2])

    def test_loss_and_latency(self):
        self.net.add_update(RELAY2, 0)
        self.net.add_update(RELAY2, 0)
        self.net.add_update(RELAY2, 1)
        self.assertAlmostEqual(self.net.loss(RELAY2), 1 / 4)
        for ms in (300, 500, 400):
            self.net.add_ping(RELAY2, ms)
        self.net.add_ping(RELAY2, None)
        average, lowest, highest, jitter = self.net.latency(RELAY2)
        self.assertEqual((average, lowest, highest), (400, 300, 500))
        self.assertAlmostEqual(jitter, 150)


class SummaryTest(unittest.TestCase):
    """The simple view's sentence."""

    def setUp(self):
        try:
            from lmcp import app
        except ImportError:
            self.skipTest("textual is not installed")
        self.app = app
        self.clock = Clock()
        self.net = Network(GROUND, {DRONE: "drone", RELAY1: "relay1", RELAY2: "relay2", GROUND: "ground"},
                           interval=10, clock=self.clock)
        for node in (DRONE, RELAY1, RELAY2):
            self.net.node(node)   # as the controller does for every named node

    def chain(self, count, uptime):
        heard_by = {GROUND: [RELAY2], RELAY2: [GROUND, RELAY1], RELAY1: [RELAY2, DRONE], DRONE: [RELAY1]}
        routes = {GROUND: [(DRONE, RELAY2, 3), (RELAY1, RELAY2, 2), (RELAY2, RELAY2, 1)],
                  RELAY2: [(DRONE, RELAY1, 2), (RELAY1, RELAY1, 1), (GROUND, GROUND, 1)],
                  RELAY1: [(DRONE, DRONE, 1), (GROUND, RELAY2, 2)], DRONE: [(GROUND, RELAY1, 3)]}
        for node, senders in heard_by.items():
            self.net.add_report(node, parse_report(report_bytes(
                uptime, routes=routes[node], neighbours=[neighbour(n, count, -90, 6) for n in senders])))

    def test_weak_link(self):
        self.chain(10, 100)
        self.clock.now += 10
        self.chain(20, 110)
        # relay2 now hears 100 packets from relay1 at -6 dB: 1.5 dB above the SF7 limit.
        self.net.add_report(RELAY2, parse_report(report_bytes(
            120, routes=[(DRONE, RELAY1, 2), (RELAY1, RELAY1, 1), (GROUND, GROUND, 1)],
            neighbours=[neighbour(GROUND, 30, -90, 6), (RELAY1, 120, -90 * 20 - 118 * 100, 24 * 20 - 24 * 100,
                                                        -24, 1, 0, 0, 0)])))
        self.assertEqual(self.app.signal_state(self.net, RELAY2, RELAY1, self.clock.now), "weak")
        badge, sentence = self.app.summary(self.net, self.clock.now)
        self.assertEqual(badge, "weak")
        self.assertIn("the relay2 – relay1 signal is weak", sentence)

    def test_sentences(self):
        self.assertEqual(self.app.summary(self.net, self.clock.now)[1], "Waiting for the first reports from the nodes…")
        self.net.add_report(RELAY2, parse_report(report_bytes()))
        state, sentence = self.app.summary(self.net, self.clock.now)
        self.assertEqual(sentence, "2 of 4 nodes are connected, but drone and relay1 still connecting.")
        self.chain(10, 100)
        self.clock.now += 10
        self.chain(20, 110)
        self.assertEqual(self.app.summary(self.net, self.clock.now), ("working", "All 4 nodes are connected."))
        self.assertEqual(self.app.signal_state(self.net, GROUND, RELAY2, self.clock.now), "strong")
        # Reports late, for example just after an outage.
        self.clock.now += 30
        state, sentence = self.app.summary(self.net, self.clock.now)
        self.assertEqual(state, "connecting")
        self.assertIn("waiting for new reports from drone, relay1 and relay2", sentence)
        self.clock.now -= 30
        # relay2 goes quiet: the others are cut off behind it.
        self.clock.now += 11
        self.net.unreachable(DRONE)
        self.net.unreachable(RELAY1)
        self.assertEqual(self.app.summary(self.net, self.clock.now),
                         ("unreachable", "drone and relay1 can't be reached. Messages to them go through relay2."))
        self.net.unreachable(RELAY2)
        self.assertEqual(self.app.summary(self.net, self.clock.now)[1],
                         "relay2 stopped answering, so drone and relay1 can't be reached either.")


class ControllerTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.sent = []
        self.ctl = Controller(self.sent.append, interval=10, clock=self.clock)

    def attach(self):
        self.ctl.poll()
        self.assertEqual(self.sent, ["LMCP ATTACH"])
        for line in ("LMCP ATTACHED v1 node=4 net=0d0e", "LMCP NAME id=1 name=drone",
                     "LMCP NAME id=3 name=relay2", "LMCP NAME id=4 name=ground", "LMCP OK"):
            self.ctl.handle(line)
        self.sent.clear()

    def answer_all(self):
        for _ in range(len(self.ctl._pending)):
            self.ctl.handle("LMCP OK")

    def test_attach_subscribes_and_reports(self):
        self.attach()
        self.assertEqual(self.ctl.node_id, 4)
        self.assertEqual(self.ctl.network_id, 0x0D0E)
        self.assertEqual(sorted(self.ctl.subscriptions), [1, 3])
        self.ctl.poll()
        self.assertIn("LMCP HEALTH", self.sent)
        subscribes = [s for s in self.sent if s.startswith("LMCP SUBSCRIBE")]
        self.assertEqual(subscribes, [f"LMCP SUBSCRIBE to={n} topic=lmcp.health every=10000 lease=60000"
                                      for n in (1, 3)])
        self.assertEqual([s for s in self.sent if s.startswith("LMCP PING")], ["LMCP PING to=1"])

    def test_reports_reach_the_network(self):
        self.attach()
        data = report_bytes(routes=[(1, 3, 2)]).hex()
        self.ctl.handle(f"LMCP HEALTH node=4 data={data}")
        self.ctl.handle(f"LMCP PUBLISH from=3 topic=1558 seq=1 lost=0 data={report_bytes().hex()}")
        self.assertEqual(self.ctl.network.routes_of(4), [(1, 3, 2)])
        self.assertEqual(self.ctl.subscriptions[3].state, "active")
        self.assertTrue(self.ctl.network.node(3).last_report)
        # A report that does not parse is ignored.
        self.ctl.handle("LMCP HEALTH node=4 data=00")
        self.assertEqual(self.ctl.network.routes_of(4), [(1, 3, 2)])

    def test_ended_subscription_is_renewed(self):
        self.attach()
        self.ctl.poll()
        self.answer_all()
        self.ctl.handle("LMCP ENDED from=3 topic=1558")
        self.sent.clear()
        self.clock.now += 5
        self.ctl.poll()
        self.assertFalse(any(s.startswith("LMCP SUBSCRIBE to=3") for s in self.sent))
        self.clock.now += 6
        self.ctl.poll()
        self.assertTrue(any(s.startswith("LMCP SUBSCRIBE to=3") for s in self.sent))

    def test_node_that_is_not_an_admin_stops_asking_for_reports(self):
        self.attach()
        self.ctl.poll()
        self.answer_all()
        self.ctl.handle("LMCP REFUSED from=1 topic=1558 status=3")
        self.assertTrue(self.ctl.not_admin)
        self.assertEqual({s.state for s in self.ctl.subscriptions.values()}, {"refused"})
        # Neither time nor a node answering a ping asks again.
        self.ctl.handle("LMCP PONG from=3 result=ok ms=300")
        self.ctl.handle("LMCP REFUSED from=3 topic=1558 status=3")
        self.sent.clear()
        for _ in range(20):
            self.clock.now += 10
            self.ctl.poll()
            self.answer_all()
        self.assertFalse(any(s.startswith("LMCP SUBSCRIBE") for s in self.sent))
        self.assertTrue(any(s.startswith("LMCP PING") for s in self.sent))
        self.assertEqual(sum("not an admin" in e[1] for e in self.ctl.network.events), 1)
        # After a restart, perhaps with new roles, it asks once more.
        self.ctl.handle("LMCP: ready as ground (node 0x0004, network 0x0d0e)")
        self.assertFalse(self.ctl.not_admin)

    def test_busy_refusal_is_asked_again(self):
        self.attach()
        self.ctl.poll()
        self.answer_all()
        self.ctl.handle("LMCP REFUSED from=3 topic=1558 status=2")
        self.assertFalse(self.ctl.not_admin)
        self.sent.clear()
        self.clock.now += 61
        self.ctl.poll()
        self.assertTrue(any(s.startswith("LMCP SUBSCRIBE to=3") for s in self.sent))

    def test_node_back_after_an_outage(self):
        self.attach()
        self.ctl.poll()
        self.answer_all()
        self.ctl.handle("LMCP SENDFAILED peer=3 reason=no-route")
        self.ctl.handle("LMCP ENDED from=3 topic=1558")
        self.assertEqual(self.ctl.network.status(3), "unreachable")
        self.sent.clear()
        self.clock.now += 1
        self.ctl.handle("LMCP PONG from=3 result=ok ms=420")
        self.assertNotEqual(self.ctl.network.status(3), "unreachable")
        self.ctl.poll()
        self.assertTrue(any(s.startswith("LMCP SUBSCRIBE to=3") for s in self.sent))

    def test_chat(self):
        self.attach()
        changes = []
        self.ctl.chat_listeners.append(changes.append)
        self.assertIsNone(self.ctl.say(1, "x" * 223))
        message = self.ctl.say(1, "hello drone")
        self.assertEqual(message.state, "queued")
        self.ctl.poll()
        expected = "LMCP SEND to=1 data=" + (bytes([CHAT]) + b"hello drone").hex()
        self.assertIn(expected, self.sent)
        self.assertEqual(message.state, "sending")
        self.answer_all()
        self.ctl.handle("LMCP DELIVERY to=1 result=ok")
        self.assertEqual(message.state, "delivered")
        # A busy node: the message waits and is sent again.
        again = self.ctl.say(1, "second")
        self.sent.clear()
        self.ctl.poll()
        self.ctl.handle("LMCP ERROR busy")
        for _ in range(len(self.ctl._pending)):
            self.ctl.handle("LMCP OK")
        self.assertEqual(again.state, "queued")
        # Incoming chat; other data is not chat.
        self.ctl.handle("LMCP RECV from=3 data=" + (bytes([CHAT]) + "Akwaaba, ɛte sɛn?".encode()).hex())
        self.ctl.handle("LMCP RECV from=3 data=02ff")
        received = [m for m in self.ctl.chat if not m.outgoing]
        self.assertEqual([(m.peer, m.text) for m in received], [(3, "Akwaaba, ɛte sɛn?")])
        self.assertIn(message, changes)

    def test_events_before_attaching_are_ignored(self):
        self.ctl.handle("LMCP PUBLISH from=3 topic=1558 seq=4 lost=0 data=00")
        self.ctl.handle("LMCP PONG from=3 result=ok ms=300")
        self.assertIsNone(self.ctl.network)
        self.attach()
        self.assertTrue(self.ctl.attached)

    def test_board_restart_attaches_again(self):
        self.attach()
        self.ctl.poll()
        self.answer_all()
        self.ctl.handle(f"LMCP PUBLISH from=3 topic=1558 seq=0 lost=0 data={report_bytes().hex()}")
        network = self.ctl.network
        self.sent.clear()
        self.ctl.handle("LMCP: ready as ground (node 0x0004, network 0x0d0e)")
        self.assertFalse(self.ctl.attached)
        self.ctl.poll()
        self.assertEqual(self.sent, ["LMCP ATTACH"])
        self.ctl.handle("LMCP ATTACHED v1 node=4 net=0d0e")
        self.assertIs(self.ctl.network, network)       # measurements kept
        self.ctl.handle("LMCP NAME id=1 name=drone")
        self.ctl.handle("LMCP NAME id=3 name=relay2")
        self.ctl.handle("LMCP NAME id=4 name=ground")
        self.ctl.handle("LMCP OK")
        self.sent.clear()
        self.ctl.poll()
        self.assertEqual(len([s for s in self.sent if s.startswith("LMCP SUBSCRIBE")]), 2)

    def test_lost_pong_does_not_stop_pings(self):
        self.attach()
        self.ctl.poll()
        self.answer_all()
        self.clock.now += 61
        self.sent.clear()
        self.ctl.poll()
        self.assertTrue(any(s.startswith("LMCP PING") for s in self.sent))

    def test_send_errors(self):
        self.attach()
        busy = self.ctl.say(1, "one")
        self.ctl.poll()
        while self.ctl._pending and self.ctl._pending[0][0] != "send":
            self.ctl.handle("LMCP OK")
        self.ctl.handle("LMCP ERROR busy")
        self.assertEqual(busy.state, "queued")
        self.sent.clear()
        self.ctl.poll()
        self.assertFalse(any(s.startswith("LMCP SEND") for s in self.sent))   # waits before trying again
        self.clock.now += 3
        self.ctl.poll()
        self.assertTrue(any(s.startswith("LMCP SEND") for s in self.sent))
        while self.ctl._pending and self.ctl._pending[0][0] != "send":
            self.ctl.handle("LMCP OK")
        self.ctl.handle("LMCP ERROR format")
        self.assertEqual(busy.state, "failed")
        # A DELIVERY line that never comes: delivery is unknown, and chat goes on.
        later = self.ctl.say(1, "two")
        self.ctl.poll()
        self.answer_all()
        self.clock.now += 121
        self.ctl.poll()
        self.assertEqual(later.state, "unconfirmed")
        self.assertIsNone(self.ctl._sending)

    def test_not_started(self):
        self.attach()
        self.ctl.poll()
        self.ctl.handle("LMCP ERROR not-started")
        self.assertIn("not running", self.ctl.problem)


class FakeConnection:
    def __init__(self):
        self.lines = queue.Queue()
        self.sent = []
        self.error = None

    def send(self, line):
        self.sent.append(line)
        if line == "LMCP ATTACH":
            for answer in ("LMCP ATTACHED v1 node=4 net=0d0e", "LMCP NAME id=1 name=drone",
                           "LMCP NAME id=4 name=ground", "LMCP OK"):
                self.lines.put(answer)


class AppTest(unittest.TestCase):
    def test_screens(self):
        try:
            from lmcp.app import LmcpApp
        except ImportError:
            self.skipTest("textual is not installed")
        connection = FakeConnection()
        controller = Controller(connection.send, interval=10)
        app = LmcpApp(connection, controller, "network")

        async def run():
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(1.2)
                self.assertTrue(controller.attached)
                await pilot.press("c")
                await pilot.pause(0.3)
                self.assertEqual(app.current_mode, "chat")
                await pilot.press("n")
                await pilot.pause(0.3)
                self.assertEqual(app.current_mode, "network")

        asyncio.run(run())
        self.assertIn("LMCP ATTACH", connection.sent)


if __name__ == "__main__":
    unittest.main()
