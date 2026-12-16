"""The application's side of the node's USB lines (src/AppLink.h).

The node plugged into this computer acts as its radio. Controller keeps a
health subscription to every other node, pings them in turn, sends chat
messages one at a time, and records what happens.
"""

import csv
import queue
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .board import Board, BoardError
from .health import HEALTH_TOPIC, Network, parse_report, topic_id

CHAT = 0x01          # first byte of a chat message's data
MAX_DATA = 223
REFUSED = 3          # response status: not allowed, such as health for a node that is not an admin
HEALTH_ID = topic_id(HEALTH_TOPIC)


def fields(line):
    return dict(word.split("=", 1) for word in line.split()[2:] if "=" in word)


class Connection:
    """Reads lines on a thread; send() writes one line."""

    def __init__(self, device):
        self.board = Board(device)
        self.device = device
        self.lines = queue.Queue()
        self.closed = False
        self.error = None
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self):
        while not self.closed:
            try:
                line = self.board.read_line(time.monotonic() + 0.2)
            except BoardError as error:
                self.error = str(error)
                self.lines.put(None)
                return
            if line:
                self.lines.put(line)

    def send(self, line):
        self.board.send(line)

    def close(self):
        self.closed = True
        self.thread.join(timeout=1)
        self.board.close()


@dataclass
class ChatMessage:
    time: float
    peer: int
    text: str
    outgoing: bool
    state: str = "queued"     # queued, sending, delivered, unconfirmed, failed; "received" for incoming
    sent_at: float = 0.0      # when the SEND line went to the node
    retry_at: float = 0.0     # a busy node: send again after this


@dataclass
class Subscription:
    node: int
    state: str = "new"        # new, asked, active, ended, refused
    asked: float = 0.0
    retry_at: float = 0.0


class Log:
    """One row per measurement: time, kind, node, peer, name, value."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new = not self.path.exists()
        self.file = open(self.path, "a", newline="")
        self.writer = csv.writer(self.file)
        if new:
            self.writer.writerow(["time", "kind", "node", "peer", "name", "value"])

    def row(self, kind, node, peer, name, value):
        self.writer.writerow([time.strftime("%Y-%m-%dT%H:%M:%S"), kind, node, peer, name, value])

    def flush(self):
        self.file.flush()

    def close(self):
        self.file.close()


PING_TIMEOUT = 60.0     # s: a PONG line this late was lost; ping the next node
SEND_TIMEOUT = 120.0    # s: a DELIVERY line this late was lost; delivery is unknown


class Controller:
    """Drives the node and keeps the Network view up to date. Call poll() often."""

    def __init__(self, send, spreading_factor=7, interval=10.0, clock=time.monotonic, log=None):
        self.send_line = send
        self.clock = clock
        self.interval = interval
        self.sf = spreading_factor
        self.network = None
        self.node_id = 0
        self.network_id = 0
        self.names = {}
        self.subscriptions = {}
        self.chat = []
        self.chat_listeners = []
        self.attached = False
        self.problem = None
        self.log = log
        self._pending = []            # commands sent, waiting for OK or ERROR: (kind, node)
        self._ping = None             # node being pinged
        self._ping_since = 0.0
        self._ping_next = 0.0
        self._ping_turn = 0
        self._health_next = 0.0
        self._attach_next = 0.0
        self._sending = None          # chat message waiting for its DELIVERY
        self.not_admin = False        # health reports were refused: not an admin node

    # Commands.
    def _command(self, line, kind, node=0):
        self._pending.append((kind, node))
        self.send_line(line)

    def start(self):
        self.send_line("LMCP ATTACH")
        self._attach_next = self.clock() + 3

    def say(self, peer, text):
        """Queue a chat message. Returns the message, or None if it is too long."""
        data = text.encode("utf-8")
        if len(data) + 1 > MAX_DATA:
            return None
        message = ChatMessage(time.time(), peer, text, True)
        self.chat.append(message)
        self._notify(message)
        return message

    def _notify(self, message):
        for listener in self.chat_listeners:
            listener(message)

    # Lines from the node.
    def handle(self, line):
        now = self.clock()
        if line.startswith("LMCP: ready as") and self.attached:
            self._restarted(now)
            return
        words = line.split()
        if len(words) < 2 or words[0] != "LMCP":
            return
        kind = words[1]
        # Until ATTACHED there is no network view. Lines from an earlier run
        # of the app can still arrive first.
        if self.network is None and kind != "ATTACHED":
            return
        f = fields(line)
        try:
            if kind == "ATTACHED":
                self.attached = True
                self.problem = None
                node_id = int(f["node"])
                self.network_id = int(f["net"], 16)
                # Attaching again to the same node keeps what was measured.
                if self.network is None or node_id != self.node_id:
                    self.node_id = node_id
                    self.network = Network(self.node_id, self.names, self.sf, self.interval, self.clock)
                    self.network.event("connected to the node on this computer")
                self.send_line("LMCP NAMES?")
                self._pending.append(("names", 0))
            elif kind == "NAME":
                self.names[int(f["id"])] = f["name"]
            elif kind in ("OK", "ERROR"):
                self._answer(kind == "OK", words[2] if len(words) > 2 else "")
            elif kind == "HEALTH":
                self._report(int(f["node"]), bytes.fromhex(f["data"]), now)
            elif kind == "PUBLISH" and int(f["topic"], 16) == HEALTH_ID:
                node = int(f["from"])
                sub = self.subscriptions.setdefault(node, Subscription(node))
                sub.state = "active"
                self.network.add_update(node, int(f["lost"]), now)
                self._report(node, bytes.fromhex(f["data"]), now)
            elif kind == "SUBSCRIBED" and int(f["topic"], 16) == HEALTH_ID:
                node = int(f["from"])
                self.subscriptions.setdefault(node, Subscription(node)).state = "active"
                self.network.node(node).lost_updates = 0   # the node counts again from 0
            elif kind == "REFUSED" and int(f["topic"], 16) == HEALTH_ID and f.get("status") == str(REFUSED):
                # Only admin nodes get health reports, so every node refuses
                # this one alike. Asking again only costs airtime; a restart
                # of the board (for example after a role change) asks again.
                if not self.not_admin:
                    self.not_admin = True
                    self.network.event("this node is not an admin, so it gets no health reports from the others")
                for sub in self.subscriptions.values():
                    sub.state = "refused"
            elif kind in ("ENDED", "REFUSED") and int(f["topic"], 16) == HEALTH_ID:
                node = int(f["from"])
                sub = self.subscriptions.setdefault(node, Subscription(node))
                if sub.state != "refused":
                    sub.state = "ended"
                    sub.retry_at = now + (self.interval if kind == "ENDED" else 6 * self.interval)
            elif kind == "PONG":
                node = int(f["from"])
                if f.get("result") == "ok":
                    self.network.add_ping(node, int(f["ms"]), now)
                    self._back(node, now)
                    self._log("ping", node, "", "ms", f["ms"])
                else:
                    self.network.add_ping(node, None, now)
                    self._log("ping", node, "", "ms", "")
                if self._ping == node:
                    self._ping = None
            elif kind == "SENDFAILED":
                node = int(f["peer"])
                self.network.unreachable(node, now)
                sub = self.subscriptions.get(node)
                if sub is not None and sub.state == "asked":
                    sub.state = "ended"
                    sub.retry_at = now + self.interval
            elif kind == "CONNECTED":
                self._back(int(f["peer"]), now)
            elif kind == "DELIVERY":
                self._delivered(int(f["to"]), f.get("result", "failed"))
            elif kind == "RECV":
                data = bytes.fromhex(f.get("data", ""))
                if data[:1] == bytes([CHAT]):
                    message = ChatMessage(time.time(), int(f["from"]),
                                          data[1:].decode("utf-8", "replace"), False, "received")
                    self.chat.append(message)
                    self._notify(message)
        except (KeyError, ValueError):
            return

    def _back(self, node, now):
        """node answers again: renew its health subscription at once if it lapsed."""
        self.network.reachable(node, now)
        sub = self.subscriptions.get(node)
        state = self.network.node(node)
        if sub is not None and (sub.state == "ended" or
                                (sub.state == "active" and state.last_report and
                                 now - state.last_report > 2 * self.interval)):
            sub.state = "ended"
            sub.retry_at = now

    def _restarted(self, now):
        """The board restarted: it forgot this app, its sessions and subscriptions."""
        self.attached = False
        self._attach_next = now
        self._pending.clear()
        self._ping = None
        self.not_admin = False
        for sub in self.subscriptions.values():
            sub.state = "new"
        if self._sending is not None:
            self._sending.state = "queued"
            self._sending = None
        if self.network is not None:
            self.network.event("the node on this computer restarted")

    def _answer(self, ok, reason):
        if not self._pending:
            return
        kind, node = self._pending.pop(0)
        if kind == "names" and ok and self.network is not None:
            self.network.set_names(self.names)
            for other in self.names:
                if other != self.node_id:
                    sub = self.subscriptions.setdefault(other, Subscription(other))
                    if self.not_admin:
                        sub.state = "refused"
                    self.network.node(other)
        elif kind == "subscribe" and not ok:
            sub = self.subscriptions.get(node)
            if sub is not None:
                sub.state = "ended"
                sub.retry_at = self.clock() + self.interval
        elif kind == "ping" and not ok:
            self._ping = None
        elif kind == "send":
            if not ok and self._sending is not None:
                message = self._sending
                self._sending = None
                if reason == "busy":
                    message.state = "queued"   # try again shortly
                    message.retry_at = self.clock() + 2.0
                else:
                    message.state = "failed"
                self._notify(message)
        if not ok and reason == "not-started":
            self.problem = "the node is not running (is its radio connected?)"

    def _report(self, node, data, now):
        try:
            report = parse_report(data)
        except ValueError:
            return
        self.network.add_report(node, report, now)
        if self.log is not None:
            for name, value in report.counters.items():
                self._log("counter", node, "", name, value)
            for n in report.neighbours:
                if n.heard:
                    self._log("link", n.node, node, "packets", n.heard)
                    self._log("link", n.node, node, "rssi_total", n.rssi_total)
                    self._log("link", n.node, node, "snr_total_quarter_db", n.snr_total)
                self._log("hops", node, n.node, "sends", n.hop_sends)
                self._log("hops", node, n.node, "transmissions", n.hop_transmissions)
                self._log("hops", node, n.node, "failures", n.hop_failures)
            for destination, next_hop, hops in report.routes:
                self._log("route", node, destination, "next_hop", next_hop)
                self._log("route", node, destination, "hops", hops)

    def _log(self, kind, node, peer, name, value):
        if self.log is not None:
            self.log.row(kind, node, peer, name, value)

    def _delivered(self, peer, result):
        message = self._sending
        if message is None or message.peer != peer:
            return
        message.state = {"ok": "delivered", "noanswer": "unconfirmed"}.get(result, "failed")
        self._sending = None
        self._notify(message)

    # Timers.
    def poll(self):
        now = self.clock()
        if not self.attached:
            if now >= self._attach_next:
                self.start()
            return
        # This node's own report, every interval.
        if now >= self._health_next:
            self._health_next = now + self.interval
            self.send_line("LMCP HEALTH")
        # Health subscriptions: ask, and ask again when one ends or goes quiet.
        lease = int(self.interval * 6 * 1000)
        for node, sub in self.subscriptions.items():
            state = self.network.node(node)
            quiet = sub.state == "active" and state.last_report and now - state.last_report > 3 * self.interval
            due = sub.state == "new" or (sub.state == "ended" and now >= sub.retry_at)
            stuck = sub.state == "asked" and now - sub.asked > 6 * self.interval
            if due or quiet or stuck:
                sub.state = "asked"
                sub.asked = now
                self._command(f"LMCP SUBSCRIBE to={node} topic={HEALTH_TOPIC} "
                              f"every={int(self.interval * 1000)} lease={lease}", "subscribe", node)
        # Answers that never came: a line was lost, or the board gave up writing it.
        if self._ping is not None and now - self._ping_since > PING_TIMEOUT:
            self._ping = None
        if self._sending is not None and now - self._sending.sent_at > SEND_TIMEOUT:
            self._sending.state = "unconfirmed"
            self._notify(self._sending)
            self._sending = None
        # One ping at a time, each node in turn.
        others = sorted(self.subscriptions)
        if others and self._ping is None and now >= self._ping_next:
            node = others[self._ping_turn % len(others)]
            self._ping_turn += 1
            self._ping = node
            self._ping_since = now
            # Each node every three intervals: pings cost airtime on every hop.
            self._ping_next = now + max(2.0, 3 * self.interval / len(others))
            self._command(f"LMCP PING to={node}", "ping", node)
        # Chat: one message at a time.
        if self._sending is None:
            for message in self.chat:
                if message.outgoing and message.state == "queued" and now >= message.retry_at:
                    message.state = "sending"
                    message.sent_at = now
                    self._sending = message
                    data = bytes([CHAT]) + message.text.encode("utf-8")
                    self._command(f"LMCP SEND to={message.peer} data={data.hex()}", "send", message.peer)
                    self._notify(message)
                    break
        if self.log is not None:
            self.log.flush()
