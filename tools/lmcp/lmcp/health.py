"""Health reports from the nodes, and the view of the whole network built from them.

Each node reports what it observes (architecture.md §9.2). This module joins
the two directions of each link, rebuilds paths from the routing tables,
keeps averages, and sums the network up as healthy, degraded or critical
(the assessment described in §9.3).
"""

import struct
import time
from collections import deque
from dataclasses import dataclass, field

HEALTH_TOPIC = "lmcp.health"
COUNTERS = ("sent", "received", "forwarded", "security_drops", "other_drops",
            "route_discoveries", "discovery_failures", "airtime", "channel_busy")
NO_SNR = -128
WRAP = 1 << 32

# The lowest SNR an SX127x radio can receive at each spreading factor (dB).
SNR_LIMIT = {6: -5.0, 7: -7.5, 8: -10.0, 9: -12.5, 10: -15.0, 11: -17.5, 12: -20.0}

# Thresholds for the assessment; a judgement, not part of the protocol.
GOOD_MARGIN, FAIR_MARGIN = 8.0, 3.0      # dB above the limit
GOOD_ETX, FAIR_ETX = 1.3, 2.0
HIGH_LOSS = 0.10
MIN_LOSS_SAMPLE = 5                      # updates before loss counts in the assessment
RECENT = 60.0                            # seconds in "recent" averages


def topic_id(name):
    """The 16-bit Topic value of architecture.md §8.2."""
    h = 0x811C9DC5
    for b in name.encode("utf-8"):
        if 0x41 <= b <= 0x5A:
            b += 0x20
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return (h >> 16) ^ (h & 0xFFFF)


@dataclass
class Neighbour:
    node: int
    heard: int
    rssi_total: int      # dBm
    snr_total: int       # 0.25 dB
    lowest_snr: int      # 0.25 dB, NO_SNR when none since the previous report
    since: int           # seconds since heard
    hop_sends: int
    hop_transmissions: int
    hop_failures: int


@dataclass
class Report:
    uptime: int
    counters: dict
    routes: list         # [(destination, next hop, hops)]
    neighbours: list     # [Neighbour]


def parse_report(data):
    """Decode a §9.2 report. Raises ValueError for a malformed one."""
    if len(data) < 43 or data[0] != 1:
        raise ValueError("not a version 1 health report")
    uptime = struct.unpack_from(">I", data, 1)[0]
    values = struct.unpack_from(">9I", data, 5)
    at = 41
    count = data[at]
    at += 1
    routes = []
    for _ in range(count):
        if at + 5 > len(data):
            raise ValueError("report cut short")
        destination, next_hop, hops = struct.unpack_from(">HHB", data, at)
        routes.append((destination, next_hop, hops))
        at += 5
    if at >= len(data):
        raise ValueError("report cut short")
    count = data[at]
    at += 1
    if len(data) - at != 29 * count:
        raise ValueError("wrong report size")
    neighbours = []
    for _ in range(count):
        node, heard, rssi, snr, lowest, since, sends, transmissions, failures = struct.unpack_from(
            ">HIiibHIII", data, at)
        neighbours.append(Neighbour(node, heard, rssi, snr, lowest, since, sends, transmissions, failures))
        at += 29
    return Report(uptime, dict(zip(COUNTERS, values)), routes, neighbours)


def delta(new, old):
    return (new - old) % WRAP


def signed_delta(new, old):
    """Change of a signed total that wraps modulo 2^32."""
    return ((new - old + (1 << 31)) % WRAP) - (1 << 31)


@dataclass
class Sample:
    """What one direction of a link did between two reports."""
    time: float
    heard: int
    rssi: int
    snr: int             # 0.25 dB
    lowest: int          # 0.25 dB or NO_SNR


@dataclass
class HopSample:
    time: float
    sends: int
    transmissions: int
    failures: int


@dataclass
class Direction:
    """Packets from sender as received by receiver, and hops from sender to receiver."""
    sender: int
    receiver: int
    samples: deque = field(default_factory=lambda: deque(maxlen=720))
    hops: deque = field(default_factory=lambda: deque(maxlen=720))
    total: Sample = field(default_factory=lambda: Sample(0, 0, 0, 0, NO_SNR))
    hop_total: HopSample = field(default_factory=lambda: HopSample(0, 0, 0, 0))
    since: float = 0.0           # seconds since heard, as of the last report
    reported: float = 0.0        # when the receiver last reported

    def window(self, now, seconds):
        return [s for s in self.samples if now - s.time <= seconds]

    def averages(self, now, seconds=None):
        """(average RSSI dBm, average SNR dB, lowest SNR dB, packets) or None without packets."""
        if seconds is None:
            heard, rssi, snr = self.total.heard, self.total.rssi, self.total.snr
            lowest = self.total.lowest
        else:
            recent = self.window(now, seconds)
            heard = sum(s.heard for s in recent)
            rssi = sum(s.rssi for s in recent)
            snr = sum(s.snr for s in recent)
            lows = [s.lowest for s in recent if s.lowest != NO_SNR]
            lowest = min(lows) if lows else NO_SNR
        if heard == 0:
            return None
        return rssi / heard, snr / heard / 4.0, (lowest / 4.0 if lowest != NO_SNR else None), heard

    def etx(self, now, seconds=None):
        """Transmissions for each acknowledged hop, or None without hops."""
        if seconds is None:
            sends, transmissions, failures = (self.hop_total.sends, self.hop_total.transmissions,
                                              self.hop_total.failures)
        else:
            recent = [h for h in self.hops if now - h.time <= seconds]
            sends = sum(h.sends for h in recent)
            transmissions = sum(h.transmissions for h in recent)
            failures = sum(h.failures for h in recent)
        delivered = sends - failures
        if sends == 0:
            return None
        if delivered <= 0:
            return float("inf")
        return transmissions / delivered


@dataclass
class NodeState:
    node: int
    name: str
    reports: deque = field(default_factory=lambda: deque(maxlen=720))   # (time, Report)
    last_report: float = 0.0
    restarts: int = 0
    received_updates: int = 0
    lost_updates: int = 0
    updates: deque = field(default_factory=lambda: deque(maxlen=720))   # (time, received, lost)
    pings: deque = field(default_factory=lambda: deque(maxlen=200))     # (time, ms or None)
    unreachable_since: float = 0.0
    last_answer: float = 0.0     # last report, ping answer or new session
    after_gap: bool = False      # the latest report came after reports had stopped

    @property
    def latest(self):
        return self.reports[-1][1] if self.reports else None


class Network:
    """The network as seen from the monitoring node."""

    def __init__(self, own_id, names=None, spreading_factor=7, interval=10.0, clock=time.monotonic):
        self.own = own_id
        self.names = dict(names or {})
        self.sf = spreading_factor
        self.interval = interval
        self.clock = clock
        self.nodes = {}
        self.directions = {}          # (sender, receiver) -> Direction
        self.events = deque(maxlen=500)   # (time, text)
        self.started = clock()
        self.recoveries = deque(maxlen=50)  # (time, node, seconds)
        self.last_paths = {}          # node -> the last complete path to it
        self.node(own_id)

    # Names and nodes.
    def name(self, node):
        return self.names.get(node, f"node {node}")

    def node(self, node):
        state = self.nodes.get(node)
        if state is None:
            state = self.nodes[node] = NodeState(node, self.name(node))
        return state

    def set_names(self, names):
        self.names.update(names)
        for node in names:
            self.node(node).name = self.names[node]

    def event(self, text, now=None):
        self.events.append((self.clock() if now is None else now, text))

    # Input.
    def add_report(self, node, report, now=None):
        now = self.clock() if now is None else now
        state = self.node(node)
        previous = state.latest
        restarted = previous is not None and report.uptime < previous.uptime
        if restarted:
            state.restarts += 1
            self.event(f"{state.name} restarted", now)
        self.reachable(node, now)
        # The first report is the starting point. After that, each change is a
        # sample. After a restart, or for a neighbour new in the node's table,
        # the counters started again from 0, so their values are the change.
        first = previous is None
        old = {} if first or restarted else {n.node: n for n in previous.neighbours}
        for n in report.neighbours:
            d = self.direction(n.node, node)
            d.since = n.since
            d.reported = now
            if first:
                continue
            before = old.get(n.node)
            if before is None:
                sample = Sample(now, n.heard, n.rssi_total, n.snr_total, n.lowest_snr)
                hop = HopSample(now, n.hop_sends, n.hop_transmissions, n.hop_failures)
            else:
                sample = Sample(now, delta(n.heard, before.heard), signed_delta(n.rssi_total, before.rssi_total),
                                signed_delta(n.snr_total, before.snr_total), n.lowest_snr)
                hop = HopSample(now, delta(n.hop_sends, before.hop_sends),
                                delta(n.hop_transmissions, before.hop_transmissions),
                                delta(n.hop_failures, before.hop_failures))
            d.samples.append(sample)
            d.hops.append(hop)
            d.total.heard += sample.heard
            d.total.rssi += sample.rssi
            d.total.snr += sample.snr
            if n.lowest_snr != NO_SNR and (d.total.lowest == NO_SNR or n.lowest_snr < d.total.lowest):
                d.total.lowest = n.lowest_snr
            d.hop_total.sends += hop.sends
            d.hop_total.transmissions += hop.transmissions
            d.hop_total.failures += hop.failures
        # A neighbour no longer in the report: not heard for a while.
        listed = {n.node for n in report.neighbours}
        for (sender, receiver), d in self.directions.items():
            if receiver == node and sender not in listed:
                d.since = 1 << 16
                d.reported = now
        # After a gap, "not heard for a while" describes the gap, not now.
        state.after_gap = bool(state.last_report) and now - state.last_report > 3 * self.interval
        state.reports.append((now, report))
        state.last_report = now

    def add_update(self, node, lost_total, now=None):
        """A health PUBLISH arrived; lost_total is the subscription's lost count so far."""
        now = self.clock() if now is None else now
        state = self.node(node)
        # The node counts again from 0 for each new subscription; the
        # controller resets lost_updates when one starts.
        new_lost = lost_total - state.lost_updates if lost_total >= state.lost_updates else lost_total
        state.lost_updates = lost_total
        state.received_updates += 1
        state.updates.append((now, 1, new_lost))

    def add_ping(self, node, milliseconds, now=None):
        now = self.clock() if now is None else now
        self.node(node).pings.append((now, milliseconds))

    def reachable(self, node, now=None):
        """A report, a ping answer or a new session shows node can be reached."""
        now = self.clock() if now is None else now
        state = self.node(node)
        state.last_answer = now
        if state.unreachable_since:
            self.recoveries.append((now, node, now - state.unreachable_since))
            self.event(f"{state.name} is back after {now - state.unreachable_since:.0f} s", now)
            state.unreachable_since = 0.0

    def unreachable(self, node, now=None):
        """A send to node failed. One that answered within the last interval is
        not marked: the failure may be from a send started before it came back."""
        now = self.clock() if now is None else now
        state = self.node(node)
        if state.last_answer and now - state.last_answer < self.interval:
            return
        if not state.unreachable_since:
            state.unreachable_since = now
            self.event(f"{state.name} can't be reached", now)

    def direction(self, sender, receiver):
        key = (sender, receiver)
        d = self.directions.get(key)
        if d is None:
            d = self.directions[key] = Direction(sender, receiver)
        return d

    # Assessment.
    def margin(self, snr):
        return None if snr is None else snr - SNR_LIMIT.get(self.sf, -7.5)

    def direction_state(self, d, now):
        """good, fair, poor, lost or stale, with the numbers behind it.

        Lost: the receiver reports not hearing the sender. Stale: the receiver's
        own reports stopped arriving, so nothing is known now."""
        averages = d.averages(now, RECENT) or d.averages(now)
        etx = d.etx(now, RECENT)
        if etx is None:
            etx = d.etx(now)
        if d.reported and now - d.reported > 3 * self.interval + 5:
            return "stale", averages, etx
        if averages is None and d.since < 3 * self.interval:
            return "unknown", averages, etx      # heard, but no measurement yet
        if d.since >= 3 * self.interval or averages is None:
            if d.receiver in self.nodes and self.node(d.receiver).after_gap:
                return "stale", averages, etx
            return "lost", averages, etx
        margin = self.margin(averages[1])
        if margin < FAIR_MARGIN or (etx is not None and etx > FAIR_ETX):
            return "poor", averages, etx
        if margin < GOOD_MARGIN or (etx is not None and etx > GOOD_ETX):
            return "fair", averages, etx
        return "good", averages, etx

    def links(self, now=None):
        """[(a, b, state a->b, state b->a)] for every pair with any measurement.

        "a->b" is packets from a as received by b."""
        now = self.clock() if now is None else now
        pairs = sorted({tuple(sorted(key)) for key in self.directions})
        result = []
        for a, b in pairs:
            forward = self.directions.get((a, b))
            backward = self.directions.get((b, a))
            result.append((a, b,
                           self.direction_state(forward, now) if forward else ("unknown", None, None),
                           self.direction_state(backward, now) if backward else ("unknown", None, None)))
        return result

    def link_state(self, a, b, now=None):
        """The worse of the two directions: routes need both."""
        now = self.clock() if now is None else now
        order = ["good", "fair", "poor", "lost", "stale", "unknown"]
        states = []
        for key in ((a, b), (b, a)):
            d = self.directions.get(key)
            states.append(self.direction_state(d, now)[0] if d else "unknown")
        return max(states, key=order.index)

    def routes_of(self, node):
        report = self.node(node).latest
        return report.routes if report else []

    def route_missing(self, destination, reports=2):
        """True when this node's last few reports all lack a route to destination.

        Routes are found when needed and removed after a failed hop, so one
        report without a route is normal; the next send finds a route again.
        """
        own = self.node(self.own).reports
        if len(own) < reports:
            return False
        recent = [own[-1 - i] for i in range(reports)]
        return all(all(r[0] != destination for r in report.routes) for _, report in recent)

    def path(self, source, destination, limit=16):
        """The nodes a packet from source to destination passes through, or None."""
        hops = [source]
        at = source
        while at != destination:
            routes = {r[0]: r for r in self.routes_of(at)}
            route = routes.get(destination)
            if route is None or len(hops) > limit:
                return None
            at = route[1]
            if at in hops:
                return None
            hops.append(at)
        return hops

    def known_path(self, node):
        """The path to node now, or the last complete one seen, and whether it is current."""
        path = self.path(self.own, node)
        if path is not None:
            self.last_paths[node] = path
            return path, True
        return self.last_paths.get(node), False

    def path_summary(self, path, now=None):
        """(weakest link (a, b, margin) or None, total ETX or None, average margin or None)."""
        now = self.clock() if now is None else now
        weakest, total_etx, margins = None, 0.0, []
        has_etx = False
        for a, b in zip(path, path[1:]):
            for sender, receiver in ((a, b), (b, a)):
                d = self.directions.get((sender, receiver))
                if d is None:
                    continue
                averages = d.averages(now, RECENT) or d.averages(now)
                if averages is not None:
                    m = self.margin(averages[1])
                    margins.append(m)
                    if weakest is None or m < weakest[2]:
                        weakest = (sender, receiver, m)
            d = self.directions.get((a, b))
            etx = d.etx(now, RECENT) if d else None
            if etx is None and d is not None:
                etx = d.etx(now)
            if etx is not None:
                total_etx += etx
                has_etx = True
        return weakest, (total_etx if has_etx else None), (sum(margins) / len(margins) if margins else None)

    def loss(self, node, now=None, seconds=None):
        """Share of health updates lost from node, or None without updates."""
        now = self.clock() if now is None else now
        state = self.node(node)
        updates = [u for u in state.updates if seconds is None or now - u[0] <= seconds]
        received = sum(u[1] for u in updates)
        lost = sum(u[2] for u in updates)
        return None if received + lost == 0 else lost / (received + lost)

    def latency(self, node, now=None):
        """(average, lowest, highest, jitter) in ms over answered pings, or None."""
        answered = [ms for _, ms in self.node(node).pings if ms is not None]
        if not answered:
            return None
        jitter = (sum(abs(a - b) for a, b in zip(answered, answered[1:])) / (len(answered) - 1)
                  if len(answered) > 1 else 0.0)
        return sum(answered) / len(answered), min(answered), max(answered), jitter

    def status(self, node, now=None):
        """local, up, late, unreachable or waiting."""
        now = self.clock() if now is None else now
        if node == self.own:
            return "local"
        state = self.node(node)
        if state.unreachable_since:
            return "unreachable"
        if not state.last_report:
            return "waiting"
        age = now - state.last_report
        if age <= 2 * self.interval + 5:
            return "up"
        # Reports are late, but a recent answer shows the node is there:
        # its reports resume once its subscription is renewed.
        if age <= 4 * self.interval or now - state.last_answer <= 2 * self.interval + 5:
            return "late"
        return "unreachable"

    def counter_rate(self, node, name, now=None, seconds=RECENT):
        """Change of a counter over the recent reports: (change, seconds) or None."""
        now = self.clock() if now is None else now
        reports = [(t, r) for t, r in self.node(node).reports if now - t <= seconds + self.interval]
        if len(reports) < 2:
            return None
        (t0, r0), (t1, r1) = reports[0], reports[-1]
        if r1.uptime < r0.uptime:
            return None
        return delta(r1.counters[name], r0.counters[name]), t1 - t0

    def channel_load(self, now=None):
        """Share of time some node was transmitting, summed over nodes, recently."""
        now = self.clock() if now is None else now
        total = 0.0
        known = False
        for node in self.nodes:
            rate = self.counter_rate(node, "airtime", now)
            if rate and rate[1] > 0:
                total += rate[0] / 1000.0 / rate[1]
                known = True
        return total if known else None

    def usable_graph(self, now=None):
        now = self.clock() if now is None else now
        graph = {n: set() for n in self.nodes}
        for a, b, _, _ in self.links(now):
            if self.link_state(a, b, now) in ("good", "fair", "poor"):
                graph.setdefault(a, set()).add(b)
                graph.setdefault(b, set()).add(a)
        return graph

    def single_points(self, now=None):
        """Nodes whose loss would cut the monitoring node off from another node."""
        graph = self.usable_graph(now)
        nodes = [n for n in graph if graph[n]]
        result = []
        for cut in nodes:
            if cut == self.own:
                continue
            seen, todo = {self.own}, [self.own]
            while todo:
                at = todo.pop()
                for nxt in graph.get(at, ()):
                    if nxt != cut and nxt not in seen:
                        seen.add(nxt)
                        todo.append(nxt)
            if any(n not in seen for n in nodes if n != cut):
                result.append(cut)
        return result

    def network_averages(self, now=None):
        """(RSSI dBm, SNR dB, margin dB) over all active directions, weighted by packets."""
        now = self.clock() if now is None else now
        heard = rssi = snr = 0
        for d in self.directions.values():
            if self.direction_state(d, now)[0] in ("lost", "stale"):
                continue
            recent = d.window(now, RECENT)
            for s in recent:
                heard += s.heard
                rssi += s.rssi
                snr += s.snr
        if heard == 0:
            return None
        average_snr = snr / heard / 4.0
        return rssi / heard, average_snr, self.margin(average_snr)

    def assess(self, now=None):
        """('healthy' | 'degraded' | 'critical' | 'starting', [reasons])."""
        now = self.clock() if now is None else now
        others = [n for n in self.nodes if n != self.own]
        if not others or all(not self.node(n).last_report and not self.node(n).unreachable_since for n in others):
            return "starting", ["waiting for the first reports"]
        critical, degraded = [], []
        for n in others:
            status = self.status(n, now)
            name = self.name(n)
            if status == "unreachable":
                critical.append(f"{name} unreachable")
                continue
            if status == "late":
                degraded.append(f"{name}'s reports are late")
            path = self.path(self.own, n)
            if path is None and status != "waiting" and self.route_missing(n):
                degraded.append(f"no route to {name}")
            elif path is not None:
                for a, b in zip(path, path[1:]):
                    state = self.link_state(a, b, now)
                    if state in ("poor", "lost"):
                        degraded.append(f"{self.name(a)} - {self.name(b)} link is {state}")
            loss = self.loss(n, now, RECENT)
            updates = sum(u[1] + u[2] for u in self.node(n).updates if now - u[0] <= RECENT)
            if loss is not None and loss > HIGH_LOSS and updates >= MIN_LOSS_SAMPLE:
                degraded.append(f"{name} loss {loss:.0%}")
        for cut in self.single_points(now):
            degraded.append(f"no backup path around {self.name(cut)}")
        reasons = critical + list(dict.fromkeys(degraded))
        if critical:
            return "critical", reasons
        if degraded:
            return "degraded", reasons
        return "healthy", []
