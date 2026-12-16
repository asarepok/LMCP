"""lmcp app and lmcp chat: a terminal interface to the network through the
node plugged into this computer. Press n for the network and c for chat."""

import time

from rich.markup import escape
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Input, Label, ListItem, ListView, RichLog, Static

from .health import FAIR_MARGIN, GOOD_MARGIN, HIGH_LOSS, MIN_LOSS_SAMPLE


STATE_STYLE = {"good": "green", "fair": "yellow", "poor": "red", "lost": "red",
               "stale": "bright_black", "unknown": "bright_black"}
STATUS_STYLE = {"local": "cyan", "up": "green", "late": "yellow", "unreachable": "red", "waiting": "bright_black"}
CHAT_MARK = {"queued": ("…", "bright_black"), "sending": ("…", "yellow"), "delivered": ("✓", "green"),
             "unconfirmed": ("?", "yellow"), "failed": ("✗", "red")}


# Plain words for the simple view.
SIGNAL_STYLE = {"strong": "green", "okay": "yellow", "weak": "red", "down": "red",
                "no news": "bright_black", "measuring": "bright_black"}
STATUS_WORD = {"local": "this computer", "up": "connected", "late": "reports late",
               "unreachable": "can't be reached", "waiting": "waiting"}
# The badge at the top: the most serious situation, in words.
BADGE_WORD = {"working": "WORKING WELL", "connecting": "CONNECTING", "weak": "WEAK LINK",
              "unreachable": "NODE UNREACHABLE", "starting": "STARTING"}
BADGE_STYLE = {"working": "bold black on green", "connecting": "bold black on cyan",
               "weak": "bold black on yellow", "unreachable": "bold white on red",
               "starting": "bold black on bright_black"}
SENTENCE_STYLE = {"unreachable": "bold red", "weak": "bold yellow", "connecting": "bold cyan"}
HELP = """\
[b]Signal[/b]  how well two nodes hear each other: [green]strong[/], [yellow]okay[/], [red]weak[/] (messages often need several tries) or [red]down[/] (not heard for 30 s).
[b]SNR[/b]     how far the signal stands out above the background noise, in dB. Higher is better. LoRa still receives a little below 0; at SF7 the limit is about -7.5 dB.
[b]RSSI[/b]    how loud the signal arrives, in dBm. Always negative: -80 is loud, -120 is very faint.
[b]Messages arriving[/b]  share of each node's health reports (one every 10 s) that reached this computer.
[b]Reply time[/b]  how long a node takes to answer a ping, there and back.
[b]Radio busy[/b]  share of time some node is transmitting. LoRa nodes share one channel, so lower leaves more room.
The weaker direction of each link is shown, because messages need both directions. Press d for every number."""


def join_names(names):
    names = list(names)
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def signal_state(network, a, b, now):
    """strong, okay, weak, down, no news or —, from the weaker direction's SNR."""
    states = []
    for key in ((a, b), (b, a)):
        d = network.directions.get(key)
        states.append(network.direction_state(d, now)[0] if d else "unknown")
    for state in ("lost", "stale", "unknown"):
        if state in states:
            return {"lost": "down", "stale": "no news", "unknown": "measuring"}[state]
    reading = weaker_direction(network, a, b, now)
    if reading is None:
        return "measuring"
    margin = network.margin(reading[1])
    return "strong" if margin >= GOOD_MARGIN else "okay" if margin >= FAIR_MARGIN else "weak"


def summary(network, now):
    """(badge, one sentence): working, connecting, weak, unreachable or starting."""
    overall, _ = network.assess(now)
    others = sorted(n for n in network.nodes if n != network.own)
    if overall == "starting":
        return "starting", "Waiting for the first reports from the nodes…"
    status = {n: network.status(n, now) for n in others}
    down = [n for n in others if status[n] == "unreachable"]
    if down:
        state = "unreachable"
        # Where a stopped node lies on the way to the others, it is the likely cause.
        causes, through = [], []
        for n in down:
            path = network.known_path(n)[0] or [network.own, n]
            first = next((h for h in path[1:] if h in down), n)
            if first not in causes:
                causes.append(first)
            before = [h for h in path[1:path.index(first)] if h not in through]
            through += before
        # A node that still answers lies on the way: which of the nodes after it
        # failed cannot be told yet, so say only what is known.
        if through:
            names = join_names(network.name(n) for n in down)
            return state, (f"{names} can't be reached. Messages to {'them' if len(down) > 1 else 'it'} "
                           f"go through {join_names(network.name(n) for n in through)}.")
        cut_off = [n for n in down if n not in causes]
        sentence = f"{join_names(network.name(c) for c in causes)} stopped answering"
        if cut_off:
            sentence += f", so {join_names(network.name(n) for n in cut_off)} can't be reached either"
        return state, sentence + "."
    connected = [n for n in others if status[n] in ("up", "late")]
    waiting = [n for n in others if status[n] == "waiting"]
    problems, weak = [], False
    late = [n for n in others if status[n] == "late"]
    if waiting:
        problems.append(f"{join_names(network.name(n) for n in waiting)} still connecting")
    if late:
        problems.append(f"waiting for new reports from {join_names(network.name(n) for n in late)}")
    for n in others:
        path = network.known_path(n)[0]
        for a, b in zip(path or [], (path or [])[1:]):
            word = signal_state(network, a, b, now)
            text = f"the {network.name(a)} – {network.name(b)} signal is {word}"
            if word in ("weak", "down") and text not in problems:
                problems.append(text)
                weak = True
        loss = network.loss(n, now, 60.0)
        updates = sum(u[1] + u[2] for u in network.node(n).updates if now - u[0] <= 60.0)
        if loss is not None and loss > HIGH_LOSS and updates >= MIN_LOSS_SAMPLE:
            problems.append(f"{loss:.0%} of {network.name(n)}'s reports were lost in the last minute")
            weak = True
    if len(connected) == len(others):
        head = f"All {len(others) + 1} nodes are connected"
    else:
        head = f"{len(connected) + 1} of {len(others) + 1} nodes are connected"
    if problems:
        return ("weak" if weak else "connecting"), f"{head}, but " + "; ".join(problems) + "."
    return "working", head + "."


def weaker_direction(network, a, b, now):
    """(RSSI, SNR) of the weaker direction recently, or None."""
    readings = []
    for key in ((a, b), (b, a)):
        d = network.directions.get(key)
        if d is not None:
            averages = d.averages(now, 60.0) or d.averages(now)
            if averages is not None:
                readings.append((averages[1], averages[0]))
    if not readings:
        return None
    snr, rssi = min(readings)
    return rssi, snr


def averages_line(network, now, plain=False):
    """The network's averages over the last minute, as one line."""
    averages = network.network_averages(now)
    load = network.channel_load(now)
    pings = [network.latency(n, now) for n in network.nodes if n != network.own]
    pings = [p[0] for p in pings if p]
    recoveries = [r[2] for r in network.recoveries]
    parts = []
    if averages:
        parts.append(f"SNR {averages[1]:+.1f} dB · RSSI {averages[0]:.0f} dBm" if plain else
                     f"RSSI {averages[0]:.0f} dBm · SNR {averages[1]:+.1f} dB · margin {averages[2]:.1f} dB")
    if pings:
        parts.append(f"reply time {ms(sum(pings) / len(pings))}" if plain else
                     f"average ping {ms(sum(pings) / len(pings))}")
    if load is not None:
        parts.append(f"radio busy {load:.0%} of the time" if plain else f"channel load {load:.1%}")
    if recoveries:
        average = ms(1000 * sum(recoveries) / len(recoveries))
        parts.append(f"nodes came back after {average} on average" if plain else f"recovery {average} average")
    text = Text()
    text.append("Network averages (last minute): " if plain else "Network (last minute): ", style="bold")
    text.append(" · ".join(parts) if parts else "no measurements yet")
    return text


def ms(value):
    return "—" if value is None else (f"{value / 1000:.1f} s" if value >= 1000 else f"{value:.0f} ms")


def db(value, unit="dB"):
    return "—" if value is None else f"{value:+.1f} {unit}"


class NetworkScreen(Screen):
    BINDINGS = [Binding("d", "toggle_details", "Details"), Binding("question_mark", "toggle_help", "What do these mean"),
                Binding("c", "app.switch_mode('chat')", "Chat"), Binding("q", "app.quit", "Quit")]

    def compose(self) -> ComposeResult:
        yield Static(id="banner")
        yield Static(id="reasons")
        yield Static(HELP, id="help", markup=True)
        with VerticalScroll(id="simple"):
            yield Static(id="chain")
            yield Label("Links", classes="title")
            yield DataTable(id="simple-links", zebra_stripes=True, cursor_type="none")
            yield Label("Nodes", classes="title")
            yield DataTable(id="simple-nodes", zebra_stripes=True, cursor_type="none")
            yield Static(id="simple-averages")
            yield Label("Events", classes="title")
            yield RichLog(id="simple-events", max_lines=200, wrap=True, markup=True)
        with VerticalScroll(id="body"):
            yield Label("Paths", classes="title")
            yield Static(id="paths")
            yield Label("Links  (signal of packets from the first node as heard by the second, last minute)",
                        classes="title")
            yield DataTable(id="links", zebra_stripes=True, cursor_type="none")
            yield Label("Nodes", classes="title")
            yield DataTable(id="nodes", zebra_stripes=True, cursor_type="none")
            yield Static(id="averages")
            yield Label("Events", classes="title")
            yield RichLog(id="events", max_lines=200, wrap=True, markup=True)
        yield Footer()

    def on_mount(self):
        self.query_one("#simple-links", DataTable).add_columns("Link", "Signal", "SNR", "RSSI", "")
        self.query_one("#simple-nodes", DataTable).add_columns(
            "Node", "Status", "Messages arriving", "Reply time", "Last report")
        self.details = False
        self.query_one("#body").display = False
        self.query_one("#help").display = False
        self.query_one("#links", DataTable).add_columns(
            "Link", "→ SNR", "margin", "RSSI", "lowest", "ETX", "← SNR", "margin", "RSSI", "lowest", "ETX", "State")
        self.query_one("#nodes", DataTable).add_columns(
            "Node", "Status", "Report", "Route", "Loss", "Ping avg", "min", "max", "jitter",
            "Forwarded/min", "Airtime", "Drops", "Restarts")
        self.shown_events = 0

    def action_toggle_details(self):
        self.details = not self.details
        self.query_one("#body").display = self.details
        self.query_one("#simple").display = not self.details
        self.query_one("#reasons").display = self.details
        self.app.refresh_now()

    def action_toggle_help(self):
        help_text = self.query_one("#help")
        help_text.display = not help_text.display

    def refresh_view(self, controller):
        network = controller.network
        if network is not None and not self.details:
            self.refresh_simple(controller)
            return
        banner = self.query_one("#banner", Static)
        if network is None:
            banner.update(Text(f" LMCP  {controller.problem or 'connecting to the node…'} ",
                               style="bold black on bright_black"))
            return
        now = network.clock()
        overall, reasons = network.assess(now)
        badge, sentence = summary(network, now)
        own = network.name(network.own)
        title = Text()
        title.append(" LMCP ", style="bold white on blue")
        title.append(f"  network {controller.network_id:04x} · {own} (node {network.own}) · "
                     f"SF{network.sf} · reports every {network.interval:.0f} s  ")
        title.append(f" {BADGE_WORD[badge]} ", style=BADGE_STYLE[badge])
        title.append(f"  {time.strftime('%H:%M:%S')}")
        if controller.log is not None:
            title.append(f"  logging to {controller.log.path.name}", style="bright_black")
        banner.update(title)
        explanation = Text("  " + sentence, style=SENTENCE_STYLE.get(badge, "bold"))
        if reasons:
            explanation.append("\n  " + " · ".join(reasons), style="bright_black")
        self.query_one("#reasons", Static).update(explanation)

        # Paths from this node to every other, and back.
        lines = Text()
        for node in sorted(n for n in network.nodes if n != network.own):
            path = network.path(network.own, node)
            name = network.name(node)
            if path is None:
                lines.append(f"{own} → {name}", style="bold")
                if network.route_missing(node):
                    lines.append("  no route\n", style="red")
                else:
                    lines.append("  no route yet: found on the next send\n", style="bright_black")
                continue
            for i, hop in enumerate(path):
                if i:
                    state = network.link_state(path[i - 1], hop, now)
                    lines.append(" ━ ", style=STATE_STYLE[state])
                lines.append(network.name(hop), style="bold")
            weakest, etx, average_margin = network.path_summary(path, now)
            lines.append(f"   {len(path) - 1} hop{'s' if len(path) > 2 else ''}")
            if weakest:
                lines.append(f" · weakest {network.name(weakest[0])}→{network.name(weakest[1])} "
                             f"margin {weakest[2]:.1f} dB")
            if etx is not None:
                lines.append(f" · ETX {etx:.2f}")
            loss = network.loss(node, now)
            if loss is not None:
                lines.append(f" · loss {loss:.0%}")
            latency = network.latency(node, now)
            if latency:
                lines.append(f" · ping {ms(latency[0])}")
            back = network.path(node, network.own)
            if back is not None and back != list(reversed(path)):
                lines.append("   (return: " + " → ".join(network.name(h) for h in back) + ")",
                             style="bright_black")
            lines.append("\n")
        self.query_one("#paths", Static).update(lines)

        # Links, both directions.
        table = self.query_one("#links", DataTable)
        table.clear()
        for a, b, forward, backward in network.links(now):
            state = network.link_state(a, b, now)
            row = [Text(f"{network.name(a)} ⇄ {network.name(b)}", style="bold")]
            for _, averages, etx in (forward, backward):
                if averages is None:
                    row += ["—", "—", "—", "—"]
                else:
                    rssi, snr, lowest, _ = averages
                    margin = network.margin(snr)
                    row += [db(snr), Text(f"{margin:.1f}", style="green" if margin >= 8 else
                                          "yellow" if margin >= 3 else "red"),
                            f"{rssi:.0f} dBm", db(lowest)]
                row.append("—" if etx is None else ("∞" if etx == float("inf") else f"{etx:.2f}"))
            row.append(Text(state, style=STATE_STYLE[state]))
            table.add_row(*row)

        # Nodes.
        table = self.query_one("#nodes", DataTable)
        table.clear()
        for node in sorted(network.nodes):
            state = network.node(node)
            status = network.status(node, now)
            age = "—" if not state.last_report else f"{now - state.last_report:.0f} s ago"
            path = network.path(network.own, node) if node != network.own else None
            route = ("—" if path is None else "direct" if len(path) == 2
                     else f"{len(path) - 1} hops via {network.name(path[1])}")
            loss = network.loss(node, now)
            latency = network.latency(node, now)
            forwarded = network.counter_rate(node, "forwarded", now)
            airtime = network.counter_rate(node, "airtime", now)
            drops = None
            if state.latest:
                c = state.latest.counters
                drops = c["security_drops"] + c["other_drops"]
            table.add_row(
                Text(network.name(node), style="bold"), Text(status, style=STATUS_STYLE[status]), age, route,
                "—" if loss is None else f"{loss:.0%}",
                *(("—",) * 4 if latency is None else (ms(latency[0]), ms(latency[1]), ms(latency[2]), ms(latency[3]))),
                "—" if not forwarded or not forwarded[1] else f"{forwarded[0] * 60 / forwarded[1]:.1f}",
                "—" if not airtime or not airtime[1] else f"{airtime[0] / 10 / airtime[1]:.1f}%",
                "—" if drops is None else str(drops), str(state.restarts))

        text = averages_line(network, now)
        self.query_one("#averages", Static).update(text)

        self.write_events(network, now)

    def write_events(self, network, now):
        new = list(network.events)[self.shown_events:]
        self.shown_events = len(network.events)
        for when, what in new:
            stamp = time.strftime("%H:%M:%S", time.localtime(time.time() - (now - when)))
            for log in self.query(RichLog):
                log.write(f"[bright_black]{stamp}[/] {escape(what)}")

    def refresh_simple(self, controller):
        network = controller.network
        now = network.clock()
        badge, _ = summary(network, now)
        title = Text()
        title.append(" LMCP ", style="bold white on blue")
        title.append(f"  network {controller.network_id:04x} · you are {network.name(network.own)}  ")
        title.append(f" {BADGE_WORD[badge]} ", style=BADGE_STYLE[badge])
        title.append(f"  {time.strftime('%H:%M:%S')}")
        self.query_one("#banner", Static).update(title)

        # The chains from this node, each drawn once: a path that is the start
        # of a longer one is left out.
        others = sorted(n for n in network.nodes if n != network.own)
        known = {n: network.known_path(n) for n in others}
        paths = [p for p, _ in known.values() if p]
        paths = [p for p in paths if not any(len(q) > len(p) and q[:len(p)] == p for q in paths)]
        used = set()
        chain = Text()
        for path in sorted(paths, key=len, reverse=True):
            for i, hop in enumerate(path):
                if i:
                    word = signal_state(network, path[i - 1], hop, now)
                    used.add(frozenset((path[i - 1], hop)))
                    chain.append(f" ━━ {word} ━━ ", style=SIGNAL_STYLE[word])
                chain.append(network.name(hop), style="bold")
            if not known[path[-1]][1]:
                chain.append("   (last known path)", style="bright_black")
            chain.append("\n")
        reached = {h for p in paths for h in p}
        for n in others:
            if n not in reached:
                chain.append(f"{network.name(n)}: no path known yet\n", style="bright_black")
        self.query_one("#chain", Static).update(chain)

        table = self.query_one("#simple-links", DataTable)
        table.clear()
        links = sorted(network.links(now), key=lambda link: frozenset(link[:2]) not in used)
        for a, b, _, _ in links:
            word = signal_state(network, a, b, now)
            reading = weaker_direction(network, a, b, now)
            table.add_row(Text(f"{network.name(a)} ⇄ {network.name(b)}", style="bold"),
                          Text(word, style=SIGNAL_STYLE[word]),
                          "—" if reading is None else db(reading[1]),
                          "—" if reading is None else f"{reading[0]:.0f} dBm",
                          Text("" if frozenset((a, b)) in used else "not used for messages", style="bright_black"))

        table = self.query_one("#simple-nodes", DataTable)
        table.clear()
        for node in others:
            state = network.node(node)
            status = network.status(node, now)
            loss = network.loss(node, now, 60.0)
            latency = network.latency(node, now)
            table.add_row(Text(network.name(node), style="bold"),
                          Text("● " + STATUS_WORD[status], style=STATUS_STYLE[status]),
                          "—" if loss is None else f"{1 - loss:.0%}",
                          "—" if latency is None else ms(latency[0]),
                          "—" if not state.last_report else f"{now - state.last_report:.0f} s ago")
        self.query_one("#simple-averages", Static).update(averages_line(network, now, plain=True))
        self.write_events(network, now)


class ChatScreen(Screen):
    BINDINGS = [Binding("n", "app.switch_mode('network')", "Network", priority=False),
                Binding("escape", "focus_contacts", "Contacts"), Binding("ctrl+q", "app.quit", "Quit")]

    def compose(self) -> ComposeResult:
        yield Static(id="chat-banner")
        with Horizontal():
            yield ListView(id="contacts")
            with Vertical(id="conversation"):
                with VerticalScroll(id="messages-scroll"):
                    yield Static(id="messages")
                yield Input(id="entry", placeholder="Choose a contact, type a message and press Enter")
        yield Footer()

    def on_mount(self):
        self.peer = None
        self.contacts = []

    def action_focus_contacts(self):
        self.query_one("#contacts", ListView).focus()

    def refresh_view(self, controller):
        network = controller.network
        banner = Text()
        banner.append(" LMCP chat ", style="bold white on blue")
        if network is None:
            banner.append(f"  {controller.problem or 'connecting to the node…'}")
            self.query_one("#chat-banner", Static).update(banner)
            return
        banner.append(f"  you are {network.name(network.own)} · n: network · Esc: contacts · Enter: send")
        self.query_one("#chat-banner", Static).update(banner)
        others = sorted(n for n in network.nodes if n != network.own)
        contacts = self.query_one("#contacts", ListView)
        if others != self.contacts:
            self.contacts = others
            contacts.clear()
            for node in others:
                contacts.append(ListItem(Label(network.name(node)), id=f"contact-{node}"))
            if self.peer is None and others:
                self.peer = others[0]
                contacts.index = 0
        for node in others:
            status = network.status(node)
            unread = sum(1 for m in controller.chat if not m.outgoing and m.peer == node and not getattr(m, "read", False))
            label = Text()
            label.append("● ", style=STATUS_STYLE.get(status, "white"))
            label.append(network.name(node))
            if unread:
                label.append(f"  {unread}", style="bold yellow")
            try:
                self.query_one(f"#contact-{node}", ListItem).query_one(Label).update(label)
            except Exception:
                pass
        self.show_conversation(controller)

    def show_conversation(self, controller):
        network = controller.network
        text = Text()
        if self.peer is None:
            text.append("No other nodes known yet. Run lmcp sync with this board plugged in.", style="bright_black")
        else:
            entry = self.query_one("#entry", Input)
            entry.placeholder = f"Message to {network.name(self.peer)}, Enter to send"
            for message in controller.chat:
                if message.peer != self.peer:
                    continue
                stamp = time.strftime("%H:%M", time.localtime(message.time))
                text.append(f"{stamp} ", style="bright_black")
                if message.outgoing:
                    mark, style = CHAT_MARK[message.state]
                    text.append("you: ", style="bold cyan")
                    text.append(message.text)
                    text.append(f"  {mark} {message.state}\n", style=style)
                else:
                    message.read = True
                    text.append(f"{network.name(message.peer)}: ", style="bold magenta")
                    text.append(message.text + "\n")
        self.query_one("#messages", Static).update(text)
        self.query_one("#messages-scroll", VerticalScroll).scroll_end(animate=False)

    def on_list_view_selected(self, event):
        if event.item is not None and event.item.id and event.item.id.startswith("contact-"):
            self.peer = int(event.item.id.split("-")[1])
            self.query_one("#entry", Input).focus()
            self.app.refresh_now()

    def on_list_view_highlighted(self, event):
        if event.item is not None and event.item.id and event.item.id.startswith("contact-"):
            self.peer = int(event.item.id.split("-")[1])
            self.app.refresh_now()

    def on_input_submitted(self, event):
        text = event.value.strip()
        if not text or self.peer is None:
            return
        if self.app.controller.say(self.peer, text) is None:
            self.app.notify("Too long for one packet: at most 222 bytes.", severity="error")
            return
        event.input.value = ""
        self.app.refresh_now()


class LmcpApp(App):
    TITLE = "LMCP"
    ENABLE_COMMAND_PALETTE = False   # its search box shows an emoji
    CSS = """
    #banner, #chat-banner { height: 1; }
    #reasons { height: auto; }
    .title { margin-top: 1; text-style: bold; color: $accent; }
    #paths, #chain { height: auto; }
    #chain { margin-top: 1; }
    #help { height: auto; padding: 1 2; border: round $accent; }
    #simple-averages { margin-top: 1; height: auto; }
    #simple-events { height: 10; border: round $primary-darken-2; }
    DataTable { height: auto; max-height: 14; }
    #averages { margin-top: 1; height: auto; }
    #events { height: 10; border: round $primary-darken-2; }
    #contacts { width: 24; border: round $primary-darken-2; }
    #conversation { border: round $primary-darken-2; }
    #messages-scroll { height: 1fr; }
    #entry { dock: bottom; }
    """
    MODES = {"network": NetworkScreen, "chat": ChatScreen}

    def __init__(self, connection, controller, mode="network"):
        super().__init__()
        self.connection = connection
        self.controller = controller
        self.start_mode = mode
        self.last_refresh = 0.0
        controller.chat_listeners.append(self.chat_changed)

    def on_mount(self):
        self.switch_mode(self.start_mode)
        self.controller.start()
        self.set_interval(0.05, self.tick)

    def chat_changed(self, message):
        if not message.outgoing and self.current_mode != "chat":
            network = self.controller.network
            name = network.name(message.peer) if network else str(message.peer)
            self.notify(f"{name}: {message.text}", title="Chat (press c)")

    def tick(self):
        while True:
            try:
                line = self.connection.lines.get_nowait()
            except Exception:
                break
            if line is None:
                self.controller.problem = f"the connection to the node closed: {self.connection.error}"
                self.controller.attached = False
                break
            self.controller.handle(line)
        try:
            self.controller.poll()
        except Exception as error:   # the port went away
            self.controller.problem = f"cannot write to the node: {error}"
        if time.monotonic() - self.last_refresh >= 1.0:
            self.refresh_now()

    def refresh_now(self):
        self.last_refresh = time.monotonic()
        screen = self.screen
        # A screen being opened has no widgets yet; the next tick shows it.
        if hasattr(screen, "refresh_view") and screen.is_mounted:
            try:
                screen.refresh_view(self.controller)
            except NoMatches:
                pass
