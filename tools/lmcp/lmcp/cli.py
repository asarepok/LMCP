"""The lmcp command."""

import argparse
import getpass
import os
import sys

from . import __version__
from .board import Board, BoardError, candidate_ports, probe
from .network import Network, NetworkError, home, network_names
from .record import ROLE_BITS, build_record, names_blob, normalize_name, role_bits, MAX_NAMES

ROLE_MENU = [
    ("Sends/receives data", ["endpoint"]),
    ("Relays for others", ["relay"]),
    ("Both", ["endpoint", "relay"]),
    ("Ground station", ["endpoint", "admin"]),
]


class Stop(Exception):
    """Ends the command with a message and a failure exit code."""


def interactive():
    return sys.stdin.isatty()


def ask(prompt, default=None):
    if not interactive():
        if default is None:
            raise Stop(f"{prompt.strip(': ')} is needed; give it as an option when not running interactively")
        return default
    suffix = f" [{default}]" if default else ""
    try:
        answer = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        raise Stop("cancelled") from None
    return answer or (default or "")


def password(prompt, confirm=False):
    given = os.environ.get("LMCP_PASSWORD")
    if given:
        return given
    if not interactive():
        raise Stop("the network password is needed; set LMCP_PASSWORD when not running interactively")
    while True:
        first = getpass.getpass(f"{prompt}: ")
        if confirm and len(first) < 8:
            print("  Use at least 8 characters.")
            continue
        if confirm and getpass.getpass("  Again: ") != first:
            print("  The two passwords differ. Try again.")
            continue
        return first


# --- choosing the network and the board ----------------------------------------

def choose_network(name):
    """The network to use, or None when it still has to be created."""
    if name is not None:
        stored = normalize_name(name)
        if stored is None:
            raise Stop("a network name uses 1 to 16 letters, digits, - or _")
        return Network.load(stored) if stored in network_names() else None
    names = network_names()
    if len(names) > 1:
        raise Stop(f"there are several networks in {home()}: {', '.join(names)}. Choose one with --network NAME")
    return Network.load(names[0]) if names else None


def describe(info, network):
    if info.state == "waiting":
        return "waiting to be provisioned"
    if network is not None and info.network_id == network.network_id:
        node = network.find_id(info.node_id)
        label = node["name"] if node else "unknown name"
        return f"already provisioned as {label} (node {info.node_id})"
    return f"provisioned in another network (0x{info.network_id:04x})"


def choose_board(port, network):
    """Returns (device, Info) for a board that is waiting to be provisioned."""
    if port is not None:
        info, error = probe(port)
        if error:
            raise Stop(error)
        if info is None:
            raise Stop(f"no LMCP board answered on {port}. Is the sketch uploaded and calling lmcp.begin()?")
        found = [(port, "", info)]
    else:
        ports = candidate_ports()
        if not ports:
            raise Stop("no USB serial port found. Plug in the board with a data USB cable.")
        found, problems = [], []
        for device, description in ports:
            info, error = probe(device)
            if info is not None:
                found.append((device, description, info))
            elif error:
                problems.append(error)
        if not found:
            message = "no LMCP board answered. Is the sketch uploaded and calling lmcp.begin()?"
            if problems:
                message += "\n  " + "\n  ".join(problems)
            raise Stop(message)

    waiting = [entry for entry in found if entry[2].state == "waiting"]
    if not waiting:
        lines = [f"  {device}: {describe(info, network)}" for device, _, info in found]
        raise Stop("no board is waiting to be provisioned:\n" + "\n".join(lines))
    if len(waiting) == 1:
        device, description, info = waiting[0]
        print(f"Found a board on {device}{f' ({description})' if description else ''}.")
        for other, _, other_info in found:
            if other != device:
                print(f"  ({other}: {describe(other_info, network)})")
        return device, info
    print("Boards waiting to be provisioned:")
    for number, (device, description, _) in enumerate(waiting, 1):
        print(f"  {number}) {device} ({description})")
    while True:
        answer = ask("Which board", "1")
        if answer.isdigit() and 1 <= int(answer) <= len(waiting):
            device, _, info = waiting[int(answer) - 1]
            return device, info
        print(f"  Answer 1 to {len(waiting)}.")


# --- lmcp add ------------------------------------------------------------------

def create_network(name):
    print("No network yet: creating one.")
    while True:
        chosen = normalize_name(name or ask("  Network name", "my-network"))
        if chosen is not None:
            break
        if name is not None or not interactive():
            raise Stop("a network name uses 1 to 16 letters, digits, - or _")
        print("  Use 1 to 16 letters, digits, - or _.")
    secret = password("  Password to protect your network key", confirm=True)
    network, root_key = Network.create(chosen, secret)
    print(f"  Network created. Back up {network.directory}.")
    return network, root_key


def choose_name(network, given):
    while True:
        try:
            return network.check_new_name(given if given is not None else ask("Name for this node"))
        except NetworkError as error:
            if given is not None or not interactive():
                raise Stop(f"cannot use that node name: {error}") from None
            text = str(error)
            print(f"  {text[0].upper()}{text[1:]}.")


def choose_roles(given):
    if given is not None:
        if given.lower() == "ground":
            return ["endpoint", "admin"]
        roles = sorted({r.strip().lower() for r in given.split(",") if r.strip()})
        unknown = [r for r in roles if r not in ROLE_BITS]
        if unknown or not roles:
            raise Stop(f"roles are endpoint, relay and admin (or ground), for example --roles endpoint,relay")
        return roles
    menu = "  ".join(f"{i}) {label}" for i, (label, _) in enumerate(ROLE_MENU, 1))
    while True:
        answer = ask(f"What does it do?  {menu}\nChoose")
        if answer.isdigit() and 1 <= int(answer) <= len(ROLE_MENU):
            return ROLE_MENU[int(answer) - 1][1]
        print(f"  Answer 1 to {len(ROLE_MENU)}.")


def add(args):
    network = choose_network(args.network)
    device, info = choose_board(args.port, network)
    root_key = None
    if network is None:
        network, root_key = create_network(args.network)

    known = network.find_key(info.public_key)
    if known is not None:
        # The board was provisioned but its answer was lost: give it the same record again.
        name, node_id, roles = known["name"], known["id"], known["roles"]
        print(f"This board is {name} (node {node_id}); sending its record again.")
    else:
        name = choose_name(network, args.name)
        roles = choose_roles(args.roles)
        node_id = network.next_node_id()

    if root_key is None:
        try:
            root_key = network.unlock(password(f"Password for {network.name}"))
        except NetworkError as error:
            raise Stop(str(error)) from None

    record = build_record(network.network_id, node_id, role_bits(roles), 1, info.public_key, root_key.sign)
    everyone = [(n["id"], n["name"]) for n in network.nodes if n["id"] != node_id] + [(node_id, name)]
    everyone.sort()
    if len(everyone) > MAX_NAMES:
        print(f"Note: boards keep at most {MAX_NAMES} node names; the rest are reached by Node ID.")
    try:
        with Board(device) as board:
            answered = board.provision(record, network.root_public_key, network.default_lease_ms,
                                       names_blob(everyone))
    except BoardError as error:
        raise Stop(f"provisioning failed: {error}") from None
    if answered != node_id:
        raise Stop(f"the board answered with node {answered}, expected {node_id}")
    if known is None:
        network.add_node(name, node_id, roles, 1, info.public_key)
    print(f"{name} is node {node_id}. Plug in the next board and run lmcp add again.")


# --- entry point ---------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="lmcp", description="Set up boards for an LMCP network. Most people only need: lmcp add")
    parser.add_argument("--version", action="version", version=f"lmcp {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="command")
    add_parser = commands.add_parser("add", help="provision the board plugged in by USB",
                                     description="Provision the board plugged in by USB. Creates the network "
                                                 "the first time. Without options it asks its questions.")
    add_parser.add_argument("--name", help="node name, for example drone")
    add_parser.add_argument("--roles", help="endpoint, relay, admin, comma-separated; or ground")
    add_parser.add_argument("--port", help="serial port, for example COM5 or /dev/ttyACM0 (found automatically)")
    add_parser.add_argument("--network", help="network name, when you have more than one")
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 1
    try:
        {"add": add}[args.command](args)
        return 0
    except (Stop, NetworkError) as error:
        print(f"lmcp: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nlmcp: cancelled", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
