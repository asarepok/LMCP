"""The lmcp command."""

import argparse
import getpass
import os
import sys

from . import __version__
from .board import Board, BoardError, candidate_ports, probe
from .flash import FlashError, erase_settings
from .network import Network, NetworkError, home, network_names
from .record import ROLE_BITS, build_record, names_blob, normalize_name, role_bits, MAX_NAMES

ROLE_MENU = [
    ("Sends/receives data", ["endpoint"]),
    ("Relays for others", ["relay"]),
    ("Both", ["endpoint", "relay"]),
    ("Ground station", ["admin", "endpoint"]),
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


def choose_name(network, given, replace):
    """Returns (name, existing node or None). An existing node is given to this
    board only with replace, or when the user agrees."""
    while True:
        answer = given if given is not None else ask("Name for this node")
        stored = normalize_name(answer)
        existing = network.find_name(stored) if stored else None
        if existing is not None:
            question = (f"{stored} is already node {existing['id']}. Give this board its identity? "
                        f"The old board can no longer join. [y/N]")
            if replace or (interactive() and ask(question, "n").lower() in ("y", "yes")):
                return stored, existing
            if given is not None or not interactive():
                raise Stop(f"there is already a node named {stored}. To give this board its identity, "
                           f"for example after lmcp wipe or to replace a broken board, add --replace")
            continue
        try:
            return network.check_new_name(answer), None
        except NetworkError as error:
            if given is not None or not interactive():
                raise Stop(f"cannot use that node name: {error}") from None
            text = str(error)
            print(f"  {text[0].upper()}{text[1:]}.")


def choose_roles(given):
    if given is not None:
        if given.lower() == "ground":
            return ["admin", "endpoint"]
        roles = sorted({r.strip().lower() for r in given.split(",") if r.strip()})
        unknown = [r for r in roles if r not in ROLE_BITS]
        if unknown or not roles:
            raise Stop(f"roles are endpoint, relay and admin (or ground), for example --roles endpoint,relay")
        return roles
    if not interactive():
        raise Stop("the node's roles are needed: endpoint, relay or admin, comma-separated, or ground "
                   "(with lmcp add, as --roles)")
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
    replaced = None
    if known is not None:
        # The board was provisioned but its answer was lost: give it the same record again.
        name, node_id, roles, version = known["name"], known["id"], known["roles"], known["version"]
        print(f"This board is {name} (node {node_id}); sending its record again.")
    else:
        name, replaced = choose_name(network, args.name, args.replace)
        if replaced is not None:
            # Same Node ID with a newer version: nodes accept only a newer record for a known ID.
            node_id, version = replaced["id"], replaced["version"] + 1
            # A revoked node has no roles left: ask again.
            keep = args.roles is None and replaced["roles"]
            roles = replaced["roles"] if keep else choose_roles(args.roles)
        else:
            roles = choose_roles(args.roles)
            node_id, version = network.next_node_id(), 1

    if root_key is None:
        root_key = unlock(network)

    record = build_record(network.network_id, node_id, role_bits(roles), version, info.public_key, root_key.sign)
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
    if replaced is not None:
        network.update_node(replaced, roles, version, record, True, info.public_key)
    elif known is None:
        network.add_node(name, node_id, roles, version, info.public_key, record)
    else:
        network.update_node(known, roles, version, record, True)
    print(f"{name} is node {node_id}. Plug in the next board and run lmcp add again.")


def unlock(network):
    try:
        return network.unlock(password(f"Password for {network.name}"))
    except NetworkError as error:
        raise Stop(str(error)) from None


def all_names(network):
    return names_blob(sorted((n["id"], n["name"]) for n in network.nodes))


def describe_roles(roles):
    return ", ".join(sorted(roles)) if roles else "revoked"


# --- lmcp list -----------------------------------------------------------------

def list_nodes(args):
    network = existing_network(args.network)
    print(f"{network.name}: network 0x{network.network_id:04x}, default lease {network.default_lease_ms // 1000} s, "
          f"kept in {network.directory}")
    if not network.nodes:
        print("No nodes yet. Plug in a board and run lmcp add.")
        return
    print(f"  {'NAME':<16} {'NODE ID':>7}  {'VERSION':>7}  ROLES")
    for node in sorted(network.nodes, key=lambda n: n["id"]):
        pending = "" if node.get("delivered", True) else "   (not delivered yet: run lmcp sync)"
        print(f"  {node['name']:<16} {node['id']:>7}  {node['version']:>7}  {describe_roles(node['roles'])}{pending}")
    try:
        print(f"A new node added now gets node ID {network.next_node_id()}.")
    except StopIteration:
        print("Every node ID is in use.")


def existing_network(name):
    network = choose_network(name)
    if network is None:
        raise Stop("no network yet. Plug in a board and run lmcp add to create one")
    return network


# --- delivering records: lmcp roles, revoke and sync -----------------------------

def boards_of(network, port):
    """Plugged-in boards of this network: [(device, Info)]. Mentions the others."""
    devices = [port] if port else [device for device, _ in candidate_ports()]
    found = []
    for device in devices:
        info, error = probe(device)
        if error:
            print(f"  {device}: {error}")
        elif info is None:
            continue
        elif info.state == "provisioned" and info.network_id == network.network_id:
            found.append((device, info))
        else:
            print(f"  {device}: skipped, {describe(info, network)}")
    return found


def deliver(network, boards, sync_names=False):
    """Sends records that no board has yet, and node names when sync_names.

    A node's own board gets its record directly. Other records are broadcast
    (MODI) through any running board; nodes in range accept them and forward
    them once."""
    root = network.root_public_key
    for device, info in boards:
        node = network.find_id(info.node_id)
        label = node["name"] if node else f"node {info.node_id}"
        try:
            with Board(device) as board:
                if node and node.get("record") and node["public_key"] == info.public_key.hex() \
                        and node["version"] > info.version:
                    board.provision(bytes.fromhex(node["record"]), root, network.default_lease_ms, all_names(network))
                    network.update_node(node, node["roles"], node["version"], bytes.fromhex(node["record"]), True)
                    print(f"  {label}: now {describe_roles(node['roles'])} (version {node['version']})")
                elif sync_names:
                    board.command(f"LMCP NAMES names={all_names(network).hex()}")
                    print(f"  {label}: node names updated")
        except BoardError as error:
            print(f"  {label}: {error}")

    for node in network.nodes:
        if node.get("delivered", True):
            continue
        for device, info in boards:
            try:
                with Board(device) as board:
                    board.command(f"LMCP UPDATE rec={node['record']}")
            except BoardError as error:
                via = network.find_id(info.node_id)
                print(f"  {node['name']}: cannot broadcast through {via['name'] if via else device}: {error}")
                continue
            via = network.find_id(info.node_id)
            network.update_node(node, node["roles"], node["version"], bytes.fromhex(node["record"]), True)
            print(f"  {node['name']}: broadcast through {via['name'] if via else device}. Nodes in range "
                  f"accept it; a node out of range keeps its old roles until it hears it.")
            break
        else:
            print(f"  {node['name']}: not delivered yet. Plug in {node['name']} or any running node of "
                  f"{network.name}, then run lmcp sync.")


def sign_new_roles(network, name, roles):
    node = network.find_name(name)
    if node is None:
        raise Stop(f"there is no node named {normalize_name(name) or name} in {network.name}")
    if sorted(roles) == sorted(node["roles"]) and node.get("delivered", True):
        print(f"{node['name']} already has {describe_roles(roles)}.")
        return None
    root_key = unlock(network)
    version = node["version"] + 1
    if version > 0xFFFF:
        raise Stop(f"{node['name']} has used every record version; give it a new name with lmcp add")
    record = build_record(network.network_id, node["id"], role_bits(roles), version,
                          bytes.fromhex(node["public_key"]), root_key.sign)
    network.update_node(node, roles, version, record, False)
    return node


def roles(args):
    network = existing_network(args.network)
    if network.find_name(args.name) is None:
        raise Stop(f"there is no node named {args.name} in {network.name}")
    chosen = choose_roles(args.roles)
    node = sign_new_roles(network, args.name, chosen)
    if node is None:
        return
    print(f"Signed {node['name']} as {describe_roles(chosen)} (version {node['version']}).")
    deliver(network, boards_of(network, args.port))


def revoke(args):
    network = existing_network(args.network)
    node = network.find_name(args.name)
    if node is None:
        raise Stop(f"there is no node named {args.name} in {network.name}")
    print(f"Revoking takes every role from {node['name']} (node {node['id']}), for a lost or stolen board. "
          f"Other nodes stop accepting it once they hear the new record.")
    if not args.yes:
        if not interactive():
            raise Stop("add --yes to revoke without a question")
        if ask("Revoke? [y/N]", "n").lower() not in ("y", "yes"):
            raise Stop("nothing changed")
    node = sign_new_roles(network, args.name, [])
    if node is None:
        return
    print(f"Signed the revocation (version {node['version']}).")
    deliver(network, boards_of(network, args.port))


def sync(args):
    network = existing_network(args.network)
    boards = boards_of(network, args.port)
    if not boards:
        raise Stop(f"no board of {network.name} answered. Plug one in and close any Serial Monitor.")
    deliver(network, boards, sync_names=True)


# --- lmcp wipe -----------------------------------------------------------------

def wipe(args):
    port = args.port
    if port is None:
        ports = candidate_ports()
        if not ports:
            raise Stop("no USB serial port found. Plug in the board with a data USB cable.")
        if len(ports) > 1:
            if not interactive():
                raise Stop("several USB serial ports found: " + ", ".join(d for d, _ in ports) + ". Choose one with --port")
            print("USB serial ports:")
            for number, (device, description) in enumerate(ports, 1):
                print(f"  {number}) {device} ({description})")
            while True:
                answer = ask("Which board", "1")
                if answer.isdigit() and 1 <= int(answer) <= len(ports):
                    break
                print(f"  Answer 1 to {len(ports)}.")
            port = ports[int(answer) - 1][0]
        else:
            port = ports[0][0]
    print(f"This erases the saved settings of the board on {port}: its LMCP identity, and anything else the "
          f"sketch saved with Preferences, such as WiFi passwords. The sketch stays.")
    if not args.yes:
        if not interactive():
            raise Stop("add --yes to erase without a question")
        if ask("Erase? [y/N]", "n").lower() not in ("y", "yes"):
            raise Stop("nothing erased")
    try:
        erase_settings(port)
    except FlashError as error:
        raise Stop(str(error)) from None
    print("Erased. The board restarts waiting to be provisioned: run lmcp add. "
          "To give it its old name back, answer yes when lmcp add asks, or use --replace.")


# --- entry point ---------------------------------------------------------------

# --- lmcp app and lmcp chat ---------------------------------------------------

def running_board(port):
    """The port of a provisioned board to use as the application's radio."""
    if port:
        return port
    found = []
    for device, description in candidate_ports():
        info, _ = probe(device)
        if info is not None and info.state == "provisioned":
            found.append((device, description, info))
    if not found:
        raise Stop("no provisioned LMCP board answered. Plug in the board of this computer's node "
                   "(for example the ground station), close any Serial Monitor, or give --port")
    if len(found) == 1:
        return found[0][0]
    print("Provisioned boards:")
    for number, (device, description, info) in enumerate(found, 1):
        print(f"  {number}) {device} ({description}, node {info.node_id})")
    while True:
        answer = ask("Which board", "1")
        if answer.isdigit() and 1 <= int(answer) <= len(found):
            return found[int(answer) - 1][0]
        print(f"  Answer 1 to {len(found)}.")


def run_app(args, mode):
    try:
        from .app import LmcpApp
    except ImportError:
        raise Stop("the app needs the textual package: python3 -m pip install textual") from None
    import time as clock
    from .link import Connection, Controller, Log
    device = running_board(args.port)
    log = None
    if not args.no_log:
        path = args.log or home() / "logs" / f"lmcp-{clock.strftime('%Y%m%d-%H%M%S')}.csv"
        log = Log(path)
    try:
        connection = Connection(device)
    except BoardError as error:
        raise Stop(str(error)) from None
    controller = Controller(connection.send, spreading_factor=args.sf, interval=args.interval, log=log)
    try:
        LmcpApp(connection, controller, mode).run()
    finally:
        connection.close()
        if log is not None:
            log.close()
            print(f"Measurements saved in {log.path}")


def app(args):
    run_app(args, "network")


def chat(args):
    run_app(args, "chat")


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
    add_parser.add_argument("--replace", action="store_true",
                            help="give this board the identity of an existing node with the same name")
    list_parser = commands.add_parser("list", help="show the nodes of the network")
    list_parser.add_argument("--network", help="network name, when you have more than one")

    roles_parser = commands.add_parser("roles", help="change what a node does",
                                       description="Sign a new record with other roles. It goes to the node's "
                                                   "board if plugged in, or is broadcast through any plugged-in "
                                                   "running node.")
    roles_parser.add_argument("name", help="node name")
    roles_parser.add_argument("roles", nargs="?", help="endpoint, relay, admin, comma-separated; or ground "
                                                       "(asked when left out)")
    roles_parser.add_argument("--port", help="serial port of the board to use (found automatically)")
    roles_parser.add_argument("--network", help="network name, when you have more than one")

    revoke_parser = commands.add_parser("revoke", help="take every role from a lost or stolen node")
    revoke_parser.add_argument("name", help="node name")
    revoke_parser.add_argument("--yes", action="store_true", help="revoke without asking")
    revoke_parser.add_argument("--port", help="serial port of the board to use (found automatically)")
    revoke_parser.add_argument("--network", help="network name, when you have more than one")

    sync_parser = commands.add_parser("sync", help="update plugged-in boards: node names and new records",
                                      description="Send every plugged-in board of the network the current node "
                                                  "names and its own newest record, and broadcast records that "
                                                  "no board has yet.")
    sync_parser.add_argument("--port", help="only this serial port")
    sync_parser.add_argument("--network", help="network name, when you have more than one")

    wipe_parser = commands.add_parser("wipe", help="erase a board's identity and saved settings",
                                      description="Erase the board's saved settings (the NVS partition) "
                                                  "with esptool. The sketch stays; the board restarts "
                                                  "waiting for lmcp add.")
    wipe_parser.add_argument("--port", help="serial port (found automatically when there is one)")
    wipe_parser.add_argument("--yes", action="store_true", help="erase without asking")
    for name, function, text in (("app", "network", "watch the network's health through the plugged-in node"),
                                 ("chat", "chat", "chat with other nodes through the plugged-in node")):
        sub = commands.add_parser(name, help=text,
                                  description=f"{text[0].upper()}{text[1:]}. The board stays the computer's "
                                              f"radio while the app runs. Press n for the network screen, "
                                              f"c for chat.")
        sub.add_argument("--port", help="serial port of the board (found automatically)")
        sub.add_argument("--sf", type=int, default=7, choices=range(6, 13), metavar="SF",
                         help="the network's LoRa spreading factor, for SNR margins (default 7)")
        sub.add_argument("--interval", type=float, default=10.0, help="seconds between health reports (default 10)")
        sub.add_argument("--log", help="CSV file for the measurements (default ~/.lmcp/logs/lmcp-<time>.csv)")
        sub.add_argument("--no-log", action="store_true", help="do not save measurements")
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 1
    try:
        {"add": add, "list": list_nodes, "roles": roles, "revoke": revoke, "sync": sync,
         "wipe": wipe, "app": app, "chat": chat}[args.command](args)
        return 0
    except (Stop, NetworkError) as error:
        print(f"lmcp: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nlmcp: cancelled", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
