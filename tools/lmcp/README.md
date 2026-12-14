# lmcp: set up boards for an LMCP network

`lmcp` gives each board its identity in your network. Plug a board in by USB and run:

```
$ lmcp add
Found a board on COM5 (Espressif USB).
No network yet: creating one.
  Network name [my-network]: drone-net
  Password to protect your network key: ****
  Again: ****
  Network created. Back up ~/.lmcp/drone-net.
Name for this node: drone
What does it do?  1) Sends/receives data  2) Relays for others  3) Both  4) Ground station
Choose: 1
drone is node 1. Plug in the next board and run lmcp add again.
```

The board must be running a sketch that calls `lmcp.begin()`, such as the `BeginnerNode` example. Close the Arduino Serial Monitor first, because only one program can use the port at a time.

## Supported boards

`lmcp` works with **ESP32 boards** running a sketch built with LMCP's ESP32 layer (`LMCP_ESP32.h`). It has been tested on an ESP32-C3. Other ESP32 chips should work but are untested.

Most commands only exchange short text lines with the board over USB serial. A board layer for another kind of board would need to answer the same lines. `lmcp wipe` is specific to ESP32 boards, because it erases the board's settings with Espressif's `esptool`.

## Install

You need Python 3.9 or newer. From this folder:

```
pipx install .
```

Without pipx, use `python3 -m pip install .`, or run the tool in place with `python3 -m lmcp`.

## What it keeps

Everything is kept in `~/.lmcp/<network>/` on your computer:

- `network.json`: the Network ID, the network's public key, and each node's name, Node ID, roles and public key. It contains no secrets.
- `root.key`: the network's private key, encrypted with your password. It never leaves your computer. Without it and the password, you cannot add boards to the network. **Back up this folder.**

Set `LMCP_HOME` to keep networks somewhere else.

## Without questions, for scripts

```
lmcp add --name drone --roles endpoint --port COM5
```

- `--roles` is a comma-separated list of `endpoint`, `relay` and `admin`, or `ground` for a ground station (`endpoint,admin`).
- `--network NAME` chooses the network when you have more than one.
- The password is read from `LMCP_PASSWORD` when there is no terminal to ask in.

## Other commands

- `lmcp list` shows the network's nodes, their roles, and any change not delivered yet.
- `lmcp roles relay1 relay,endpoint` changes what a node does. The tool signs a new record and sends it to the node's own board if it is plugged in. Otherwise it broadcasts the record through any plugged-in board whose node is running. Nodes in range accept it, and each forwards it once. Without a role, it asks.
- `lmcp revoke relay1` takes every role from a lost or stolen board. Other nodes stop accepting it once they hear the record. Because the lost board cannot be plugged in, plug in any running node of the network so the record can be broadcast.
- `lmcp sync` updates every plugged-in board of the network. Each board gets the current node names and its own newest record, and records that no board has received yet are broadcast. Run it after adding a node so the older boards learn its name, or after a change that could not be delivered.

A change that could not be delivered is kept, and `lmcp list` marks it. Nothing is lost: run `lmcp sync` when a board is plugged in.

## Watch the network and chat

Plug in the ground station's board (a node with the admin role) and run:

```
lmcp app
```

The network screen asks every other node for its health report every 10 seconds and puts them together:

- **Overall state:** healthy, degraded or critical, with the reasons.
- **Paths:** the path to each node, rebuilt from the nodes' routing tables. Each path shows its weakest link, its expected transmissions (ETX), lost reports and ping time.
- **Links:** each link in both directions, with the average SNR, the margin above the lowest SNR the radio can receive, RSSI, lowest SNR and ETX over the last minute.
- **Nodes:** status, route, loss, ping (average, lowest, highest, jitter), packets forwarded, airtime, drops and restarts.
- **Network averages** and the events, such as a node becoming unreachable and how long it took to come back.

Only admin nodes get health reports; other nodes refuse them.

Press `c` for the chat screen, and `n` to go back. `lmcp chat` starts on the chat screen. Pick a contact, type a message and press Enter. Each message shows whether the other node confirmed it: ✓ delivered, ? unconfirmed or ✗ failed. A chat message must fit in one packet: up to 222 bytes, which is about one long sentence.

- `--interval` sets the seconds between reports (default 10).
- `--sf` tells the app the radio's spreading factor (default 7), which sets the lowest usable SNR.
- Every measurement is saved to `~/.lmcp/logs/` as a CSV file. `--log FILE` saves it somewhere else, and `--no-log` saves nothing.

To try the app without radios, run the simulated mesh from the repository root. It runs drone, relay1, relay2 and ground with the library's own code and gives the ground node a port:

```
cmake --build build --target lmcp_mesh_fixture
./build/lmcp_mesh_fixture --fail-relay2 45,75
lmcp app --port /dev/ttys012
```

`--fail-relay2 45,75` switches relay2 off from 45 s to 75 s, to show how the network notices and recovers.

## Start a board again

```
lmcp wipe
```

This erases the board's saved settings with `esptool`: its LMCP identity, and anything else the sketch saved with `Preferences`, such as WiFi passwords. The sketch stays. The board restarts waiting for `lmcp add`. `--port` chooses the board when several are plugged in, and `--yes` skips the question.

A wiped board has a new key. To give it back its old name and Node ID, run `lmcp add` with the same name and answer yes, or use `--replace`. This is also how you replace a broken board. The record gets a newer version, which the other nodes accept in place of the old one.

## Tests

```
python3 -m unittest discover -s tests
```

The end-to-end tests run `lmcp add` against `lmcp_board_fixture`, which runs the boards' own provisioning code. Build it first with CMake from the repository root (`cmake --build build --target lmcp_board_fixture`), or set `LMCP_BOARD_FIXTURE` to its path. Otherwise those tests are skipped. `ctest` also runs these tests, as `lmcp_tool_test`.
