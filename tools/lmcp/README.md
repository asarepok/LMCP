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
