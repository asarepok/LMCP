# LMCP tests

Run the commands in this file from the LMCP project directory.

## What is here

- `packet_test.cpp` tests packet formats and message bodies.
- `routing_test.cpp` tests route selection, discovery through three nodes, forwarding, and route failure.
- `identity_test.cpp` tests identity records and the identity directory.
- `security_test.cpp` tests key exchange, signatures, encryption, and counters.
- `crypto_test.cpp` tests HKDF-SHA256 and AES-128-CCM against RFC 5869 vectors and the full Mbed TLS build. It runs twice: `crypto_test` uses the Mbed TLS 2/3 functions used by Arduino-ESP32 2.x and 3.x, and `crypto_test_psa` uses the PSA Crypto API used by Arduino-ESP32 4.x. `security_test`, `authentication_integration_test` and `node_exchange_integration_test` also have `_psa` versions.
- `messaging_test.cpp` tests the application messaging header, topic values, and subscription terms (architecture.md §8).
- `integration/messaging_test.cpp` runs requests, responses, and subscriptions between two authenticated `Node` instances. It checks timeouts, lost updates, lease renewal and expiry, unsubscribing, full tables, and a restarted subscriber.
- `integration/authentication_test.cpp` tests the full peer-authentication exchange and session retry flow.
- `integration/node_exchange_test.cpp` sends real LMCP packets between two `Node` instances. It checks authentication, encrypted data, acknowledgements, health checks, role updates, packet limits, sessions with several peers, and saving identity updates for restart.
- `integration/static_routes_test.cpp` checks signed `SRC` packets, route installation, retries, failed links, role changes, saved counters, and the 255-byte limit.
- `integration/ns3/` contains the simulated radio network used by the integration test.
- `integration/fixtures/` creates packet and authentication demonstration data using the LMCP library.
- `integration/ns3/live_routing/` runs three live LMCP node instances over simulated radios. Its secure mode also authenticates A and C and sends encrypted data through B. Its messaging mode runs application messaging between A and C.
- `integration/ns3/live_stack/` runs three complete nodes built with `LMCP::Stack`, the engine behind the board layer: drone, relay and ground. The ground station only asks for the drone's battery reading and subscribes to its telemetry by name. Stack finds the route, authenticates, retries and renews on its own.
- `integration/stack_test.cpp` tests `LMCP::Stack` on the computer: three nodes on a simulated channel, provisioning checks, names, route discovery and authentication on first send, messaging, bench mode, unreachable peers, a lost relay, and restarts.
- `integration/wireshark/` contains the capture source, Lua plugin, and plugin test.
- `integration/run_scenario.py` runs one named packet scenario through the simulated radios.
- `integration/test_integration.py` runs scenarios through one live capture and checks the complete path.

## Computer tests

The tests need CMake, a C++17 compiler, Unity, and Mbed TLS. If Unity or Mbed TLS is missing, download it once:

```sh
git clone --branch v2.7.0 --depth 1 https://github.com/ThrowTheSwitch/Unity.git .deps/unity
git clone --branch mbedtls-3.6.8 --depth 1 --recurse-submodules https://github.com/Mbed-TLS/mbedtls.git .deps/mbedtls
```

Build and run the computer tests:

```sh
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

The authentication exchange integration test can also be run directly:

```sh
./build/authentication_integration_test
./build/node_exchange_integration_test
./build/static_routes_integration_test
```

## Live simulation in Wireshark

The simulation needs ns-3 with its LoRa module installed in `.deps/ns-3`, plus Wireshark. It runs three radios: A sends, B receives and forwards, and C receives. A cannot reach C directly.

First, build the packet generator and connect the capture source and Lua plugin to Wireshark:

```sh
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build --target lmcp_packet_fixture

mkdir -p ~/.local/lib/wireshark/extcap ~/.local/lib/wireshark/plugins
chmod +x "$PWD/tests/integration/wireshark/lmcp_extcap.py"
ln -sfn "$PWD/tests/integration/wireshark/lmcp_extcap.py" ~/.local/lib/wireshark/extcap/lmcp-ns3
ln -sfn "$PWD/tests/integration/wireshark/lmcp.lua" ~/.local/lib/wireshark/plugins/lmcp.lua
```

If you installed the previous separate columns plugin, remove its old link:

```sh
rm -f ~/.local/lib/wireshark/plugins/lmcp_sim_columns.lua
```

Restart Wireshark once and start a capture on **LMCP ns-3 simulation**. Keep that capture open and run either test:

```sh
python3 tests/integration/run_scenario.py --packet rreq
python3 tests/integration/run_scenario.py --packet data
```

You can run either command again while the same capture is open. Select a packet and expand **LoRa Mesh Communication Protocol** to see its fields. Filter with `lmcp`, `lmcp.type == 0x06`, or `lmcp.source == 0x0001`.

## Live authentication demonstration

This is a visual demonstration of the complete library authentication flow. It uses the same scenario runner and Unix-socket capture source:

```sh
cmake --build build --target lmcp_authentication_fixture
python3 tests/integration/run_scenario.py authentication
```

With the **LMCP ns-3 simulation** capture open, this displays `AUTHA`, `AUTHREP`, `AUTHO`, and the protected `ACK` travelling through the shown relay path. It is for viewing the flow, not for testing radio behaviour.

The Source and Destination columns show the simulated radio event. The LMCP fields show the packet's own IDs. The `DATA` body is encrypted with fixed test keys; the plugin does not decrypt it or verify its tag. This demonstration uses test forwarding. For live LMCP routing, authentication, and data forwarding, run the scenarios below.

## Routing discovery in Wireshark

Build the LMCP library, start the **LMCP ns-3 simulation** capture in Wireshark, and run:

```sh
cmake --build build --target lmcp
python3 tests/integration/run_scenario.py routing
```

The capture shows A's `RREQ` through B to C, C's `RREP` through B to A, and A's `HACK` to B. B sends no `HACK` to C: C hears B forward the `RREP`, which acknowledges it (architecture.md §5.3.3). Each simulated node runs the LMCP receive flow when a radio packet arrives. The existing capture socket shows each transmission and reception, including packets heard by nodes that are not the addressed next hop.

## Authentication and encrypted data over simulated radios

Keep the **LMCP ns-3 simulation** capture open in Wireshark and run:

```sh
cmake --build build --target lmcp
python3 tests/integration/run_scenario.py secure
```

Three LMCP `Node` instances run at A, B, and C. A discovers a route to C, then A and C authenticate through B. A sends encrypted `DATA` to C, and C sends a protected delivery `ACK` back. The scenario prints `PASS` only if C receives the application bytes and A receives that `ACK`. B forwards the encrypted packet without decrypting it.

## Static routes and health check in Wireshark

Keep the same capture open and run:

```sh
cmake --build build --target lmcp
python3 tests/integration/run_scenario.py static
```

A is an administrator-enabled node in this scenario. It broadcasts one signed `SRC` listing A → B → C. That packet installs routes to both ends of the path, including C's route back to A. The terminal prints each route installed by the real `Node` instances. Wireshark shows the `SRC` path in the Info column. After installation, A and C authenticate, A sends a protected `PING`, and C sends a protected `PONG` back through B. The scenario prints `PASS` only if A receives the matching `PONG` and both directions used the static routes. No `RREQ` is sent.

## Complete nodes in Wireshark

Keep the same capture open and run:

```sh
cmake --build build --target lmcp
python3 tests/integration/run_scenario.py stack
```

This runs the same code a board will run, without the board. All three nodes start from their stored credentials, including their saved Packet ID position, so they can send at once after starting (§3.1). One second in, the capture shows the whole sequence that one request produces: route discovery, authentication, the request and its response, the subscription, and the telemetry updates. `--bench` works here too.

## Bench mode: every node in range

On a desk, every radio hears every other one, so nothing would need a relay. To test routing anyway, a node can ignore chosen nodes: it drops any packet whose Current Sender ID is on its ignore list, as if that node were out of range. A packet that another node forwards still arrives. Add `--bench` to any live scenario to try this in the simulation:

```sh
python3 tests/integration/run_scenario.py messaging --bench
```

All three radios are then 1 m apart, A ignores C, and C ignores A, so every packet must still go through B. Wireshark shows C's radio receiving A's frames, but C does not act on them. The scenario fails if it does.

## Application messaging in Wireshark

Keep the same capture open and run:

```sh
cmake --build build --target lmcp
python3 tests/integration/run_scenario.py messaging
```

A and C authenticate through B, then use application messaging (architecture.md §8). C offers two topics: `battery`, which answers a request, and `telemetry`, which publishes updates. A requests the battery reading, subscribes to telemetry every 3 s with an 8 s lease, receives five updates, and unsubscribes. The terminal prints each message A receives and a summary. The scenario prints `PASS` only if A gets the battery reading, all five updates arrive without a gap in their sequence numbers, A renews the subscription at least once, C sends some updates as `DATAI`, and no updates arrive after unsubscribing.

The messages travel encrypted. When a session starts, the simulation writes its keys to a frame on the **Session keys (simulation only)** interface, much like a TLS key log. The dissector uses these keys to decrypt `DATA` and `DATAI` on the radio frames themselves, so a relay's forward also shows the message. Its Info column shows the message, for example `SUBSCRIBE telemetry token 1 every 3000 ms, lease 8000 ms`. Decrypted radio frames match the display filter `lmcp.decrypted`. A capture that starts after the session began has no key frame, so its radio frames stay encrypted.

After each delivery, the simulation also adds a frame on the **Decrypted at receiver (simulation only)** interface. This frame holds the plaintext that the receiver decrypted. Neither kind of simulation frame is ever sent over the air. To list only the messages, use the display filter `lmcp.msg.kind`. To see topic names instead of numbers for your own topics, set **Preferences → Protocols → LMCP → Topic names**.

To avoid collisions, the simulated radios check the channel before transmitting and wait if they are receiving or transmitting (architecture.md §3.5).

## Check the Wireshark tools

With the packet generator built, run:

```sh
python3 tests/integration/wireshark/test_dissector.py
python3 tests/integration/test_integration.py
```

The first command checks the Lua plugin with sample packets. The second starts a temporary capture and runs the packet demonstrations plus live routing, secure, static, and messaging scenarios through it, checking each part of the capture separately. Both require TShark and accept `--tshark /path/to/tshark` if it is installed elsewhere. The live test uses a local socket and writes capture files under `.deps/ns-3`.
