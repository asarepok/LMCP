# LoRa Mesh Communication Protocol (LMCP)

## Contents

- [1. Introduction](#1-introduction)
  - [1.1 Purpose](#11-purpose)
  - [1.2 Scope](#12-scope)
  - [1.3 Design Principles](#13-design-principles)
- [2. Network Architecture](#2-network-architecture)
  - [2.1 Nodes](#21-nodes)
  - [2.2 Roles](#22-roles)
  - [2.3 Control Plane and Data Plane](#23-control-plane-and-data-plane)
    - [2.3.1 Control Plane](#231-control-plane)
    - [2.3.2 Data Plane](#232-data-plane)
- [3. Common Packet Format](#3-common-packet-format)
  - [3.1 Common Header](#31-common-header)
  - [3.2 Byte Order and Field Order](#32-byte-order-and-field-order)
  - [3.3 Packet Size](#33-packet-size)
  - [3.4 Checking Received Packets](#34-checking-received-packets)
  - [3.5 Transmission Timing](#35-transmission-timing)
- [4. Security](#4-security)
  - [4.1 Root Authority and Node Identity](#41-root-authority-and-node-identity)
    - [4.1.1 Identity Record](#411-identity-record)
    - [4.1.2 Role Updates](#412-role-updates)
  - [4.2 Peer Authentication](#42-peer-authentication)
  - [4.3 Private Messages](#43-private-messages)
    - [4.3.1 Session Keys](#431-session-keys)
    - [4.3.2 Encrypting Packets](#432-encrypting-packets)
    - [4.3.3 Repeated Packets](#433-repeated-packets)
- [5. Message Definitions](#5-message-definitions)
  - [5.1 Authentication Messages](#51-authentication-messages)
    - [5.1.1 AUTHA](#511-autha)
    - [5.1.2 AUTHREP](#512-authrep)
    - [5.1.3 AUTHO](#513-autho)
  - [5.2 Routing Messages](#52-routing-messages)
    - [5.2.1 RREQ](#521-rreq)
    - [5.2.2 RREP](#522-rrep)
  - [5.3 Acknowledgement Messages](#53-acknowledgement-messages)
    - [5.3.1 ACK](#531-ack)
    - [5.3.2 HACK](#532-hack)
    - [5.3.3 Implicit Hop Acknowledgement](#533-implicit-hop-acknowledgement)
  - [5.4 Network Management Messages](#54-network-management-messages)
    - [5.4.1 SRC](#541-src)
    - [5.4.2 MODI](#542-modi)
  - [5.5 Health-Check Messages](#55-health-check-messages)
    - [5.5.1 PING](#551-ping)
    - [5.5.2 PONG](#552-pong)
  - [5.6 Application-Data Messages](#56-application-data-messages)
    - [5.6.1 DATA and DATAI](#561-data-and-datai)
  - [5.7 Unknown Messages](#57-unknown-messages)
- [6. Routing and Forwarding](#6-routing-and-forwarding)
  - [6.1 Route Selection](#61-route-selection)
  - [6.2 Static Routes](#62-static-routes)
  - [6.3 Dynamic Route Discovery](#63-dynamic-route-discovery)
  - [6.4 Next-Hop Failure](#64-next-hop-failure)
  - [6.5 Hop Limit](#65-hop-limit)
  - [6.6 Routing Table](#66-routing-table)
- [7. Application Transport and Reliability](#7-application-transport-and-reliability)
  - [7.1 Delivery Acknowledgement](#71-delivery-acknowledgement)
  - [7.2 Fragmentation](#72-fragmentation)
- [8. Application Messaging](#8-application-messaging)
  - [8.1 Message Header](#81-message-header)
  - [8.2 Topics](#82-topics)
  - [8.3 Requests and Responses](#83-requests-and-responses)
  - [8.4 Subscriptions](#84-subscriptions)
  - [8.5 Transport](#85-transport)
- [9. Network Monitoring](#9-network-monitoring)
  - [9.1 Measurements](#91-measurements)
  - [9.2 Health Reports](#92-health-reports)
  - [9.3 Assessing the Network](#93-assessing-the-network)
  - [9.4 Security Considerations](#94-security-considerations)
## 1. Introduction

### 1.1 Purpose

The LoRa Mesh Communication Protocol (LMCP) is a secure, multi-hop mesh communication protocol.

The protocol defines how nodes identify themselves, establish secure node-to-node communication, discover and use routes, forward packets, and transport application data.

### 1.2 Scope

This document defines how nodes in one LoRa mesh communicate with each other.

It covers sending and receiving LoRa messages, identifying and authenticating nodes, encrypting messages, finding routes, forwarding messages, recovering from failed routes, and managing the network.

It delivers a message payload to the application running on a node. The application decides what that payload means.

[Application Messaging](#8-application-messaging) defines an optional format for requests, responses, and subscriptions carried in that payload, so that nodes running different applications can exchange them.

### 1.3 Design Principles

1. **Simplicity:** The protocol MUST remain practical to build, test, and debug on an MCU.
2. **Resource awareness:** The protocol MUST respect the memory, processing, packet-size, and airtime limits of constrained embedded hardware and LoRa radios.
3. **Security:** Nodes MUST be identifiable, and confidential node-to-node payloads MUST be unreadable by relays and other non-endpoint nodes.
4. **Resilience:** Routing, forwarding, and node-to-node application traffic MUST operate independently of administrator availability.
5. **Extensibility:** Route-table capacity, the number of peers a node can hold sessions with at the same time, and maximum hop count are implementation-configurable.

## 2. Network Architecture

### 2.1 Nodes

Every radio participant in the mesh is a **node**.

A node has a unique protocol address and participates in the network according to its authorized roles and local configuration.

All nodes in a network MUST use radio settings that let them receive each other's packets, such as the same frequency, spreading factor, bandwidth, and sync word. The radio MUST send variable-length packets of up to 255 bytes (see [Packet Size](#33-packet-size)) and MUST check each received packet with its CRC, because some LMCP messages are not otherwise protected against corruption.

### 2.2 Roles

Roles identify what a node is authorized or configured to do. The roles assigned to a node are stored in its [identity record](#411-identity-record).

- **Relay:** Forwards application-data packets for other nodes.
- **Administrator:** Performs authorized network-management operations, including node admission and configuration, and connects the mesh to external systems, for example through UART.
- **Endpoint:** Carries sensors, controllers, or other application capabilities. An endpoint-enabled node may generate data, such as telemetry, or receive application commands, such as a flight-control command for a drone.

A node may hold more than one role.

The Endpoint role describes a node's application capabilities. It is not required to send or receive application data. The application decides which authenticated peers may use its capabilities.

### 2.3 Control Plane and Data Plane

The protocol has two logical planes. They share the same LoRa radio, [common packet format](#3-common-packet-format), and forwarding implementation.

#### 2.3.1 Control Plane

The control plane carries protocol-operation and management messages, including:

- Node admission and authentication.
- Public identity-record discovery.
- Route discovery and route replies.
- Acknowledgements.
- Authorized configuration and management.

All nodes process the control messages required for their participation in the mesh. A node may forward control-plane messages without the Relay role, except for route requests as described in [Dynamic Route Discovery](#63-dynamic-route-discovery).

#### 2.3.2 Data Plane

The data plane carries application payloads between nodes.

A node must have the Relay role to forward application-data packets for other nodes. For confidential node-to-node data, the source encrypts the application payload for the destination. Intermediate relays forward the packet using its routing information but cannot decrypt the payload. See [Private Messages](#43-private-messages).

Network health reports also travel on the data plane, as application messages to a monitoring node. See [Network Monitoring](#9-network-monitoring).

## 3. Common Packet Format

### 3.1 Common Header

Every LMCP packet starts with a 15-byte header. The fields appear in the order shown below.

The Version field MUST be `0x01`.

| Field | Data type | Size | Purpose |
|---|---|---:|---|
| Version | `uint8_t` | 1 byte | Identifies the LMCP version. |
| Message type | `uint8_t` | 1 byte | Identifies the kind of message. |
| Network ID | `uint16_t` | 2 bytes | Identifies the mesh network. Keeps nearby LMCP meshes separate. |
| Source ID | `uint16_t` | 2 bytes | Identifies the node that created the packet. |
| Destination ID | `uint16_t` | 2 bytes | Identifies the intended recipient or broadcast. |
| Next Hop ID | `uint16_t` | 2 bytes | Identifies the next node to receive the packet. |
| Current Sender ID | `uint16_t` | 2 bytes | Identifies the node that transmitted the current hop. |
| Hop limit | `uint8_t` | 1 byte | Limits how many more hops the packet may take. Up to 255 hops. |
| Packet ID | `uint16_t` | 2 bytes | Identifies the packet for duplicate detection. |
| **Total** | | **15 bytes** | |

For a broadcast packet, the Next Hop ID is `0xFFFF`, the broadcast address. For a unicast packet, the forwarding node sets the Next Hop ID to the next node selected from its [routing table](#66-routing-table). See [Hop Limit](#65-hop-limit) for the forwarding limit.

A node MUST ignore a unicast packet whose Next Hop ID is not its own. It MUST NOT send a `HACK` for that packet or record it as a processed packet. The only exception: a node waiting for a hop acknowledgement checks whether the packet is its own packet being forwarded by the next hop. See [Implicit Hop Acknowledgement](#533-implicit-hop-acknowledgement).

The Source ID and Packet ID together identify a packet for duplicate detection. Each node uses one `uint16_t` counter for the Packet IDs of all new packets it creates. Retransmissions keep the original Packet ID. After the counter reaches `0xFFFF`, it wraps to `0`.

A node MUST wait before reusing a Packet ID for a different packet, so the earlier packet, its replies, and records used to detect its duplicates have time to expire. The wait is configured for the deployment and must account for retransmissions. Nodes in the deployment must use compatible limits for retaining duplicate records and accepting delayed packets and replies.

After a restart, a node MUST NOT reuse a Packet ID that it may have used within the reuse period. A node that keeps its counter position across restarts can send at once. For example, before using a block of Packet IDs, it stores the position after that block, and after a restart it continues from the stored position. A node that does not keep its position MUST wait for the deployment's Packet ID reuse period before sending new packets.

### 3.2 Byte Order and Field Order

Multi-byte integer fields MUST use big-endian byte order: the most significant byte is sent first. Byte arrays MUST be written in their defined order. Implementations MUST write and read each field explicitly rather than transmit a raw C or C++ structure.

Implementations MUST write and read the common header and each message body in the exact field order listed in their definitions.

### 3.3 Packet Size

LMCP assumes the LoRa radio can transmit and receive packets of at least 255 bytes. In a 255-byte packet, the 15-byte LMCP header leaves 240 bytes for the message contents and any security information.

### 3.4 Checking Received Packets

When a node receives a packet, it checks it in this order:

1. **Size:** Check that the packet contains the complete header. Fixed-size messages MUST have exactly the size specified for their message type. Check variable-size messages against their specified limits.
2. **Version and network:** Check that the LMCP version is supported and the Network ID matches the node's network.
3. **Message type:** Check that the message type is recognized.
4. **Security:** Perform the security checks required for the message. For an encrypted packet being forwarded, the relay checks the visible header. Only the destination checks the authentication tag. See [Security](#4-security).
5. **Duplicate:** Check whether a packet with the same Source ID and Packet ID has already been processed. Handle repeats according to their message rules: see [Session Keys](#431-session-keys) for `AUTHO`, [Dynamic Route Discovery](#63-dynamic-route-discovery) for route requests, and [Delivery Acknowledgement](#71-delivery-acknowledgement) for application data.
6. **Processing:** Process or forward the packet according to its message type and destination.

A node discards an invalid packet without sending an error over LoRa. The implementation must provide an option to record or display the error locally.

### 3.5 Transmission Timing

LMCP nodes share one radio channel and a LoRa radio cannot receive while it transmits. Nodes that hear the same broadcast would otherwise forward it at the same moment and collide.

- Before forwarding a broadcast, a node SHOULD wait a random delay. The deployment chooses the delay range; it should be long enough to cover at least one transmission of the largest packet at the radio settings in use.
- Before transmitting, a node SHOULD check that the channel is not in use, for example with the radio's channel activity detection, and wait a random delay before trying again if it is.
- A node MUST respect the transmission time limits that apply to its frequency band and region.

These delays are not part of the packet format. Retry timeouts for `HACK`, `ACK`, and authentication must allow for them. A hop acknowledgement can arrive as the next hop's forwarded packet, so the wait for it must also cover that packet's transmission time. See [Implicit Hop Acknowledgement](#533-implicit-hop-acknowledgement).

## 4. Security

### 4.1 Root Authority and Node Identity

The root is the trusted authority that approves node identities. Before a node joins the network, the root signs its identity record.

**NOTE:** Administrator is a role that an LMCP node can take. Root is not a node role; it is a separate authority outside the mesh.

The root signs records with its private key. Nodes use the root's public key to check the root's signatures.

**The root private key must stay offline. It must never be stored on an LMCP node or sent over the network.**

Before joining the network, each node must store:

- Its private signing key, which stays on the node.
- The trusted root's public key.
- Its identity record.

#### 4.1.1 Identity Record

The identity record contains:

| Field | Data type | Size |
|---|---|---:|
| Network ID | `uint16_t` | 2 bytes |
| Node ID | `uint16_t` | 2 bytes |
| Roles | `uint8_t` | 1 byte |
| Record version | `uint16_t` | 2 bytes |
| Node's public signing key | `uint8_t[32]` | 32 bytes |
| Root's signature | `uint8_t[64]` | 64 bytes |
| **Total** | | **103 bytes** |

The Roles field uses one bit for each role. A bit set to `1` means the role is enabled.

| Bit | Role |
|---:|---|
| 0 | Relay |
| 1 | Administrator |
| 2 | Endpoint |
| 3–7 | Reserved; set to `0` |

Record version starts at `1` and increases by one each time the root signs a changed record for the node. It must not wrap back to `1`.

To create the **Root's signature** field, the root signs the Network ID, Node ID, Roles, Record version, and Node's public signing key together. LMCP uses Ed25519 to create and check the signature.

To check an identity record, a node uses the stored root public key to check the Root's signature. A valid signature confirms that the root signed the record's fields and that those fields have not changed since.

#### 4.1.2 Role Updates

When a node's [roles](#22-roles) change, the root signs an updated identity record. The updated record is broadcast to the network. Each receiving node checks the root's signature and that the record's Network ID matches its network. It remembers the newest valid record version and roles it has received for the affected node and rejects records with older versions. It applies a newer record immediately when checking that node's roles, including during an active session.

A node MUST retain the newest record version and roles it knows for each node across restarts. Otherwise a restarted node would again accept an older record whose roles have since been removed.

If the updated record is the node's own, the node replaces its stored identity record with it and MUST retain the new record across restarts. It uses the new roles immediately and presents the new record when it next authenticates. Peers that have received the update reject the older record, so a node that restarted with its older record could not authenticate with them.

A session is authenticated with the records the two nodes held at the time, so a newer record ends it. When a node accepts a newer record version for another node, it MUST end its current session with that node at once, as described in [Session Keys](#431-session-keys). When a node accepts a newer version of its own record, it MUST end all of its current sessions. This applies to every newer version, not only to removed roles. A node whose roles were removed loses its sessions immediately instead of when they expire. Nodes that still need to communicate authenticate again and present the newer record.

If storing a newer record or version fails, the node still applies it immediately and reports the storage failure locally.

**Security limitation:** A node that misses an update may continue to accept the previous roles. If a removed administrator role is used by an attacker, a node that missed the update may accept unauthorized management commands. LMCP accepts this risk for now; the broadcast does not guarantee that every node receives the update.

### 4.2 Peer Authentication

When two nodes begin communicating and have no active session, they verify each other's identity before establishing one:

1. Each node provides its identity record to the other.
2. Each node verifies the root's signature and checks that the record's Network ID and Node ID match the network and the peer being authenticated. It rejects a record older than the newest valid record it knows for that node.
3. Each node sends a fresh challenge to the other.
4. Each node creates a temporary key pair for the session. It signs the fields listed below with its private signing key, then sends its temporary public key and signature to its peer.
5. Each node checks the received signature using the public signing key in the other node's identity record.

The challenge response proves that the other node holds the private signing key matching its record. Administrator-enabled nodes follow the same process as other nodes. When an operation requires a particular role, a node checks the roles in its peer's verified identity record before accepting it.

For `AUTHREP` and `AUTHO`, the sender signs the following fields in order: Message type, sender's temporary public key, challenge from the node that started authentication, challenge from the other node, Network ID, ID of the node that started authentication, ID of the other node, and the sender's identity-record version. The fields use their defined sizes and byte order. The Message type identifies which authentication message carries the signature.

A challenge is a `uint8_t[16]` containing 16 random bytes. Each node generates a new challenge for every authentication attempt, so an old response cannot be reused to pass a later challenge.

If two nodes send `AUTHA` to each other at the same time, the node with the lower Node ID MUST stop its own authentication attempt and respond to the other node's `AUTHA`. The node with the higher Node ID MUST continue its own attempt and ignore the other node's `AUTHA`.

A node that has answered an `AUTHA` waits for the matching `AUTHO`. If its `AUTHREP` was lost, that `AUTHO` never comes, so the wait MUST end: when a new `AUTHA` arrives from the same node, which shows that node gave up on the earlier attempt, and after a time limit long enough for the other node's `AUTHO` retries. After the wait ends, the node can answer or start authentication with any node. The time limit is an implementation decision.

After successful authentication, the nodes establish a session as described in [Session Keys](#431-session-keys). A session expires; its lifetime is an implementation decision. Once it expires, the nodes authenticate again before establishing a new session.

### 4.3 Private Messages

A private message carries an encrypted payload between two nodes. The sending and receiving nodes can read the payload; nodes that forward the packet cannot. The packet's routing information remains visible so it can be forwarded.

Before exchanging private messages, the nodes complete [Peer Authentication](#42-peer-authentication) and establish a session. The following sections explain how they create session keys, protect packets, and handle repeated packets.

#### 4.3.1 Session Keys

After verifying each other's identities, the nodes establish a private session:

1. Use X25519 with their own temporary private keys and each other's verified temporary public keys to create the same shared secret.
2. Use HKDF with the shared secret and the session's challenges to derive matching AES session keys and the 8-byte session value.
3. Use the session keys to encrypt and check messages: the sender encrypts the payload, and the recipient checks and decrypts it.

Both nodes use HKDF with SHA-256 and the same inputs:

1. **Shared secret:** The result of the X25519 calculation.
2. **Salt:** The 16-byte challenge from the node that started communication, followed by the other node's 16-byte challenge. The salt is extra input used when producing the session keys.
3. **Session details:** The 2-byte Network ID, the 2-byte ID of the node that started communication, then the other node's 2-byte ID. IDs use big-endian byte order.

HKDF produces 40 bytes for the session. The first 16 bytes are the AES key for messages from the node that started communication to the other node. The next 16 bytes are the AES key for messages in the opposite direction. The final 8 bytes are the session value.

A node keeps at most one current session with each peer. It may hold sessions with several peers at the same time, up to its implementation-configured limit. For example, a node connected to a ground station may hold sessions with a drone and with each relay that reports to it. A node that cannot store a session with a new peer does not complete authentication with that peer and reports the failure locally. When a session ends, the node deletes that session's temporary private key and AES session keys. Ending a session does not affect the node's sessions with other peers.

A node may start or receive a new authentication attempt with a peer while its current session with that peer is active. It keeps the current session until the new authentication succeeds or the current session expires. If the new attempt succeeds, the new session replaces the current session with that peer. If the new attempt fails, the current session remains active until it expires.

The node that receives `AUTHO` verifies its signature, activates the new session, and sends an [ACK](#531-ack) protected with the new session. The node that started authentication uses the new session to check the `ACK` and activates the session only after the check succeeds. Until then, it retains its existing session if one is active.

When a new session replaces an active one, packets the peer protected with the replaced session may still be queued or in transit. A node MAY keep the replaced session's keys for a short grace period so that these packets are not rejected. A node that does so MUST follow all of these rules:

1. It uses the replaced session's keys only to check and decrypt received packets. It MUST NOT protect any new or retransmitted packet with them. All packets it sends use the new session.
2. It keeps the replaced session's own record of received counters and checks each packet against that record, as described in [Repeated Packets](#433-repeated-packets). A packet that was already accepted under the replaced session is a repeat. It does not start a new record.
3. The grace period has a fixed maximum. The maximum is no longer than the time a single packet can take to cross the mesh, including hop retransmissions, and is a few seconds for typical settings. When the grace period ends, the node deletes the replaced session's keys.
4. It keeps at most one replaced session for each peer. If the new session is itself replaced, the node deletes the older replaced session's keys at once.
5. If the current session ends for any other reason, such as expiry or a restart, the node deletes the replaced session's keys at the same time.

A node tries the current session first. It uses the replaced session only for a packet that fails the current session's check.

If the `ACK` does not arrive, the initiating node can retransmit the same `AUTHO`. Relays forward a repeated `AUTHO` so it can reach the destination again. If the destination receives the same valid `AUTHO` again, it sends another protected `ACK` without creating another session. It keeps enough information about the completed authentication to recognize the repeat while the session is active. Retry timing and the number of attempts are implementation decisions. If the `ACK` still does not arrive within the implementation's timeout, the initiating node MUST stop retrying and report authentication failure to the application.

If a node does not receive an expected reply to a protected message, it can authenticate with the other node again and establish a new session. A missing reply can also be caused by a lost packet or a failed route. If the session ends before delivery is confirmed, the node reports that delivery is unknown to the application. The application decides whether to send the message again using the new session.

When application data is sent without an expected reply, the application can use a [PING](#551-ping) and wait for a [PONG](#552-pong) to check communication. If no `PONG` arrives, the nodes can establish a new session before communication resumes.

#### 4.3.2 Encrypting Packets

Private messages use AES-128-CCM with the following sizes:

| Item | Data type | Size |
|---|---|---:|
| AES session key | `uint8_t[16]` | 16 bytes |
| Encryption nonce | `uint8_t[12]` | 12 bytes |
| Authentication tag | `uint8_t[12]` | 12 bytes |
| Encryption counter | `uint32_t` | 4 bytes |

The AES session keys stay on the nodes. Each encrypted packet carries an encryption counter and an authentication tag. The receiver checks the tag to detect changes to the packet. See [Repeated Packets](#433-repeated-packets) for how the receiver uses the counter.

For each packet, the sender and receiver construct the 12-byte encryption nonce using the 8-byte session value followed by the packet's 4-byte encryption counter. The full nonce is not carried in the packet.

AES-CCM uses the authentication tag to check the Version, Message type, Network ID, Source ID, Destination ID, and Packet ID fields for changes. These fields MUST be supplied to AES-CCM in that order, using their bytes from the common header. Next Hop ID, Current Sender ID, and Hop limit are not included in this check because relays change them when forwarding the packet.

Each sender increases its encryption counter for every newly encrypted packet. A counter must never wrap while using the same key; the nodes must establish a new session before it would wrap.

The 15-byte LMCP header, 4-byte encryption counter, and 12-byte authentication tag use 31 bytes of a packet. In a 255-byte packet, 224 bytes remain for the encrypted payload and any other message-specific fields.

#### 4.3.3 Repeated Packets

To detect repeated packets, the receiving node remembers a range of counters it has accepted for the session. It discards packets with counters that are too old to be within that range. A packet within the range may be accepted out of order. The implementation chooses the range size. The receiving node records a counter as accepted only after AES-CCM successfully verifies the packet's authentication tag.

If a packet uses a counter already accepted within the range, the node checks its authentication tag again. It does not deliver repeated application data to the application, but sends another `ACK` if the packet requested one. Other repeated packets are discarded.

## 5. Message Definitions

For every encrypted message, the packet fields MUST appear in this order:

| Field | Data type | Size |
|---|---|---:|
| Common header | [Common header](#31-common-header) | 15 bytes |
| Encrypted message body | `uint8_t[]` | Depends on the message |
| Encryption counter | `uint32_t` | 4 bytes |
| Authentication tag | `uint8_t[12]` | 12 bytes |

The encryption counter and authentication tag are not encrypted. See [Encrypting Packets](#432-encrypting-packets) for how they are used.

### 5.1 Authentication Messages

| Message type | General name | Header value (`uint8_t`) | Purpose |
|---|---|---|---|
| `AUTHA` | Authentication Start | `0x03` | Starts authentication by sending the first node's identity record and challenge. |
| `AUTHREP` | Authentication Reply | `0x04` | Sends the second node's identity record, challenge, signed response, and temporary public key. |
| `AUTHO` | Authentication Finish | `0x05` | Sends the first node's signed response and temporary public key. |

#### 5.1.1 AUTHA

The `AUTHA` message starts peer authentication. Its body contains:

| Field | Data type | Size |
|---|---|---:|
| Sender's identity record | [Identity record](#411-identity-record) | 103 bytes |
| Sender's challenge | `uint8_t[16]` | 16 bytes |
| **Total body** | | **119 bytes** |

With the 15-byte common header, an `AUTHA` packet is 134 bytes.

#### 5.1.2 AUTHREP

The `AUTHREP` message replies to `AUTHA`. Its body contains:

| Field | Data type | Size |
|---|---|---:|
| Sender's identity record | [Identity record](#411-identity-record) | 103 bytes |
| Sender's challenge | `uint8_t[16]` | 16 bytes |
| Sender's temporary public key | `uint8_t[32]` | 32 bytes |
| Sender's signed response | `uint8_t[64]` | 64 bytes |
| **Total body** | | **215 bytes** |

With the 15-byte common header, an `AUTHREP` packet is 230 bytes.

#### 5.1.3 AUTHO

The `AUTHO` message completes peer authentication. Its body contains:

| Field | Data type | Size |
|---|---|---:|
| Sender's temporary public key | `uint8_t[32]` | 32 bytes |
| Sender's signed response | `uint8_t[64]` | 64 bytes |
| **Total body** | | **96 bytes** |

With the 15-byte common header, an `AUTHO` packet is 111 bytes.

### 5.2 Routing Messages

| Message type | General name | Header value (`uint8_t`) | Purpose |
|---|---|---|---|
| `RREQ` | Route Request | `0x06` | Requests a route to a destination. |
| `RREP` | Route Reply | `0x07` | Replies to a route request with route information. |

#### 5.2.1 RREQ

The `RREQ` message requests a route to a destination. Its body contains:

| Field | Data type | Size |
|---|---|---:|
| Requested Destination ID | `uint16_t` | 2 bytes |
| Requester sequence number | `uint32_t` | 4 bytes |
| Hop count | `uint8_t` | 1 byte |
| **Total body** | | **7 bytes** |

An `RREQ` is broadcast. Its common header carries the requester's Source ID, and its Destination ID and Next Hop ID are `0xFFFF`. `RREQ` is not protected.

With the 15-byte common header, an `RREQ` is 22 bytes.

#### 5.2.2 RREP

The `RREP` message replies to a route request. Its body contains:

| Field | Data type | Size |
|---|---|---:|
| Destination sequence number | `uint32_t` | 4 bytes |
| Hop count | `uint8_t` | 1 byte |
| **Total body** | | **5 bytes** |

The common header's Source ID identifies the node whose route was requested, and its Destination ID identifies the requester. An `RREP` is sent by unicast and uses `HACK`. `RREP` is not protected. See [Dynamic Route Discovery](#63-dynamic-route-discovery) for how nodes use and update its fields.

With the 15-byte common header, an `RREP` is 20 bytes.

**Security limitation:** Unprotected `RREQ` and `RREP` messages can be forged. False routing information can disrupt communication.

### 5.3 Acknowledgement Messages

| Message type | General name | Header value (`uint8_t`) | Purpose |
|---|---|---|---|
| `ACK` | Delivery Acknowledgement | `0x09` | Confirms delivery of application data or completion of authentication. |
| `HACK` | Hop Acknowledgement | `0x0A` | Confirms receipt by the next hop. |

#### 5.3.1 ACK

An `ACK` confirms delivery of an application-data packet or completion of an `AUTHO` exchange. Its body contains:

| Field | Data type | Size |
|---|---|---:|
| Original Packet ID | `uint16_t` | 2 bytes |

The common header's Destination ID identifies the sender of the original packet. The `ACK` MUST be protected using the session between the two nodes, as described in [Encrypting Packets](#432-encrypting-packets). For an `AUTHO` acknowledgement, it uses the newly established session. The destination checks the authentication tag before accepting the acknowledgement.

An `ACK` is 33 bytes: the 15-byte common header, the 2-byte body, the 4-byte encryption counter, and the 12-byte authentication tag. See [Delivery Acknowledgement](#71-delivery-acknowledgement).

#### 5.3.2 HACK

A `HACK` confirms receipt of a packet by the next hop. Its body contains:

| Field | Data type | Size |
|---|---|---:|
| Original Source ID | `uint16_t` | 2 bytes |
| Original Packet ID | `uint16_t` | 2 bytes |
| **Total body** | | **4 bytes** |

The two fields identify the packet being acknowledged. `HACK` is not protected. With the 15-byte common header, a `HACK` is 19 bytes. See [Next-Hop Failure](#64-next-hop-failure).

`HACK` is sent directly to the node identified by the received packet's Current Sender ID. Its Destination ID and Next Hop ID are both set to that node's ID, and its Hop limit is `1`. The sender matches the `HACK` to the expected next hop and the original Source ID and Packet ID.

`DATA`, `RREP`, `PING`, and `PONG` use `HACK`. Other message types do not. A `HACK` MUST NOT be sent in response to another `HACK` or to a broadcast.

A node sends `HACK` for a packet that uses it in these cases:

- It is the packet's destination and accepts the packet.
- It receives a repeated packet that it can accept for delivery or forwarding. It handles the repeated packet according to the rules for that message type.

A relay that forwards the first copy of a packet does not send `HACK`; the forwarded packet acknowledges it. See [Implicit Hop Acknowledgement](#533-implicit-hop-acknowledgement). If a relay has no route to the destination, it follows the rule in [Next-Hop Failure](#64-next-hop-failure).

**Security limitation:** A forged `HACK` can make a node believe that the next hop received a packet when it did not.

#### 5.3.3 Implicit Hop Acknowledgement

All nodes share one radio channel, so a node usually hears its next hop forward the packet it sent. A node waiting for a hop acknowledgement MUST accept that forwarded packet in place of a `HACK` when all of the following are true:

- The Next Hop ID is not the node's own ID and is not `0xFFFF`.
- The Message type, Source ID, Destination ID, and Packet ID match the packet the node sent.
- The Current Sender ID is the next hop the node sent the packet to.
- The Hop limit is one less than in the packet the node sent.
- The bytes after the common header are unchanged, except that an `RREP` hop count is one higher.

The node does not process, forward, or record the forwarded packet. It only stops waiting for the hop acknowledgement.

If the sender misses the forwarded packet, it retransmits. The relay then receives a repeated packet and sends `HACK`, as described in [HACK](#532-hack). The destination always sends `HACK`, because it does not forward the packet.

The forwarded packet takes longer to arrive than a `HACK`. The sender's wait for a hop acknowledgement MUST allow for the next hop's delay before transmitting and for the transmission time of the forwarded packet. See [Transmission Timing](#35-transmission-timing).

**Security limitation:** The forwarded packet is no better protected than `HACK`. A node that recorded the original packet can replay it with a changed header to fake the acknowledgement.

### 5.4 Network Management Messages

| Message type | General name | Header value (`uint8_t`) | Purpose |
|---|---|---|---|
| `MODI` | Identity Update | `0x0B` | Broadcasts an updated identity record. |
| `SRC` | Static Route Configuration | `0x0C` | Broadcasts a complete static route. |

Each node remembers the Source ID and Packet ID of the first valid `SRC` or `MODI` it receives. If the Hop limit permits forwarding, it forwards that copy once. A node that creates either message remembers those fields before broadcasting it. Nodes outside a static route also forward its `SRC`; only nodes on the route install its entries.

To try an `SRC` or `MODI` broadcast again, the sender creates a new packet with a new Packet ID. For `SRC`, the administrator signs the new packet. A node forwards a valid new `SRC` packet even if it has already accepted that route configuration; it does not install the same configuration again.

#### 5.4.1 SRC

An administrator-enabled node broadcasts an `SRC` message containing the complete path from source to destination. Its body contains:

| Field | Data type | Size |
|---|---|---:|
| Configuration counter | `uint32_t` | 4 bytes |
| Administrator's identity record | [Identity record](#411-identity-record) | 103 bytes |
| Node count | `uint8_t` | 1 byte |
| Route node IDs | `uint16_t[Node count]` | 2 bytes per node |
| Administrator's signature | `uint8_t[64]` | 64 bytes |
| **Total body** | | **172 bytes + 2 bytes per node** |

The Route node IDs are listed in travel order, starting with the source and ending with the destination. Node count is the number of IDs in the list and MUST be at least `2`. The packet size MUST match the Node count. The Destination ID and Next Hop ID in the common header are `0xFFFF`, because the packet is broadcast.

With the 15-byte common header, an `SRC` packet uses 187 bytes plus 2 bytes per node in the route. An `SRC` can therefore carry at most 34 node IDs in a 255-byte packet. This limit includes the source and destination.

The administrator creates the **Administrator's signature** field using its private signing key. The signed data is the common-header fields Version, Message type, Network ID, Source ID, Destination ID, and Packet ID in that order, followed by the message-body fields in their listed order, excluding the Administrator's signature field. All of these values are covered by one signature.

Before installing the entry, the receiving node MUST verify the root's signature on the administrator's identity record, reject the record if it is older than the newest valid record it knows for that administrator, check that the record grants the Administrator role, confirm that the record's Network ID and Node ID match the common header's Network ID and Source ID, and verify the Administrator's signature.

The Configuration counter increases for every new route configuration sent by an administrator-enabled node. The administrator MUST retain its counter across restarts and MUST NOT reuse a counter value. A node installing entries MUST remember across restarts the highest verified counter it has accepted from that administrator for that path. The first and last IDs identify the path as one pair, regardless of which ID appears first. The node MUST NOT install a configuration with the same or a lower counter for that pair. A new broadcast attempt for the same configuration keeps its counter.

An `SRC` can arrive late or be missed. A node that has not received a newer configuration for a route may still accept an older, validly signed `SRC` for that route.

#### 5.4.2 MODI

A `MODI` broadcasts an updated identity record. Its body contains:

| Field | Data type | Size |
|---|---|---:|
| Updated identity record | [Identity record](#411-identity-record) | 103 bytes |

The Destination ID and Next Hop ID in the common header are `0xFFFF`, because the packet is broadcast. With the 15-byte common header, a `MODI` packet is 118 bytes.

Receiving nodes check and accept the record according to [Role Updates](#412-role-updates).

### 5.5 Health-Check Messages

| Message type | General name | Header value (`uint8_t`) | Purpose |
|---|---|---|---|
| `PING` | Health Check | `0x0D` | Checks whether another node is reachable. |
| `PONG` | Health-Check Reply | `0x0E` | Replies to a `PING`. |

Both messages MUST use the session between the two nodes for protection, as described in [Encrypting Packets](#432-encrypting-packets).

#### 5.5.1 PING

A `PING` checks whether its destination is reachable. It has no message body.

A `PING` is 31 bytes: the 15-byte common header, the 4-byte encryption counter, and the 12-byte authentication tag.

#### 5.5.2 PONG

A `PONG` replies to a `PING`. Its body contains:

| Field | Data type | Size |
|---|---|---:|
| PING Packet ID | `uint16_t` | 2 bytes |

A `PONG` is 33 bytes: the 15-byte common header, the 2-byte body, the 4-byte encryption counter, and the 12-byte authentication tag.

### 5.6 Application-Data Messages

| Message type | General name | Header value (`uint8_t`) | Purpose |
|---|---|---|---|
| `DATA` | Application Data with Hop ACKs | `0x01` | Carries application data with hop ACKs. |
| `DATAI` | Application Data without Hop ACKs | `0x02` | Carries application data without hop ACKs. |

#### 5.6.1 DATA and DATAI

`DATA` and `DATAI` use the same message body:

| Field | Data type | Size |
|---|---|---:|
| Flags | `uint8_t` | 1 byte |
| Application data | `uint8_t[]` | Remaining body |

In Flags, bit 0 is set to `1` when the sending application requests a delivery acknowledgement. Bit 1 is set to `1` when the application data starts with an [application messaging header](#81-message-header). Bits 2–7 are reserved and MUST be set to `0`. See [Delivery Acknowledgement](#71-delivery-acknowledgement).

`DATA` and `DATAI` MUST be sent by unicast. A node MUST discard a broadcast `DATA` or `DATAI` packet. The message type tells forwarding nodes whether to send hop acknowledgements: `DATA` uses `HACK`, while `DATAI` does not.

`DATAI` uses less airtime, but a sender that uses only `DATAI` cannot detect a [next-hop failure](#64-next-hop-failure). An application that streams updates with `DATAI` should periodically send `DATA`, or use `PING`, so that broken routes are detected and repaired.

`DATA` and `DATAI` MUST use the session between the sender and destination to encrypt and protect the message body, as described in [Encrypting Packets](#432-encrypting-packets).

For an encrypted packet with a 255-byte limit, the application data can be up to 223 bytes. The common header, encryption counter, authentication tag, and Flags field use the remaining 32 bytes.

### 5.7 Unknown Messages

A node MUST discard a packet with an unrecognized Message type. See [Checking Received Packets](#34-checking-received-packets).

## 6. Routing and Forwarding

### 6.1 Route Selection

A route tells a node which neighboring node to send a packet to on its way to a destination. That neighboring node is the next hop. Each node keeps its own routes in its own [routing table](#66-routing-table). An entry identifies a destination and the next hop to use to reach it.

A [static route](#62-static-routes) is configured by an administrator-enabled node. A [dynamic route](#63-dynamic-route-discovery) is discovered by the network. When a node has both routes to the same destination, it uses the static route first.

### 6.2 Static Routes

Static routing is optional. It allows an administrator to choose a path instead of relying on a discovered route. Nodes MUST support dynamic routing whether or not they support static routing, so the network can operate without static routes.

To configure a static path, an administrator-enabled node broadcasts one [SRC](#541-src) containing the complete path. That one packet installs routes in both directions between the first and last nodes in the list:

- The first node installs a route to the last node through the second node.
- The last node installs a route to the first node through the node before it.
- Each intermediate node installs two routes: one to the last node through the next node in the list, and one to the first node through the previous node in the list.

For each entry, the hop count is the number of links from that node to the entry's destination. A node MUST install all entries that this `SRC` gives it, or none of them. If it cannot store every required entry, it reports the installation failure locally and still forwards the valid `SRC` when the Hop limit allows. A node does not install an entry to itself.

Every intermediate node on a static path MUST have the Relay role.

If a static route fails during unicast, the node removes that entry from its routing table and reports the failure to its local application. The entry for the other direction can remain. The node uses an available dynamic route or starts [dynamic route discovery](#63-dynamic-route-discovery). An administrator-enabled node can broadcast an alternative static route. The removed entry must be added again if it is to be used again. See [Next-Hop Failure](#64-next-hop-failure) for how a node detects the failure.

### 6.3 Dynamic Route Discovery

When a node needs a route to a destination and has no valid route, it broadcasts a route request (RREQ). A broadcast is sent to all nodes within radio range. The RREQ asks the network for a route to the destination. It carries the requester's own sequence number and a hop count, which the requester sets to `0`.

Any node can start an RREQ or answer an RREQ requesting a route to itself. Only a relay-enabled node may forward another node's RREQ.

Nodes identify an RREQ using its Source ID and Packet ID. The requester remembers those values before broadcasting. When another node receives an RREQ, it checks whether it has already processed a request with the same Source ID and Packet ID. If it has, the node discards the repeated request without processing or forwarding it. Otherwise, it remembers the two values and processes the request.

To try route discovery again, the requester creates a new `RREQ` with a new Packet ID.

When a node receives an RREQ for the first time, it adds `1` to the RREQ's hop count and applies the dynamic-route selection rules below. If it accepts the route back to the requester, it adds or updates its [routing-table entry](#66-routing-table) with:

- **Destination ID:** The node that created the RREQ.
- **Next Hop ID:** The node that transmitted the RREQ to it.
- **Hop count:** The RREQ's hop count after adding `1`.
- **Destination sequence number:** The requester's sequence number carried in the RREQ.
- **Route type:** Dynamic.

This entry provides a route back to the requester for the reply. The receiving node forwards the request with the updated hop count when forwarding is permitted.

The requested destination sends a route reply (RREP) back to the requester using those routing-table entries. The RREP carries the destination's sequence number and a hop count. The destination sets the hop count to `0` when creating the reply.

An RREP is sent by unicast and uses `HACK`. If a node receives a repeated RREP, it sends `HACK` again but does not process or forward that RREP again.

Each node that receives the RREP adds `1` to its hop count. If the node forwards the RREP, it sends the updated hop count with it.

When a node accepts the route in the RREP, it adds or updates the routing-table entry with:

- **Destination ID:** The destination requested in the RREQ.
- **Next Hop ID:** The node that transmitted the RREP to it.
- **Hop count:** The RREP's hop count after adding `1`.
- **Destination sequence number:** The number carried in the RREP.
- **Route type:** Dynamic.

The requester can then use its routing-table entry to send packets to the destination.

For example, node A needs to send a packet to node C, but A has no route to C. Node B is between them. A can reach B, and B can reach C.

A broadcasts an RREQ asking for a route to C. B receives it from A, adds a route to A to its routing table, and forwards the request. C receives the request from B and adds a route to A through B.

```text
A -> B -> C    Route request from A
A <- B <- C    Route reply from C
```

After the request reaches C, the routing tables contain these entries for reaching A:

| Node | Destination | Next hop | Hops |
|---|---|---|---:|
| B | A | A | 1 |
| C | A | B | 2 |

C uses its route to A to send the reply to B. B receives the reply from C, adds a route to C to its routing table, and forwards the reply to A. A receives the reply from B and adds a route to C through B.

After the reply reaches A, the routing tables contain these entries for reaching C:

| Node | Destination | Next hop | Hops |
|---|---|---|---:|
| B | C | C | 1 |
| A | C | B | 2 |

These tables show only the entries created by this example.

Each node maintains a 4-byte destination sequence number. It increases the number once when creating a new `RREQ` or `RREP`; retransmissions and forwarding keep the original number. It MUST retain the sequence number across restarts and MUST NOT wrap it. Nodes use the number to tell which routing information is newer.

**Link quality.** Dynamic routes are chosen by hop count. Without a quality check, a single `RREQ` that happened to cross a barely usable link would make that link part of a route, because the route through it has fewer hops. Packets on that route would then often be lost.

A node MUST discard an `RREQ` or `RREP` received over a link that is too weak. A link is too weak when the SNR of that packet, or the node's recent average SNR for the transmitting node, is below the network's minimum route SNR. The transmitting node is the packet's Current Sender ID. The recent average gives more weight to the latest packets; the implementation chooses the weighting. A discarded `RREQ` is not processed or forwarded. A discarded `RREP` is not processed or forwarded and receives no `HACK`, so its sender treats the link as failed.

All nodes in a network SHOULD use the same minimum route SNR. The deployment chooses it for its spreading factor. A value 2.5 dB above the lowest SNR at which the radio can receive is a reasonable default; [Assessing the Network](#93-assessing-the-network) lists these limits for the SX127x family. A node that can be reached only through links below the minimum is unreachable rather than unreliable. Network monitoring shows such links.

When choosing between dynamic routes to the same destination, a node:

1. Prefers the route with the highest destination sequence number, which indicates newer routing information.
2. If the destination sequence numbers are equal, prefers the route with the fewest hops.
3. If both are equal, keeps the first accepted route.

### 6.4 Next-Hop Failure

Unicast packets are addressed to one destination. When a node sends a unicast packet that requires a hop acknowledgement, the next hop confirms that it received the packet, either with `HACK` or by forwarding it (see [Implicit Hop Acknowledgement](#533-implicit-hop-acknowledgement)). If the sending node receives no hop acknowledgement after its attempts, it discards the packet. The implementation chooses the number and timing of attempts.

A failed hop is not always a missing neighbour. Sometimes every attempt is lost to a collision. The node keeps its routes through the next hop if both of these are true:

- The node heard the next hop while it was sending the packet.
- The node's last packet to that next hop got through.

Otherwise, the node treats the next hop as unreachable.

If a relay receives a unicast packet for another node and has no route to its destination, it MUST drop the packet without sending `HACK`. It does not buffer the packet or start route discovery for that forwarded packet. The previous node removes its route through the relay after two failures in a row. When that node needs the route again, it can start route discovery.

Broadcast packets do not use hop ACKs.

If the next hop is unreachable and the affected route is dynamic, the node removes it from its routing table. When a route to that destination is needed again and no other valid route is available, the node starts route discovery.

### 6.5 Hop Limit

A hop is one transmission from a node to the next node. The Hop limit controls how many hops a packet can travel. The sender sets the Hop limit when creating a packet. A node checks the Hop limit before forwarding:

- If the Hop limit is greater than `1`, the node reduces it by `1` and forwards the packet.
- If the Hop limit is `1` or `0`, the node does not forward the packet.

The destination can accept a packet with a Hop limit of `1`. A node can also process a broadcast received with a Hop limit of `1`, but it must not forward that broadcast.

If stale routes cause a packet to loop, the Hop limit stops that packet from circulating indefinitely. The stale routes may remain, so later packets may follow the same loop until a route is removed or rediscovered.

The implementation chooses the initial Hop limit. As a guide, a path that passes through all `N` nodes in a network needs `N - 1` hops. For example, a path through four nodes needs a Hop limit of at least `3`.

### 6.6 Routing Table

Each node keeps a routing table with the information it needs to send packets toward their destinations. Each route entry contains:

| Field | Purpose |
|---|---|
| Destination ID | Identifies the destination the route leads to. |
| Next Hop ID | Identifies the neighboring node to send the packet to. |
| Hop count | Records how many hops it takes to reach the destination. |
| Destination sequence number | Identifies how recent the destination's routing information is. |
| Route type | Identifies whether the route is static or dynamic. |

Static and dynamic routes are kept in the same routing table. Static routes do not require a destination sequence number.


## 7. Application Transport and Reliability

### 7.1 Delivery Acknowledgement

The sending application decides whether a unicast application-data packet requires a delivery acknowledgement. If one is requested, the destination sends it to the original sender when it receives the packet. If the sender does not receive the acknowledgement, it can decide whether to send the message again or take another action. A missing acknowledgement does not prove the data was lost; the acknowledgement itself may have been lost.

A hop acknowledgement (`HACK`) confirms receipt by the next hop. A delivery acknowledgement (`ACK`) confirms receipt by the destination.

Broadcast packets do not use delivery acknowledgements.

When the sender retransmits a packet, it sends the same encrypted packet with the same Source ID, Packet ID, encryption counter, and authentication tag. If the destination receives that packet again, it handles the repeated packet as described in [Repeated Packets](#433-repeated-packets).

When a relay receives a repeated `DATA` or `DATAI` packet, it forwards the packet again if it is not already waiting to forward that packet. If it is already handling the packet, it continues that attempt without adding another copy to its queue. For a repeated `DATA` packet, the relay sends `HACK`, because the sender missed its forwarded copy. `DATAI` does not use `HACK`.

For a stream of updates, applications can acknowledge a group of updates instead of requesting a delivery `ACK` for every packet. The application determines the group size and sends the group acknowledgement as application data. A delivery `ACK` confirms only the individual packet it identifies; it does not confirm a group.

If the group acknowledgement does not arrive, the sending application can use `PING` and `PONG` to check communication. The group size and when to perform the check are implementation choices.

### 7.2 Fragmentation

LMCP does not handle fragmentation for now. Application data MUST fit in one packet. If the data is too large, the send operation MUST fail and report the error to the application. See [DATA and DATAI](#561-data-and-datai) for the encrypted-packet limit.

## 8. Application Messaging

Application messaging is optional. It gives applications a common way to ask another node for data and to receive a stream of updates. A node that does not implement it still forwards these packets, because they are ordinary `DATA` and `DATAI` packets.

Application messaging supports two patterns:

- **Request and response:** a node asks a peer for something once, and the peer answers.
- **Subscription:** a node asks a peer to send updates on a topic at a regular interval, until the subscription ends.

All messages travel in the encrypted application data of `DATA` or `DATAI`, using the session between the two nodes. Relays cannot read them. The responding application decides which authenticated peers it serves.

### 8.1 Message Header

When bit 1 of the [Flags](#561-data-and-datai) field is set, the application data starts with this header:

| Field | Data type | Size |
|---|---|---:|
| Kind | `uint8_t` | 1 byte |
| Topic | `uint16_t` | 2 bytes |
| Token | `uint8_t` | 1 byte |
| **Total** | | **4 bytes** |

The message content follows the header. With the header, a packet can carry up to 219 bytes of content.

| Kind | Value | Sent by | Token |
|---|---:|---|---|
| `REQUEST` | `0x01` | Requester | Chosen by the requester |
| `RESPONSE` | `0x02` | Responder | Copied from the `REQUEST`, `SUBSCRIBE`, or `UNSUBSCRIBE` being answered |
| `SUBSCRIBE` | `0x03` | Subscriber | Chosen by the subscriber |
| `PUBLISH` | `0x04` | Publisher | Publish sequence number |
| `UNSUBSCRIBE` | `0x05` | Subscriber | Chosen by the subscriber |

A node MUST discard a message with any other Kind value, or one too short for its header and the fixed fields of its kind.

### 8.2 Topics

A topic names what a message is about, for example a battery reading or telemetry. Applications refer to topics by name. On the air, the Topic field carries a 16-bit number calculated from the name, so the name is never sent:

1. Take the topic name as UTF-8 bytes and change each ASCII capital letter (`A` to `Z`) to its lowercase letter. Names are therefore case-insensitive: `Telemetry` and `telemetry` are the same topic. Other bytes are unchanged.
2. Calculate the 32-bit FNV-1a hash of those bytes: start with `0x811C9DC5`; for each byte, XOR the byte into the hash, then multiply by `0x01000193` modulo 2<sup>32</sup>.
3. The Topic value is the upper 16 bits XOR the lower 16 bits of the hash.

For example, the name `telemetry` has the FNV-1a hash `0xC0D0AF80`, so its Topic value is `0xC0D0 XOR 0xAF80 = 0x6F50`.

Two different names can produce the same Topic value. A node MUST refuse to offer two different topic names with the same Topic value, and report the conflict locally.

### 8.3 Requests and Responses

A `REQUEST` asks the destination for data on a topic. Its content is defined by the application and may be empty.

The responder answers with a `RESPONSE` that carries the same Topic and Token. The content of every `RESPONSE` starts with a status:

| Field | Data type | Size |
|---|---|---:|
| Status | `uint8_t` | 1 byte |
| Content | `uint8_t[]` | Remaining body |

| Status | Value | Meaning |
|---|---:|---|
| OK | `0x00` | The request succeeded. The content follows. |
| Unknown topic | `0x01` | The responder does not offer this topic. |
| Busy | `0x02` | The responder cannot accept the request now, for example because its subscription table is full. |
| Refused | `0x03` | The responder's application refused the request. |
| Invalid | `0x04` | The request was malformed. |

A requester matches a `RESPONSE` to its request by the responder's Node ID, Topic, and Token. It keeps a Token in use for only one outstanding request to a peer at a time.

If no response arrives within the requester's wait, the requester may send a new `REQUEST` with a new Token. The responder may therefore receive the same request more than once. Applications should make requests safe to repeat; a request that must not run twice needs its own check in the application.

### 8.4 Subscriptions

A `SUBSCRIBE` asks the destination to publish updates on a topic. Its content is:

| Field | Data type | Size |
|---|---|---:|
| Interval | `uint32_t` | 4 bytes |
| Lease | `uint32_t` | 4 bytes |

Interval is the requested time between updates, in milliseconds. Lease is how long the subscription lasts without renewal, in milliseconds. Both MUST be greater than `0`.

The publisher answers with a `RESPONSE`. With status OK, its content after the status repeats the two fields with the values the publisher grants. The publisher MAY lengthen the interval to its own minimum and shorten the lease to its own maximum. The subscriber uses the granted values. Each deployment configures its default and maximum lease.

A node holds at most one subscription for each subscriber and topic. A `SUBSCRIBE` for an existing subscription renews it: it replaces the interval and lease and starts the lease again.

While the subscription lasts, the publisher sends a `PUBLISH` on the topic about once per granted interval. The Token of each `PUBLISH` is the publish sequence number for that subscription. It starts at `0` when the subscription is created, increases by one for each `PUBLISH`, and wraps from `255` to `0`. The subscriber can count gaps in the sequence to measure lost updates. A sequence number of `0` that does not follow `255` means the publisher created the subscription again, for example after the lease expired while the two nodes could not reach each other; the subscriber starts counting again and does not count it as a gap.

A subscription ends when:

- The subscriber sends `UNSUBSCRIBE` for the topic. The publisher removes the subscription and answers with a `RESPONSE` with status OK, even if no subscription existed.
- The lease expires without renewal. The subscriber SHOULD renew after half of the granted lease, so that one lost renewal does not end the subscription.
- The publisher cannot reach the subscriber after its `DATA` attempts fail. See [Next-Hop Failure](#64-next-hop-failure).

A subscriber that receives a `PUBLISH` for a topic it is not subscribed to, for example after it restarted, SHOULD send `UNSUBSCRIBE` for that topic.

### 8.5 Transport

`REQUEST`, `RESPONSE`, `SUBSCRIBE`, and `UNSUBSCRIBE` SHOULD use `DATA`, so that next-hop failures are detected.

`PUBLISH` SHOULD use `DATAI` to save airtime. To detect broken routes, the publisher SHOULD send every Nth `PUBLISH` of a subscription as `DATA`. The implementation chooses N.

Application messages do not request delivery acknowledgements. A `RESPONSE` confirms that a request arrived, and a renewal shows the subscriber is still listening.

## 9. Network Monitoring

Network monitoring lets an operator assess the whole mesh: the quality of each radio link, the routes in use, end-to-end delivery and latency, and how the network recovers from failures. Each node measures what it observes itself and reports it to a monitoring node. The monitoring node combines the reports into a view of the network.

Network monitoring is optional. A node that supports it MUST follow this section.

### 9.1 Measurements

A node keeps the following measurements from the time it starts. Counters are unsigned 32-bit values that only increase and wrap from 2<sup>32</sup> − 1 to `0`. A monitor calculates the change between two reports modulo 2<sup>32</sup>, so a lost report loses no information: the next report covers the gap.

**Neighbours.** A neighbour is a node whose packets this node receives directly. For each received packet that passes the radio's CRC check and has a valid common header with this node's Network ID, the node records the packet's RSSI and SNR, as measured by the radio, under the packet's Current Sender ID. This includes packets whose Next Hop ID is another node, which the node then discards. Monitoring therefore also measures links that no route currently uses. A node does not record its own packets.

For each neighbour, the node keeps:

| Measurement | Meaning |
|---|---|
| Packets heard | Packets recorded from this neighbour. |
| RSSI total | Sum of the recorded RSSI values, in dBm. |
| SNR total | Sum of the recorded SNR values, in units of 0.25 dB. |
| Lowest SNR | The lowest SNR recorded since the node's previous report, in units of 0.25 dB. |
| Last heard | When a packet from this neighbour was last recorded. |
| Hop sends | Unicast packets sent to this neighbour as next hop that require a hop acknowledgement. Each packet counts once, however many attempts it takes. |
| Hop transmissions | All transmissions of those packets, including retransmissions. |
| Hop failures | Those packets for which no hop acknowledgement arrived after all attempts. See [Next-Hop Failure](#64-next-hop-failure). |

A hop acknowledgement is a `HACK` or an [implicit hop acknowledgement](#533-implicit-hop-acknowledgement). Averages are calculated by the monitor from the totals. For example, the average SNR between two reports is the change in SNR total divided by the change in packets heard.

A node keeps a fixed number of neighbours, chosen by the implementation. When the table is full, the neighbour heard least recently is replaced.

**Node counters.**

| Counter | Meaning |
|---|---|
| Packets sent | Every transmission, including retransmissions and forwarded packets. |
| Packets received | Packets recorded as described above. |
| Packets forwarded | Packets this node forwarded for other nodes. |
| Security drops | Received packets discarded by the [security checks](#34-checking-received-packets). |
| Other drops | Packets discarded for other reasons, such as a full queue, a relay with no route, or a route request or reply over a weak link (see [Dynamic Route Discovery](#63-dynamic-route-discovery)). |
| Route discoveries | Route discoveries this node started. |
| Discovery failures | Route discoveries that ended without a route. |
| Airtime | Total transmission time, in milliseconds. |
| Channel busy | Times the node found the channel busy before sending. See [Transmission Timing](#35-transmission-timing). |

### 9.2 Health Reports

A node publishes its measurements as a subscription on the reserved topic `lmcp.health`, which has the Topic value `0x1558`. A monitoring node subscribes to it using [Subscriptions](#84-subscriptions). The default interval is 10 seconds. A node MAY lengthen the interval to its own minimum.

A node MUST serve `lmcp.health` only to subscribers whose verified identity record has the [Administrator](#22-roles) role. It refuses other subscribers with status Refused. Reports reveal the network's layout and activity.

Each `PUBLISH` on `lmcp.health` carries one report. All fields use big-endian byte order:

| Field | Data type | Size |
|---|---|---:|
| Version | `uint8_t` | 1 byte |
| Uptime | `uint32_t` | 4 bytes |
| Node counters | `uint32_t[9]` | 36 bytes |
| Route count | `uint8_t` | 1 byte |
| Routes | Route entry × Route count | 5 bytes each |
| Neighbour count | `uint8_t` | 1 byte |
| Neighbours | Neighbour entry × Neighbour count | 29 bytes each |

Version is `1`. Uptime is the time since the node started, in seconds. A monitor that receives a lower Uptime than before knows that the node restarted and its counters started again from `0`. The node counters appear in the order of the table in [Measurements](#91-measurements).

A route entry is the Destination ID (`uint16_t`), Next Hop ID (`uint16_t`), and Hop count (`uint8_t`) of one entry in the node's [routing table](#66-routing-table).

A neighbour entry contains:

| Field | Data type | Size |
|---|---|---:|
| Node ID | `uint16_t` | 2 bytes |
| Packets heard | `uint32_t` | 4 bytes |
| RSSI total | `int32_t` | 4 bytes |
| SNR total | `int32_t` | 4 bytes |
| Lowest SNR | `int8_t` | 1 byte |
| Seconds since last heard | `uint16_t` | 2 bytes |
| Hop sends | `uint32_t` | 4 bytes |
| Hop transmissions | `uint32_t` | 4 bytes |
| Hop failures | `uint32_t` | 4 bytes |

RSSI total and SNR total wrap like the counters. Lowest SNR is `-128` when no packet was recorded since the previous report. Seconds since last heard stops at `65535`.

A report MUST fit in one `PUBLISH`. With the 4-byte message header, the report can be up to 219 bytes. If all routes and neighbours do not fit, the node includes as many routes as fit, then the neighbours heard most recently, as many as fit in the remaining space. It sets Route count and Neighbour count to the entries included. The fixed fields use 43 bytes.

### 9.3 Assessing the Network

This section is informative. It describes how a monitoring node can combine reports into an assessment. Thresholds and presentation are decisions for the monitoring application.

The monitoring node uses its own measurements directly and receives the others' reports through the mesh. Because reports cross the network being measured, every value has an age. A report that does not arrive is itself a finding: a node whose report is more than two intervals late is late, and a node that cannot be reached is unreachable.

**Links.** A neighbour entry describes one direction of a link: node A receiving from node B. The monitor joins the entries from both nodes into one link. For each direction it can calculate:

- **SNR margin:** the average SNR minus the lowest SNR at which the radio can still receive at the network's spreading factor. For the SX127x family, these limits are −7.5 dB at SF7, −10 dB at SF8, −12.5 dB at SF9, −15 dB at SF10, −17.5 dB at SF11, and −20 dB at SF12. Margin is more informative than RSSI, because LoRa can receive packets below the noise floor.
- **Expected transmissions (ETX):** hop transmissions divided by successful hop sends (hop sends minus hop failures). A value of `1.0` means every packet was acknowledged at the first attempt.
- **Averages:** average RSSI and SNR over recent intervals and over the whole monitoring session, with the lowest SNR showing short fades that an average hides.

A link that is good in one direction and poor in the other is asymmetric. Routes need both directions, because hop acknowledgements travel back.

**Paths.** Following each node's next hop toward a destination rebuilds the route in use. The two directions of a path can differ. For each path, the monitor can show the weakest link, the sum of the links' ETX, the end-to-end loss of the health subscription (from gaps in its publish sequence numbers), and the latency measured with [PING](#551-ping). Latency well above the hop count times one packet's time on air suggests retransmissions or a busy channel.

**Network.** Across all reports, the monitor can show:

- **Reachability:** whether every node's report is arriving.
- **Redundancy:** nodes whose loss would split the network, and whether a link exists that could replace each one. Links heard but not used by any route show the alternatives.
- **Stability:** route discoveries, discovery failures, and hop failures over recent minutes, and how long the network took to restore a path after a failure.
- **Channel load:** the total airtime of all nodes as a share of elapsed time, and how often nodes found the channel busy.
- **Network-wide averages:** average RSSI, SNR, and SNR margin across all active links, weighted by packets heard.

A monitor can summarize these as one state with its reasons, for example: healthy when every node is reachable and no link on an active path is poor; degraded when a path link is poor, loss is high, or a node has no alternative link; and critical when a node is unreachable or a path is broken.

### 9.4 Security Considerations

Reports travel in protected `DATA` and `DATAI` packets between the reporting node and the monitoring node, so relays cannot read or change them.

The neighbour measurements rely on the Current Sender ID, which relays rewrite at every hop and which is therefore not protected. A device within radio range can send packets with a false Current Sender ID and distort another node's link measurements. It cannot read or forge protected data this way. Monitoring results are therefore advisory: they describe how the network is performing, not which node sent which packet. A device within radio range could disrupt the network by jamming in any case.
