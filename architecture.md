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
  - [3.2 Byte Order](#32-byte-order)
  - [3.3 Packet Size](#33-packet-size)
  - [3.4 Checking Received Packets](#34-checking-received-packets)
- [4. Security](#4-security)
  - [4.1 Root Authority and Node Identity](#41-root-authority-and-node-identity)
    - [4.1.1 Identity Record](#411-identity-record)
    - [4.1.2 Role Updates](#412-role-updates)
  - [4.2 Peer Authentication](#42-peer-authentication)
  - [4.3 Private Messages](#43-private-messages)
    - [4.3.1 Session Keys](#431-session-keys)
    - [4.3.2 Encrypting Packets](#432-encrypting-packets)
    - [4.3.3 Repeated Packets](#433-repeated-packets)
  - Security rules by message
- 5. Message Definitions
  - Message-type numeric assignments
  - Control-plane message formats
  - Data-plane message formats
  - Unknown-message handling
- 6. Routing and Forwarding
  - Routing-table format
  - Static routes
  - Dynamic route discovery using RREQ/RREP
  - Reverse routes, forward routes, selection, and expiry
  - Unicast forwarding
  - Broadcast forwarding
  - Hop-limit handling
  - Duplicate suppression
  - Dead-next-hop recovery
- 7. Application Transport and Reliability
  - Application-data envelope
  - Per-hop ACKs and retransmissions
  - End-to-end delivery behavior
  - Duplicate application-message handling
  - Fragmentation policy
- 8. Network Management and Persistence
  - Authorized administrator commands
  - Route and configuration management
  - Node status, monitoring, and administrator UART interface
  - Configuration versioning
  - State retained across reboot
- 9. Error Handling and Conformance
  - Invalid and malformed packets
  - Authentication, decryption, and replay failures
  - Full tables, queues, and caches
  - Timeouts and rate limits
  - Required tests

## 1. Introduction

### 1.1 Purpose

The LoRa Mesh Communication Protocol (LMCP) is a secure, multi-hop mesh communication protocol.

The protocol defines how nodes identify themselves, establish secure node-to-node communication, discover and use routes, forward packets, and transport application data.

### 1.2 Scope

This document defines how nodes in one LoRa mesh communicate with each other.

It covers sending and receiving LoRa messages, identifying and authenticating nodes, encrypting messages, finding routes, forwarding messages, recovering from failed routes, and managing the network.

It delivers a message payload to the application running on a node. The application decides what that payload means.

### 1.3 Design Principles

1. **Simplicity:** The protocol MUST remain practical to build, test, and debug on an MCU.
2. **Resource awareness:** The protocol MUST respect the memory, processing, packet-size, and airtime limits of constrained embedded hardware and LoRa radios.
3. **Security:** Nodes MUST be identifiable, and confidential node-to-node payloads MUST be unreadable by relays and other non-endpoint nodes.
4. **Resilience:** Routing, forwarding, and node-to-node application traffic MUST operate independently of administrator availability.
5. **Extensibility:** Route-table capacity and maximum hop count are implementation-configurable.

## 2. Network Architecture

### 2.1 Nodes

Every radio participant in the mesh is a **node**.

A node has a unique protocol address and participates in the network according to its authorized roles and local configuration.

### 2.2 Roles

Roles identify what a node is authorized or configured to do.

- **Relay:** Forwards packets for other nodes.
- **Administrator:** Performs authorized network-management operations, including node admission and configuration, and connects the mesh to external systems, for example through UART.
- **Endpoint:** Carries sensors, controllers, or other application capabilities. An endpoint-enabled node may generate data, such as telemetry, or receive application commands, such as a flight-control command for a drone.

A node may hold more than one role.

### 2.3 Control Plane and Data Plane

The protocol has two logical planes. They share the same LoRa radio, common packet format, and forwarding implementation.

#### 2.3.1 Control Plane

The control plane carries protocol-operation and management messages, including:

- Node admission and authentication.
- Public identity-record discovery.
- Route discovery and route replies.
- Acknowledgements.
- Authorized configuration and management.
- Network monitoring and status reporting.

All nodes process the control messages required for their participation in the mesh.

#### 2.3.2 Data Plane

The data plane carries application payloads between nodes.

For confidential node-to-node data, the source encrypts the application payload for the destination. Intermediate relays forward the packet using its routing information but cannot decrypt the payload.

## 3. Common Packet Format

### 3.1 Common Header

Every LMCP packet starts with a 13-byte header. The fields appear in the order shown below.

| Field | Data type | Size | Purpose |
|---|---|---:|---|
| Version | `uint8_t` | 1 byte | Identifies the LMCP version. |
| Message type | `uint8_t` | 1 byte | Identifies the kind of message. |
| Network ID | `uint16_t` | 2 bytes | Identifies the mesh network. Keeps nearby LMCP meshes separate. |
| Source ID | `uint16_t` | 2 bytes | Identifies the node that created the packet. |
| Destination ID | `uint16_t` | 2 bytes | Identifies the intended recipient or broadcast. |
| Current Sender ID | `uint16_t` | 2 bytes | Identifies the node that transmitted the current hop. |
| Hop limit | `uint8_t` | 1 byte | Limits how many more hops the packet may take. Up to 255 hops. |
| Packet ID | `uint16_t` | 2 bytes | Identifies the packet for duplicate detection. |
| **Total** | | **13 bytes** | |

The Source ID and Packet ID together identify a packet for duplicate detection. How long nodes remember packet IDs and how IDs are reused after wraparound remain to be defined.

### 3.2 Byte Order

Fields larger than one byte use big-endian byte order: the most significant byte is sent first. Implementations must write and read each field explicitly rather than transmit a raw C or C++ structure.

### 3.3 Packet Size

LMCP assumes the LoRa radio can transmit and receive packets of at least 255 bytes. In a 255-byte packet, the 13-byte LMCP header leaves 242 bytes for the message contents and any security information.

### 3.4 Checking Received Packets

When a node receives a packet, it checks it in this order:

1. **Size:** Check that the packet contains the complete header and enough data for its message type.
2. **Version and network:** Check that the LMCP version is supported and the Network ID matches the node's network.
3. **Message type:** Check that the message type is recognized.
4. **Security:** Perform the security checks required for the message. These checks will be defined in the Security section.
5. **Duplicate:** Check whether a packet with the same Source ID and Packet ID has already been processed. Duplicate handling will be defined in the Routing and Forwarding and Application Transport and Reliability sections.
6. **Processing:** Process or forward the packet according to its message type and destination.

A node discards an invalid packet without sending an error over LoRa. The implementation must provide an option to record or display the error locally.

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

When a node's roles change, the root signs an updated identity record. The updated record is broadcast to the network. Each receiving node checks the root's signature and remembers the newest valid record version it has received for the affected node. It rejects records with older versions.

**Security limitation:** A node that misses an update may continue to accept the previous roles. If a removed administrator role is used by an attacker, a node that missed the update may accept unauthorized management commands. LMCP accepts this risk for now; the broadcast does not guarantee that every node receives the update.

### 4.2 Peer Authentication

When two nodes begin communicating and have no active session, they verify each other's identity before establishing one:

1. Each node provides its identity record to the other.
2. Each node verifies the root's signature in the record it receives.
3. Each node sends a fresh challenge to the other.
4. Each node creates a temporary key pair for the session. It signs its temporary public key, the challenge it receives, the Network ID, and both node IDs with its private signing key, then sends the public key and signature to its peer.
5. Each node checks the received signature using the public signing key in the other node's identity record.

The challenge response proves that the other node holds the private signing key matching its record. Administrator-enabled nodes follow the same process as other nodes. When an operation requires a particular role, a node checks the roles in its peer's verified identity record before accepting it.

A challenge is a `uint8_t[16]` containing 16 random bytes. Each node generates a new challenge for every authentication attempt, so an old response cannot be reused to pass a later challenge.

After successful authentication, the nodes establish a session. A session expires; its lifetime is an implementation decision. Once it expires, the nodes authenticate again before establishing a new session.

### 4.3 Private Messages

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

Each node keeps only the current session. When the session ends, it deletes the temporary private key and the AES session keys.

Relay-enabled nodes use the visible routing information to forward the packet. They cannot read the encrypted payload.

#### 4.3.2 Encrypting Packets

Private messages use AES-128-CCM with the following sizes:

| Item | Data type | Size |
|---|---|---:|
| AES session key | `uint8_t[16]` | 16 bytes |
| Encryption nonce | `uint8_t[12]` | 12 bytes |
| Authentication tag | `uint8_t[12]` | 12 bytes |
| Encryption counter | `uint32_t` | 4 bytes |

The AES session keys stay on the nodes. Each encrypted packet carries an encryption counter and an authentication tag. The receiver checks the tag to detect changes to the packet.

For each packet, the sender and receiver construct the 12-byte encryption nonce using the 8-byte session value followed by the packet's 4-byte encryption counter. The full nonce is not carried in the packet.

AES-CCM uses the authentication tag to check the Version, Message type, Network ID, Source ID, Destination ID, and Packet ID fields for changes. Current Sender ID and Hop limit are not included in this check because relays change them when forwarding the packet.

Each sender increases its encryption counter for every newly encrypted packet. A counter must never wrap while using the same key; the nodes must establish a new session before it would wrap.

The 13-byte LMCP header, 4-byte encryption counter, and 12-byte authentication tag use 29 bytes of a packet. In a 255-byte packet, 226 bytes remain for the encrypted payload and any other message-specific fields.

#### 4.3.3 Repeated Packets

To detect repeated packets, the receiving node remembers a range of counters it has accepted for the session. It rejects a counter it has already accepted or one that is too old to be within that range. A packet within the range may be accepted out of order. The implementation chooses the range size. The receiving node records a counter as accepted only after AES-CCM successfully verifies the packet's authentication tag.



