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
- 4. Security
  - Offline root authority and trusted root public key
  - Automatic node provisioning
  - Root-signed node identity record
  - Node admission
  - Administrator public-key directory
  - Public-record request, response, verification, and caching
  - Manual administrator recovery
  - Pairwise node encryption
    - ECDH shared secret
    - HKDF AES keys
    - AES payload encryption
    - Nonces and replay protection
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

