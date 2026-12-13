#pragma once

#include "Messages.h"
#include "PacketProcessor.h"

namespace LMCP {

enum class RouteType : std::uint8_t { Dynamic, Static };
enum class RouteFailure : std::uint8_t { None, Dynamic, Static };

struct RouteEntry {
    std::uint16_t destinationId;
    std::uint16_t nextHopId;
    std::uint8_t hopCount;
    std::uint32_t destinationSequenceNumber;
    RouteType type;
    bool valid;
};

// Caller-owned, fixed-size storage. Static routes take priority over dynamic
// routes to the same destination. See architecture.md §6.1 and §6.6.
class RoutingTable {
public:
    RoutingTable(RouteEntry* entries, std::size_t capacity);
    void clear();
    const RouteEntry* select(std::uint16_t destinationId) const;
    const RouteEntry* find(std::uint16_t destinationId, RouteType type) const;
    // A newer sequence number wins; with equal numbers, fewer hops wins.
    // A full table leaves the existing routes unchanged. See §6.3.
    bool acceptDynamic(std::uint16_t destinationId, std::uint16_t nextHopId,
                       std::uint8_t hopCount, std::uint32_t sequenceNumber);
    bool installStatic(std::uint16_t destinationId, std::uint16_t nextHopId,
                       std::uint8_t hopCount);
    bool canInstallStatic(std::uint16_t destinationId) const;
    // An intermediate node receives both directions from one SRC. See §6.2.
    bool canInstallStaticPair(std::uint16_t firstDestination,
                              std::uint16_t lastDestination) const;
    bool installStaticPair(std::uint16_t firstDestination, std::uint16_t firstNextHop,
                           std::uint8_t firstHopCount, std::uint16_t lastDestination,
                           std::uint16_t lastNextHop, std::uint8_t lastHopCount);
    // Remove only the failed route; another route to the same destination remains.
    bool remove(std::uint16_t destinationId, RouteType type);
    // Call after the selected next hop has exhausted its HACK attempts. A
    // static failure must also be reported to the local application. See §6.4.
    RouteFailure failSelected(std::uint16_t destinationId, std::uint16_t failedNextHopId);

private:
    RouteEntry* entries_;
    std::size_t capacity_;
    RouteEntry* findMutable(std::uint16_t destinationId, RouteType type);
    RouteEntry* freeEntry();
};

// The caller loads these records before constructing StaticRouteState and
// stores each accepted value across reboot. See architecture.md §5.4.1.
struct StaticCounterRecord {
    std::uint16_t administratorId;
    std::uint16_t sourceId;
    std::uint16_t destinationId;
    std::uint32_t counter;
    bool valid;
};

using SaveStaticCounter = bool (*)(void* context, std::uint16_t administratorId,
                                  std::uint16_t sourceId, std::uint16_t destinationId,
                                  std::uint32_t counter);

enum class StaticCounterResult : std::uint8_t { New, Old, Full, StorageFailed };

class StaticRouteState {
public:
    StaticRouteState(StaticCounterRecord* records, std::size_t capacity,
                     std::uint32_t ownCounter, SaveStaticCounter save, void* context);
    // The caller saves its own broadcast counter with source/destination set to 0.
    bool advanceOwn(std::uint16_t administratorId, std::uint32_t& counter);
    StaticCounterResult accept(std::uint16_t administratorId, std::uint16_t sourceId,
                               std::uint16_t destinationId, std::uint32_t counter);
    std::uint32_t ownCounter() const;
private:
    StaticCounterRecord* records_;
    std::size_t capacity_;
    std::uint32_t ownCounter_;
    SaveStaticCounter save_;
    void* context_;
};

// The signature covers the immutable header fields and SRC body except its
// signature, in the order specified by architecture.md §5.4.1.
bool signSrcPacket(std::uint8_t* packet, std::size_t size,
                   const std::uint8_t (&privateKey)[SIGNING_PRIVATE_KEY_SIZE]);
bool verifySrcPacket(const std::uint8_t* packet, std::size_t size,
                     std::uint16_t networkId, const std::uint8_t* rootPublicKey,
                     IdentityStore& identities, Src& body);

// The application persists the value after a successful advance and supplies
// that value after reboot. Never wraps. See architecture.md §6.3.
class DestinationSequence {
public:
    explicit DestinationSequence(std::uint32_t retained);
    bool advance(std::uint32_t& value);
    std::uint32_t value() const;
private:
    std::uint32_t value_;
};

// Output from handling one already validated, first-seen routing message.
enum class RouteMessageAction : std::uint8_t { Dropped, Accepted, Forward, Reply };

// Build a new request when there is no usable route. The caller persists the
// advanced sequence number before transmitting. See architecture.md §6.3.
bool makeRouteRequest(std::uint16_t ownId, std::uint16_t networkId,
                      std::uint16_t destinationId, std::uint8_t hopLimit,
                      DestinationSequence& sequence, PacketIdAllocator& ids,
                      std::uint32_t now, std::uint8_t* output,
                      std::size_t capacity, std::size_t& outputSize);

// Process an RREQ after duplicate checks. The output is an RREP at the
// destination or a forwarded RREQ at a relay. See architecture.md §6.3.
RouteMessageAction handleRouteRequest(const PacketHeader& received, const Rreq& body,
                                      std::uint16_t ownId, bool relayEnabled,
                                      RoutingTable& routes, DestinationSequence& sequence,
                                      PacketIdAllocator& ids, std::uint32_t now,
                                      std::uint8_t replyHopLimit, std::uint8_t* output,
                                      std::size_t capacity, std::size_t& outputSize);

// Process an RREP after duplicate checks. The receiving node learns a route
// to the reply's Source ID. A relay forwards toward its Destination ID.
RouteMessageAction handleRouteReply(const PacketHeader& received, const Rrep& body,
                                    std::uint16_t ownId, RoutingTable& routes,
                                    std::uint8_t* output, std::size_t capacity,
                                    std::size_t& outputSize);

// Apply §6.5 to an already accepted transit packet. The caller must have a
// route and must have passed all receive checks before calling this.
bool forwardUnicast(const std::uint8_t* received, std::size_t packetSize,
                    const PacketHeader& header, std::uint16_t ownId, bool relayEnabled,
                    const RoutingTable& routes, std::uint8_t* output,
                    std::size_t capacity);

} // namespace LMCP
