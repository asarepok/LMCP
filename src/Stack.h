#pragma once

#include "LMCP.h"
#include "Messaging.h"
#include "Monitoring.h"

// Table sizes. A build can override any of them, for example with
// -DLMCP_MAX_ROUTES=16. Each value costs RAM on every node.
#ifndef LMCP_MAX_ROUTES
#define LMCP_MAX_ROUTES 8
#endif
#ifndef LMCP_MAX_DUPLICATES
#define LMCP_MAX_DUPLICATES 32
#endif
// Peers this node can hold a session with at the same time.
#ifndef LMCP_MAX_SESSIONS
#define LMCP_MAX_SESSIONS 6
#endif
#ifndef LMCP_MAX_IDENTITIES
#define LMCP_MAX_IDENTITIES 16
#endif
#ifndef LMCP_MAX_STATIC_COUNTERS
#define LMCP_MAX_STATIC_COUNTERS 4
#endif
#ifndef LMCP_MAX_NAMES
#define LMCP_MAX_NAMES 16
#endif
#ifndef LMCP_MAX_TOPICS
#define LMCP_MAX_TOPICS 8
#endif
#ifndef LMCP_MAX_REQUESTS
#define LMCP_MAX_REQUESTS 4
#endif
#ifndef LMCP_MAX_SUBSCRIBERS
#define LMCP_MAX_SUBSCRIBERS 4
#endif
// A monitoring node holds one health subscription for each other node (§9.2).
#ifndef LMCP_MAX_SUBSCRIPTIONS
#define LMCP_MAX_SUBSCRIPTIONS 6
#endif
// Neighbours measured for network monitoring (§9.1).
#ifndef LMCP_MAX_NEIGHBOURS
#define LMCP_MAX_NEIGHBOURS 6
#endif
// Packets waiting to be transmitted.
#ifndef LMCP_MAX_QUEUED
#define LMCP_MAX_QUEUED 8
#endif
// Application operations waiting for a route and a session.
#ifndef LMCP_MAX_WAITING
#define LMCP_MAX_WAITING 6
#endif

namespace LMCP {

// What a board provides to Stack: time, randomness, storage and the radio.
// Stack calls these only from begin(), poll(), receive() and its send calls.
class Platform {
public:
    virtual ~Platform() {}
    // Milliseconds since start. May wrap.
    virtual std::uint32_t now() = 0;
    // Cryptographically secure random bytes. Return false on failure.
    virtual bool randomBytes(std::uint8_t* buffer, std::size_t size) = 0;
    // Persistent storage by short key (at most 15 characters). load() returns
    // false when the key is missing or does not fit; size is the stored size.
    // save() returns true only once the value will survive a restart.
    virtual bool load(const char* key, std::uint8_t* buffer, std::size_t capacity,
                      std::size_t& size) = 0;
    virtual bool save(const char* key, const std::uint8_t* data, std::size_t size) = 0;
    // Sends one packet. Return false if the radio did not accept it.
    virtual bool transmit(const std::uint8_t* packet, std::size_t size) = 0;
    // True while the radio is transmitting, receiving, or detects activity. See §3.5.
    virtual bool channelBusy() { return false; }
    // Milliseconds one packet of this size occupies the channel.
    virtual std::uint32_t timeOnAir(std::size_t size) = 0;
};

// Storage keys written by provisioning and read by Stack::begin().
namespace storage {
constexpr const char* SIGNING_KEY = "key";       // 64-byte Ed25519 private key
constexpr const char* IDENTITY = "rec";          // signed identity record, 103 bytes
constexpr const char* ROOT_KEY = "root";         // 32-byte root public key
constexpr const char* SEQUENCE = "seq";          // uint32 destination sequence, starts at 0
// uint16 Packet ID position, starts at 0. With it a restarted node sends at
// once; without it the node waits for the duplicate retention time. See §3.1.
constexpr const char* PACKET_POSITION = "pid";
constexpr const char* NAMES = "names";           // node names, see Stack::loadNames
constexpr const char* DEFAULT_LEASE = "lease";   // optional uint32, milliseconds
constexpr const char* KNOWN = "known";           // newest known identity versions
constexpr const char* STATIC = "static";         // accepted static-route counters
} // namespace storage

constexpr std::int16_t ANY_ROUTE_SNR = INT16_MIN;

// Times are milliseconds. Zero means "derive from the radio's time on air".
struct StackSettings {
    std::uint8_t hopLimit;
    // Random wait before forwarding a broadcast, up to this many ms. See §3.5.
    std::uint32_t forwardDelay;
    // Wait for a hop acknowledgement, and how many times to send.
    std::uint32_t hopWait;
    std::uint8_t hopAttempts;
    // Wait for a route reply, and how many route requests to send.
    std::uint32_t routeWait;
    std::uint8_t routeAttempts;
    // Route requests and replies over a weaker link are discarded, in units of
    // 0.25 dB SNR. Use about 2.5 dB above the radio's limit for the spreading
    // factor: -20 (-5 dB) at SF7, -30 at SF8, -40 at SF9, -50 at SF10, -60 at
    // SF11, -70 at SF12. ANY_ROUTE_SNR turns the check off. See §6.3.
    std::int16_t minimumRouteSnr;
    // Wait for each authentication step, and how many attempts to make.
    std::uint32_t authenticationWait;
    std::uint8_t authenticationAttempts;
    std::uint32_t sessionLifetime;
    // A session still in use is renewed this long before it expires, by the
    // node that started it. Zero uses a tenth of the lifetime. See §4.3.1.
    std::uint32_t sessionRenewal;
    // After a renewal, packets the peer sent under the replaced session are
    // still accepted for this long. Zero uses one packet's longest delivery
    // time across the mesh. Must be shorter than sessionRenewal. See §4.3.1.
    std::uint32_t sessionGrace;
    // Wait for a delivery ACK or a PONG before reporting no answer.
    std::uint32_t confirmWait;
    // Times a confirmed send goes out within confirmWait. A lost ACK is
    // answered again when the same packet is repeated. See §7.1.
    std::uint8_t confirmAttempts;
    // How long duplicate records are kept; also the Packet ID reuse wait. A
    // node with a saved Packet ID position does not wait after a restart. See §3.1.
    std::uint32_t duplicateRetention;
    MessengerSettings messaging;
    // Measure links and serve lmcp.health to administrator nodes (§9).
    bool monitoring;
};

StackSettings defaultStackSettings();

enum class BeginResult : std::uint8_t {
    Ok, NotProvisioned, InvalidCredentials, StorageFailed, InvalidSettings, AlreadyStarted
};

enum class StackEventType : std::uint8_t {
    Data,         // peer, data, size: application data without a messaging header
    Connected,    // peer: a route and a session are ready
    SendFailed,   // peer, error: queued work for peer was dropped
    Message,      // message: a request, subscription or update event (§8)
    Delivery,     // peer, result (and error): the outcome of sendConfirmed()
    Pong          // peer, result, roundTrip (and error): the outcome of ping()
};

// The outcome of sendConfirmed() or ping(). NoAnswer does not prove the data
// was lost: the answer itself may have been lost. See §7.1.
enum class CheckResult : std::uint8_t { Ok, NoAnswer, Failed };

struct StackEvent {
    StackEventType type;
    std::uint16_t peer;
    const std::uint8_t* data;
    std::size_t size;
    SendError error;
    const MessageEvent* message;
    CheckResult result;
    std::uint32_t roundTrip;  // ms, for Pong
};

using StackEvents = void (*)(void* context, const StackEvent& event);

class Stack;

namespace detail {
// Everything that needs the provisioned identity to construct. Stack builds it
// in place during begin(), so no heap is used.
struct StackCore {
    IdentityRecord record;
    std::uint8_t signingKey[SIGNING_PRIVATE_KEY_SIZE];
    std::uint8_t rootKey[SIGNING_PUBLIC_KEY_SIZE];
    RouteEntry routes[LMCP_MAX_ROUTES];
    DuplicateRecord duplicates[LMCP_MAX_DUPLICATES];
    KnownIdentity known[LMCP_MAX_IDENTITIES];
    StaticCounterRecord staticCounters[LMCP_MAX_STATIC_COUNTERS];
    StaticCounterRecord savedCounters[LMCP_MAX_STATIC_COUNTERS];
    std::uint8_t windows[LMCP_MAX_SESSIONS][8];
    std::uint8_t previousWindows[LMCP_MAX_SESSIONS][8];
    alignas(Session) unsigned char sessionStorage[LMCP_MAX_SESSIONS][sizeof(Session)];
    OfferedTopic topics[LMCP_MAX_TOPICS];
    OutstandingRequest requests[LMCP_MAX_REQUESTS];
    PublisherSubscription published[LMCP_MAX_SUBSCRIBERS];
    SubscriberSubscription subscribed[LMCP_MAX_SUBSCRIPTIONS];
    RandomSource random;
    IdentityStore identities;
    AuthenticationAttempt authentication;
    StaticRouteState staticRoutes;
    Node node;
    Messenger messenger;
    NeighbourStats neighbours[LMCP_MAX_NEIGHBOURS];
    Monitor monitor;

    StackCore(Stack& owner, const IdentityRecord& identity,
              const std::uint8_t (&privateKey)[SIGNING_PRIVATE_KEY_SIZE],
              const std::uint8_t (&root)[SIGNING_PUBLIC_KEY_SIZE],
              const KnownIdentity* knownEntries, std::size_t knownCount,
              const StaticCounterRecord* counters,
              std::uint32_t sequence, const StackSettings& settings);
    ~StackCore();
    Session* sessions();
};
} // namespace detail

// A complete LMCP node: owns every table, finds routes, authenticates,
// retries, and runs application messaging. The caller supplies a Platform,
// passes each received packet to receive(), and calls poll() often.
class Stack {
public:
    explicit Stack(Platform& platform, const StackSettings& settings = defaultStackSettings());
    ~Stack();
    Stack(const Stack&) = delete;
    Stack& operator=(const Stack&) = delete;

    // Loads the provisioned credentials and stored state. See storage keys.
    BeginResult begin();
    // Before begin(): see StackSettings::minimumRouteSnr. False once started.
    bool setMinimumRouteSnr(std::int16_t quarterDb);
    bool started() const;
    std::uint16_t nodeId() const;
    std::uint16_t networkId() const;

    void onEvent(StackEvents events, void* context);

    // Node names from provisioning, compared without case. 0 when unknown.
    std::uint16_t idOf(const char* name) const;
    const char* nameOf(std::uint16_t id) const;
    // The known names, for listing: index runs from 0 to nameCount() - 1.
    std::size_t nameCount() const;
    const char* nameAt(std::size_t index, std::uint16_t& id) const;

    // Bench tests in one room. See Node::ignore.
    bool ignore(std::uint16_t id);
    void stopIgnoring();

    // Sends application data. Finds a route and authenticates first when
    // needed. reliable uses DATA with hop acknowledgements; otherwise DATAI.
    bool send(std::uint16_t peer, const std::uint8_t* data, std::size_t size, bool reliable = true);
    // Like send(), and the destination confirms receipt with a delivery ACK
    // (§7.1). Reports exactly one Delivery event. One at a time: returns false
    // while another confirmed send is waiting.
    bool sendConfirmed(std::uint16_t peer, const std::uint8_t* data, std::size_t size,
                       bool reliable = true);
    // Checks that peer answers (PING and PONG, §5.5). Reports exactly one Pong
    // event. One at a time: returns false while another ping is waiting.
    bool ping(std::uint16_t peer);

    // Application messaging (§8). Topic names must stay valid while in use.
    bool offer(const char* topic, RequestHandler onRequest, PublishHandler onPublish,
               void* context);
    bool request(std::uint16_t peer, const char* topic,
                 const std::uint8_t* content = nullptr, std::size_t size = 0);
    // lease 0 uses the network default lease.
    bool subscribe(std::uint16_t peer, const char* topic, std::uint32_t interval,
                   std::uint32_t lease = 0);
    bool unsubscribe(std::uint16_t peer, const char* topic);

    // Broadcasts a root-signed identity record (MODI, §5.4.2), for example new
    // roles from the provisioning tool. Any node may send one. Returns false
    // if the record is invalid, not newer than the one known, or the queue is full.
    bool broadcastIdentity(const std::uint8_t* record, std::size_t size);

    // A packet from the radio. Call from the main loop, not an interrupt.
    // rssi is in dBm and snr in units of 0.25 dB, as measured by the radio.
    // A radio that cannot measure them passes 0, which every link passes.
    void receive(const std::uint8_t* packet, std::size_t size,
                 std::int16_t rssi = 0, std::int8_t snr = 0);

    // This node's own health report (§9.2), for example for a monitoring
    // application on its USB port. Starts a new lowest-SNR period.
    bool healthReport(std::uint8_t* buffer, std::size_t capacity, std::size_t& size);
    const Monitor* monitor() const;
    // Sends due packets and runs retries and timers. Call every few ms.
    void poll();

    // For tests and diagnostics.
    bool isConnected(std::uint16_t peer);
    std::size_t queuedPackets() const;
    Node* node();

private:
    friend struct detail::StackCore;
    enum class Operation : std::uint8_t {
        Send, SendUnreliable, SendConfirmed, SendConfirmedUnreliable, Ping, Request, Subscribe, Unsubscribe
    };
    struct Waiting {
        Operation operation;
        std::uint16_t peer;
        const char* topic;
        std::uint32_t interval;
        std::uint32_t lease;
        std::uint8_t content[MAX_APPLICATION_DATA_SIZE];
        std::size_t size;
        bool active;
    };
    enum class LinkState : std::uint8_t { Idle, Discovering, Authenticating };
    struct Link {
        std::uint16_t peer;
        LinkState state;
        std::uint8_t attempts;
        std::uint8_t authenticationAttempts;  // kept while the route is found again
        std::uint32_t deadline;
        // Replacing a session that still works: it stays in use meanwhile.
        bool renewing;
        bool active;
    };
    // A confirmed send or a ping waiting for its answer.
    struct Check {
        std::uint16_t peer;
        std::uint32_t sentAt;
        std::uint32_t deadline;
        bool sent;
        bool active;
    };
    // When this node last exchanged data with a peer, to renew sessions in use.
    struct Activity {
        std::uint16_t peer;
        std::uint32_t last;
        std::uint32_t renewedFor;  // expiry time of the session already renewed
        bool active;
        std::uint8_t unanswered;   // exchanges in a row that got no answer
    };
    struct Queued {
        OutgoingPacket packet;
        std::uint32_t notBefore;
        bool active;
    };
    struct Name {
        std::uint16_t id;
        char text[17];
    };

    Platform& platform_;
    StackSettings settings_;
    detail::StackCore* core_;
    alignas(detail::StackCore) unsigned char coreStorage_[sizeof(detail::StackCore)];
    StackEvents events_;
    void* eventContext_;
    Name names_[LMCP_MAX_NAMES];
    std::size_t nameCount_;
    Waiting waiting_[LMCP_MAX_WAITING];
    Link links_[LMCP_MAX_SESSIONS];
    Check delivery_;
    Check ping_;
    // The confirmed packet as sent, to repeat it unchanged, and repeats so far.
    OutgoingPacket deliveryPacket_;
    std::uint8_t deliveryRepeats_;
    Activity activity_[LMCP_MAX_SESSIONS];
    Queued queue_[LMCP_MAX_QUEUED];
    // The authentication in progress, at most one at a time.
    std::uint16_t authenticatingPeer_;
    std::uint8_t authenticationAttempt_;
    std::uint32_t authenticationDeadline_;
    bool sentAutho_;
    // The packet waiting for a hop acknowledgement, at most one at a time.
    bool awaitingHop_;
    std::uint8_t hopAttempt_;
    std::uint32_t hopDeadline_;
    std::uint32_t hopWaitFor_;
    std::uint16_t hopNextHop_;
    bool hopHeard_;  // the next hop was heard while this packet was sent
    // Next hops whose last packet got no hop acknowledgement. See §6.4.
    std::uint16_t failedHops_[LMCP_MAX_NEIGHBOURS];
    std::uint32_t channelRetryAt_;
    std::uint8_t transmitFailures_;  // in a row, by the radio

    static bool randomThunk(void* context, std::uint8_t* buffer, std::size_t size);
    static bool publishHealth(void* context, std::uint16_t subscriber, std::uint8_t* update,
                              std::size_t capacity, std::size_t& size);
    static bool administratorOnly(void* context, std::uint16_t subscriber);
    bool transmit(const OutgoingPacket& packet);
    bool lastHopFailed(std::uint16_t nextHop) const;
    void setHopFailed(std::uint16_t nextHop, bool failed);
    static bool saveSequence(void* context, std::uint32_t value);
    static bool savePacketPosition(void* context, std::uint16_t resumeAt);
    static bool saveIdentity(void* context, const IdentityRecord& record);
    static bool saveKnown(void* context, const KnownIdentity& identity);
    static bool saveStaticCounter(void* context, std::uint16_t administrator, std::uint16_t source,
                                  std::uint16_t destination, std::uint32_t counter);
    static bool messengerTransmit(void* context, const OutgoingPacket& packet);
    static void messengerEvent(void* context, const MessageEvent& event);

    void loadNames();
    void emit(StackEventType type, std::uint16_t peer, const std::uint8_t* data = nullptr,
              std::size_t size = 0, SendError error = SendError::None);
    bool enqueue(const OutgoingPacket& packet, std::uint32_t delay);
    bool queuedForward(const std::uint8_t* packet, std::size_t size) const;
    // An AUTHA to peer is still waiting in the queue.
    bool queuedAuthentication(std::uint16_t peer) const;
    bool ready(std::uint16_t peer);
    bool wait(Operation operation, std::uint16_t peer, const char* topic,
              const std::uint8_t* content, std::size_t size,
              std::uint32_t interval, std::uint32_t lease);
    bool queueOrPerform(Operation operation, std::uint16_t peer, const char* topic,
                        const std::uint8_t* content, std::size_t size,
                        std::uint32_t interval, std::uint32_t lease);
    bool perform(const Waiting& waiting);
    Link* link(std::uint16_t peer, bool create);
    void fail(std::uint16_t peer, SendError error);
    void connected(std::uint16_t peer);
    void runLinks(std::uint32_t now);
    void runChecks(std::uint32_t now);
    void runSessions(std::uint32_t now);
    void finish(Check& check, StackEventType type, CheckResult result, SendError error,
                std::uint32_t now);
    Check* checkFor(Operation operation);
    void noteActivity(std::uint16_t peer, std::uint32_t now);
    // Authenticates again with peer, keeping a working session until the new
    // one is confirmed, or finds a route and a session if there is none.
    void reconnect(std::uint16_t peer, bool unanswered = false);
    void runHopWait(std::uint32_t now);
    bool missedAnswer(std::uint16_t peer, std::uint32_t now);
    void answered(std::uint16_t peer);
    std::uint32_t hopWait();
    void runQueue(std::uint32_t now);
    bool sendNow(const OutgoingPacket& packet, std::uint32_t now);
    std::uint32_t randomBelow(std::uint32_t limit);
};

} // namespace LMCP
