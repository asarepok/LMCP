#pragma once

#include "LMCP.h"

// Optional application messaging: requests, responses, and subscriptions
// carried in DATA and DATAI application data. See architecture.md §8.
namespace LMCP {

constexpr std::size_t MESSAGE_HEADER_SIZE = 4;
constexpr std::size_t MAX_MESSAGE_CONTENT_SIZE = MAX_APPLICATION_DATA_SIZE - MESSAGE_HEADER_SIZE;
// A RESPONSE starts with its status byte.
constexpr std::size_t MAX_REPLY_CONTENT_SIZE = MAX_MESSAGE_CONTENT_SIZE - 1;
constexpr std::size_t SUBSCRIBE_TERMS_SIZE = 8;

enum class MessageKind : std::uint8_t {
    Request = 0x01, Response = 0x02, Subscribe = 0x03, Publish = 0x04, Unsubscribe = 0x05
};

enum class ResponseStatus : std::uint8_t {
    Ok = 0x00, UnknownTopic = 0x01, Busy = 0x02, Refused = 0x03, Invalid = 0x04
};

// The 16-bit Topic value for a name: the 32-bit FNV-1a hash of its bytes,
// upper half XOR lower half. See §8.2. The name must not be null.
std::uint16_t topicId(const char* name);

// One message inside the application data. content points into the buffer it
// was read from and remains valid only while that buffer does.
struct AppMessage {
    MessageKind kind;
    std::uint16_t topic;
    std::uint8_t token;
    const std::uint8_t* content;
    std::size_t size;
};

// Writes the header and content. Fails without writing if they do not fit.
bool writeAppMessage(const AppMessage& message, std::uint8_t* buffer, std::size_t capacity,
                     std::size_t& size);
// Rejects unknown kinds and messages too short for their fixed fields. See §8.1.
bool readAppMessage(const std::uint8_t* data, std::size_t size, AppMessage& message);

// Interval and lease in milliseconds, for SUBSCRIBE and its OK RESPONSE. See §8.4.
struct SubscribeTerms {
    std::uint32_t interval;
    std::uint32_t lease;
};
bool writeSubscribeTerms(const SubscribeTerms& terms, std::uint8_t* buffer, std::size_t size);
bool readSubscribeTerms(const std::uint8_t* buffer, std::size_t size, SubscribeTerms& terms);

// Sends one packet produced by the messenger. The caller transmits it and,
// for DATA, calls Node::rememberSent as for its own packets.
using Transmit = bool (*)(void* context, const OutgoingPacket& packet);

// Fills reply (up to replyCapacity bytes) and returns the status to send.
// Content is sent only with ResponseStatus::Ok.
using RequestHandler = ResponseStatus (*)(void* context, std::uint16_t peer,
                                          const std::uint8_t* request, std::size_t requestSize,
                                          std::uint8_t* reply, std::size_t replyCapacity,
                                          std::size_t& replySize);
// Fills one update for a subscriber. Return false to send nothing this interval.
using PublishHandler = bool (*)(void* context, std::uint16_t subscriber,
                                std::uint8_t* update, std::size_t capacity, std::size_t& size);

// Decides whether a peer may subscribe; a refused peer gets status Refused.
using SubscriberCheck = bool (*)(void* context, std::uint16_t subscriber);

struct OfferedTopic {
    const char* name;
    std::uint16_t id;
    RequestHandler onRequest;
    PublishHandler onPublish;
    void* context;
    SubscriberCheck maySubscribe;  // nullptr: any authenticated peer
};

struct OutstandingRequest {
    std::uint16_t peer;
    std::uint16_t topic;
    std::uint8_t token;
    std::uint32_t deadline;
    bool active;
};

// A subscription this node publishes to.
struct PublisherSubscription {
    std::uint16_t subscriber;
    std::uint16_t topic;
    std::uint32_t interval;
    std::uint32_t leaseEnd;
    std::uint32_t nextPublish;
    std::uint32_t published;
    std::uint8_t sequence;
    bool active;
};

// A subscription this node receives.
struct SubscriberSubscription {
    std::uint16_t peer;
    std::uint16_t topic;
    std::uint32_t requestedInterval;
    std::uint32_t requestedLease;
    std::uint32_t interval;
    std::uint32_t lease;
    std::uint32_t leaseEnd;
    std::uint32_t renewAt;
    std::uint32_t responseDeadline;
    std::uint32_t received;
    std::uint32_t lost;
    // When the last update or granted renewal arrived, and the earliest time
    // for another early renewal while updates stay away.
    std::uint32_t lastHeard;
    std::uint32_t nextEarlyRenewal;
    // The renewal awaiting its answer was sent early, because updates stopped.
    bool earlyRenewal;
    std::uint8_t pendingToken;
    std::uint8_t lastSequence;
    bool awaitingResponse;
    // A renewal got no answer: the session may be broken. See §4.3.1.
    bool missedRenewal;
    bool started;
    bool hasSequence;
    bool active;
};

// Times are in milliseconds.
struct MessengerSettings {
    // How long to wait for a RESPONSE before reporting a timeout.
    std::uint32_t responseWait;
    // Lease used when subscribe() is given 0. See §8.4.
    std::uint32_t defaultLease;
    // Limits this node applies as a publisher.
    std::uint32_t maximumLease;
    std::uint32_t minimumInterval;
    // Every Nth PUBLISH of a subscription is sent as DATA; the rest as DATAI. See §8.5.
    std::uint8_t publishDataEvery;
    // A subscriber that gets no update for this many granted intervals renews
    // at once: the publisher may have ended the subscription after a failed
    // DATA (§8.4). While updates stay away it renews again after the same
    // time, or twice responseWait if longer. 0 turns it off.
    std::uint8_t renewAfterQuietIntervals;
};

MessengerSettings defaultMessengerSettings();

enum class MessageEventType : std::uint8_t {
    Response,             // status, content
    RequestTimedOut,
    SubscriptionStarted,  // interval and lease as granted
    SubscriptionRefused,  // status
    SubscriptionTimedOut, // no answer to the first SUBSCRIBE
    SubscriptionEnded,    // the lease ran out without a renewal answer
    Update                // sequence, content, lost
};

struct MessageEvent {
    MessageEventType type;
    std::uint16_t peer;
    std::uint16_t topic;
    std::uint8_t token;
    ResponseStatus status;
    const std::uint8_t* content;
    std::size_t size;
    std::uint8_t sequence;
    std::uint32_t lost;
    std::uint32_t interval;
    std::uint32_t lease;
};

using MessageEvents = void (*)(void* context, const MessageEvent& event);

// Requests, responses, and subscriptions for one Node. All tables belong to
// the caller. Sending needs an active session with the peer. See §8.
class Messenger {
public:
    Messenger(Node& node, Transmit transmit, void* transmitContext,
              MessageEvents events, void* eventContext,
              OfferedTopic* topics, std::size_t topicCapacity,
              OutstandingRequest* requests, std::size_t requestCapacity,
              PublisherSubscription* published, std::size_t publishedCapacity,
              SubscriberSubscription* subscribed, std::size_t subscribedCapacity,
              const MessengerSettings& settings);
    Messenger(const Messenger&) = delete;
    Messenger& operator=(const Messenger&) = delete;

    // Offers a topic to peers. Refuses a full table, a name already offered,
    // or a different name with the same Topic value. See §8.2.
    bool offer(const char* name, RequestHandler onRequest, PublishHandler onPublish,
               void* context, SubscriberCheck maySubscribe = nullptr);

    bool request(std::uint16_t peer, const char* topic, const std::uint8_t* content,
                 std::size_t size, std::uint32_t now);
    // lease 0 uses the default lease. A second call for the same peer and topic
    // replaces the requested terms.
    bool subscribe(std::uint16_t peer, const char* topic, std::uint32_t interval,
                   std::uint32_t lease, std::uint32_t now);
    bool unsubscribe(std::uint16_t peer, const char* topic, std::uint32_t now);

    // Call for each ReceiveOutcome with deliverData and messaging set.
    void receive(std::uint16_t from, const std::uint8_t* data, std::size_t size,
                 std::uint32_t now);
    // Call regularly: sends due updates and renewals, and ends timed-out
    // requests and expired subscriptions.
    void poll(std::uint32_t now);
    // Call when the subscriber cannot be reached after DATA attempts fail. See §8.4.
    void dropSubscriber(std::uint16_t peer);
    // Renews this node's subscriptions with peer at the next poll, for example
    // after a new session replaced a broken one.
    void renewNow(std::uint16_t peer, std::uint32_t now);

    // Why the last send failed.
    SendError lastSendError() const;

private:
    Node& node_;
    Transmit transmit_;
    void* transmitContext_;
    MessageEvents events_;
    void* eventContext_;
    OfferedTopic* topics_;
    std::size_t topicCapacity_;
    OutstandingRequest* requests_;
    std::size_t requestCapacity_;
    PublisherSubscription* published_;
    std::size_t publishedCapacity_;
    SubscriberSubscription* subscribed_;
    std::size_t subscribedCapacity_;
    MessengerSettings settings_;
    std::uint8_t nextToken_;
    SendError lastSendError_;

    bool send(std::uint16_t peer, MessageKind kind, std::uint16_t topic, std::uint8_t token,
              const std::uint8_t* content, std::size_t size, bool hopAcks, std::uint32_t now);
    bool respond(std::uint16_t peer, std::uint16_t topic, std::uint8_t token,
                 ResponseStatus status, const std::uint8_t* content, std::size_t size,
                 std::uint32_t now);
    bool allocateToken(std::uint16_t peer, std::uint8_t& token);
    const OfferedTopic* findTopic(std::uint16_t id) const;
    SubscriberSubscription* findSubscribed(std::uint16_t peer, std::uint16_t topic);
    PublisherSubscription* findPublished(std::uint16_t subscriber, std::uint16_t topic);
    void report(MessageEventType type, std::uint16_t peer, std::uint16_t topic);
    void handleSubscribe(std::uint16_t from, const AppMessage& message, std::uint32_t now);
    void handleResponse(std::uint16_t from, const AppMessage& message, std::uint32_t now);
    void handlePublish(std::uint16_t from, const AppMessage& message, std::uint32_t now);
    bool sendSubscribe(SubscriberSubscription& entry, std::uint32_t now);
};

} // namespace LMCP
