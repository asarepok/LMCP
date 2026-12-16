#include "LMCP.h"
#include "Messaging.h"
#include "internal/monocypher/monocypher-ed25519.h"
#include "unity.h"

#include <cstring>

// Requests, responses, and subscriptions between two authenticated nodes.
// See architecture.md §8.
namespace {

bool randomBytes(void* context, std::uint8_t* output, std::size_t size) {
    auto& next = *static_cast<std::uint8_t*>(context);
    for (std::size_t i = 0; i < size; ++i) output[i] = next++;
    return true;
}

bool saveSequence(void*, std::uint32_t) { return true; }

struct Recorded {
    LMCP::MessageEvent event;
    std::uint8_t content[LMCP::MAX_MESSAGE_CONTENT_SIZE];
};

struct Events {
    Recorded list[32];
    std::size_t count = 0;
    const Recorded* last(LMCP::MessageEventType type) const {
        for (std::size_t i = count; i > 0; --i)
            if (list[i - 1].event.type == type) return &list[i - 1];
        return nullptr;
    }
    std::size_t number(LMCP::MessageEventType type) const {
        std::size_t n = 0;
        for (std::size_t i = 0; i < count; ++i) n += list[i].event.type == type;
        return n;
    }
};

void record(void* context, const LMCP::MessageEvent& event) {
    auto& events = *static_cast<Events*>(context);
    if (events.count == 32) return;
    Recorded& entry = events.list[events.count++];
    entry.event = event;
    if (event.size != 0) std::memcpy(entry.content, event.content, event.size);
    entry.event.content = entry.content;
}

struct Network;

struct Endpoint {
    Network* network;
    unsigned index;
};

struct Queued {
    unsigned from;
    LMCP::OutgoingPacket packet;
};

// Two nodes in direct range, A (1) and B (2), each with a messenger.
struct Network {
    std::uint8_t rootPrivate[64]{}, rootPublic[32]{};
    std::uint8_t keys[2][64]{};
    LMCP::IdentityRecord records[2]{};
    std::uint8_t randomByte[2] = {1, 91};
    LMCP::RandomSource aRandom{randomBytes, &randomByte[0]}, bRandom{randomBytes, &randomByte[1]};
    LMCP::KnownIdentity known[2][2]{};
    LMCP::IdentityStore aStore{known[0], 2}, bStore{known[1], 2};
    LMCP::AuthenticationAttempt aAuth{records[0], keys[0], rootPublic, aRandom, aStore};
    LMCP::AuthenticationAttempt bAuth{records[1], keys[1], rootPublic, bRandom, bStore};
    std::uint8_t windows[2][4]{};
    LMCP::Session aSession{windows[0], 4}, bSession{windows[1], 4};
    LMCP::RouteEntry routes[2][2]{};
    LMCP::DuplicateRecord seen[2][32]{};
    LMCP::Node a{1, 0x1234, 2, routes[0], 2, seen[0], 32, 1000, 0,
                 saveSequence, nullptr, &aSession, 1, nullptr, nullptr, &aAuth,
                 &aStore, rootPublic, &records[0]};
    LMCP::Node b{2, 0x1234, 2, routes[1], 2, seen[1], 32, 1000, 0,
                 saveSequence, nullptr, &bSession, 1, nullptr, nullptr, &bAuth,
                 &bStore, rootPublic, &records[1]};
    LMCP::Node* nodes[2] = {&a, &b};

    Endpoint endpoints[2] = {{this, 0}, {this, 1}};
    Events events[2];
    LMCP::OfferedTopic topics[2][3]{};
    LMCP::OutstandingRequest requests[2][2]{};
    LMCP::PublisherSubscription published[2][1]{};
    LMCP::SubscriberSubscription subscribed[2][2]{};
    LMCP::Messenger* messengers[2] = {nullptr, nullptr};

    Queued queue[16];
    std::size_t queued = 0;
    // The next N application-data packets from a node are lost on the air.
    unsigned dropData[2] = {0, 0};
    unsigned dataSent[2] = {0, 0};
    unsigned dataiSent[2] = {0, 0};
    LMCP::OutgoingPacket lastSent[2]{};

    Network() {
        std::uint8_t rootSeed[32]{}, seeds[2][32]{};
        rootSeed[0] = 1; seeds[0][0] = 2; seeds[1][0] = 3;
        crypto_ed25519_key_pair(rootPrivate, rootPublic, rootSeed);
        for (unsigned i = 0; i < 2; ++i) {
            std::uint8_t publicKey[32]{};
            crypto_ed25519_key_pair(keys[i], publicKey, seeds[i]);
            records[i].networkId = 0x1234;
            records[i].nodeId = static_cast<std::uint16_t>(i + 1);
            records[i].roles = LMCP::ROLE_ENDPOINT;
            records[i].recordVersion = 1;
            std::memcpy(records[i].publicSigningKey, publicKey, 32);
            std::uint8_t bytes[LMCP::IDENTITY_RECORD_SIZE]{};
            LMCP::writeIdentityRecord(records[i], bytes, sizeof(bytes));
            crypto_ed25519_sign(records[i].rootSignature, rootPrivate, bytes,
                                LMCP::IDENTITY_RECORD_SIZE - LMCP::ROOT_SIGNATURE_SIZE);
        }
        a.routes().acceptDynamic(2, 2, 1, 1);
        b.routes().acceptDynamic(1, 1, 1, 1);
        a.start(0, 0);
        b.start(0, 0);
    }

    void push(unsigned from, const LMCP::OutgoingPacket& packet) {
        TEST_ASSERT_TRUE(queued < 16);
        queue[queued++] = {from, packet};
    }

    // Delivers queued packets, including replies they cause, until none are left.
    void pump(std::uint32_t now) {
        while (queued != 0) {
            const Queued item = queue[0];
            for (std::size_t i = 1; i < queued; ++i) queue[i - 1] = queue[i];
            --queued;
            LMCP::PacketHeader header{};
            TEST_ASSERT_TRUE(LMCP::readHeader(item.packet.bytes, item.packet.size, header));
            const bool data = header.messageType == static_cast<std::uint8_t>(LMCP::MessageType::DATA) ||
                header.messageType == static_cast<std::uint8_t>(LMCP::MessageType::DATAI);
            if (data && dropData[item.from] != 0) {
                --dropData[item.from];
                continue;
            }
            const unsigned to = 1 - item.from;
            LMCP::OutgoingPacket output[2]{};
            std::uint8_t plain[LMCP::MAX_ENCRYPTED_BODY_SIZE]{};
            const auto outcome = nodes[to]->receive(item.packet.bytes, item.packet.size, now,
                                                    false, output, plain, sizeof(plain));
            for (unsigned i = 0; i < outcome.outgoingCount; ++i) push(to, output[i]);
            if (outcome.deliverData && outcome.messaging && messengers[to] != nullptr)
                messengers[to]->receive(outcome.dataSource, plain + 1, outcome.dataSize, now);
        }
    }

    void authenticate() {
        LMCP::OutgoingPacket start{};
        TEST_ASSERT_TRUE(a.beginAuthentication(2, 0, start));
        push(0, start);
        pump(1);
        TEST_ASSERT_TRUE(aSession.isActive());
        TEST_ASSERT_TRUE(bSession.isActive());
    }
};

bool transmit(void* context, const LMCP::OutgoingPacket& packet) {
    auto& endpoint = *static_cast<Endpoint*>(context);
    Network& network = *endpoint.network;
    LMCP::PacketHeader header{};
    LMCP::readHeader(packet.bytes, packet.size, header);
    if (header.messageType == static_cast<std::uint8_t>(LMCP::MessageType::DATA))
        ++network.dataSent[endpoint.index];
    else
        ++network.dataiSent[endpoint.index];
    network.nodes[endpoint.index]->rememberSent(packet);
    network.lastSent[endpoint.index] = packet;
    network.push(endpoint.index, packet);
    return true;
}

LMCP::ResponseStatus battery(void*, std::uint16_t, const std::uint8_t*, std::size_t,
                             std::uint8_t* reply, std::size_t capacity, std::size_t& size) {
    if (capacity < 2) return LMCP::ResponseStatus::Refused;
    reply[0] = 0x0f;
    reply[1] = 0xa0;
    size = 2;
    return LMCP::ResponseStatus::Ok;
}

LMCP::ResponseStatus refuse(void*, std::uint16_t, const std::uint8_t*, std::size_t,
                            std::uint8_t* reply, std::size_t, std::size_t& size) {
    reply[0] = 0xee;
    size = 1;
    return LMCP::ResponseStatus::Refused;
}

bool telemetry(void* context, std::uint16_t, std::uint8_t* update, std::size_t capacity,
               std::size_t& size) {
    auto& count = *static_cast<std::uint8_t*>(context);
    if (capacity < 1) return false;
    update[0] = count++;
    size = 1;
    return true;
}

LMCP::MessengerSettings settings() {
    LMCP::MessengerSettings s = LMCP::defaultMessengerSettings();
    s.responseWait = 500;
    s.defaultLease = 4000;
    s.maximumLease = 3000;
    s.minimumInterval = 1000;
    s.publishDataEvery = 3;
    return s;
}

struct Messengers {
    LMCP::Messenger a, b;
    explicit Messengers(Network& n, const LMCP::MessengerSettings& s = settings())
        : a(n.a, transmit, &n.endpoints[0], record, &n.events[0], n.topics[0], 3,
            n.requests[0], 2, n.published[0], 1, n.subscribed[0], 2, s),
          b(n.b, transmit, &n.endpoints[1], record, &n.events[1], n.topics[1], 3,
            n.requests[1], 2, n.published[1], 1, n.subscribed[1], 2, s) {
        n.messengers[0] = &a;
        n.messengers[1] = &b;
    }
};

void test_request_gets_response_and_status() {
    Network n;
    n.authenticate();
    Messengers m(n);
    TEST_ASSERT_TRUE(m.b.offer("battery", battery, nullptr, nullptr));
    TEST_ASSERT_TRUE(m.b.offer("secret", refuse, nullptr, nullptr));
    // Names are case-insensitive (§8.2): this is the same topic, so it is refused.
    TEST_ASSERT_FALSE(m.b.offer("BATTERY", battery, nullptr, nullptr));

    // A different spelling of the name reaches the same topic.
    TEST_ASSERT_TRUE(m.a.request(2, "Battery", nullptr, 0, 10));
    n.pump(11);
    const Recorded* answer = n.events[0].last(LMCP::MessageEventType::Response);
    TEST_ASSERT_NOT_NULL(answer);
    TEST_ASSERT_TRUE(answer->event.status == LMCP::ResponseStatus::Ok);
    TEST_ASSERT_EQUAL_UINT16(2, answer->event.peer);
    TEST_ASSERT_EQUAL_HEX16(LMCP::topicId("battery"), answer->event.topic);
    TEST_ASSERT_EQUAL_UINT(2, answer->event.size);
    TEST_ASSERT_EQUAL_HEX8(0x0f, answer->content[0]);
    TEST_ASSERT_EQUAL_HEX8(0xa0, answer->content[1]);

    TEST_ASSERT_TRUE(m.a.request(2, "altitude", nullptr, 0, 20));
    n.pump(21);
    answer = n.events[0].last(LMCP::MessageEventType::Response);
    TEST_ASSERT_TRUE(answer->event.status == LMCP::ResponseStatus::UnknownTopic);
    TEST_ASSERT_EQUAL_UINT(0, answer->event.size);

    // A refused request carries no content, even if the handler wrote some.
    TEST_ASSERT_TRUE(m.a.request(2, "secret", nullptr, 0, 30));
    n.pump(31);
    answer = n.events[0].last(LMCP::MessageEventType::Response);
    TEST_ASSERT_TRUE(answer->event.status == LMCP::ResponseStatus::Refused);
    TEST_ASSERT_EQUAL_UINT(0, answer->event.size);
    TEST_ASSERT_EQUAL_UINT(3, n.events[0].number(LMCP::MessageEventType::Response));
    // Requests and responses use DATA. See §8.5.
    TEST_ASSERT_EQUAL_UINT(0, n.dataiSent[0] + n.dataiSent[1]);
}

void test_lost_response_times_out_and_late_answer_is_ignored() {
    Network n;
    n.authenticate();
    Messengers m(n);
    TEST_ASSERT_TRUE(m.b.offer("battery", battery, nullptr, nullptr));
    TEST_ASSERT_TRUE(m.a.request(2, "battery", nullptr, 0, 10));
    n.dropData[1] = 1;
    n.pump(11);
    m.a.poll(509);
    TEST_ASSERT_EQUAL_UINT(0, n.events[0].count);
    m.a.poll(510);
    TEST_ASSERT_EQUAL_UINT(1, n.events[0].number(LMCP::MessageEventType::RequestTimedOut));
    // The lost response arrives after the timeout and is not reported.
    n.push(1, n.lastSent[1]);
    n.pump(520);
    TEST_ASSERT_EQUAL_UINT(0, n.events[0].number(LMCP::MessageEventType::Response));
    // Both request slots are free again.
    TEST_ASSERT_TRUE(m.a.request(2, "battery", nullptr, 0, 600));
    TEST_ASSERT_TRUE(m.a.request(2, "battery", nullptr, 0, 600));
    TEST_ASSERT_FALSE(m.a.request(2, "battery", nullptr, 0, 600));
    TEST_ASSERT_TRUE(m.a.lastSendError() == LMCP::SendError::Busy);
    n.pump(601);
    TEST_ASSERT_EQUAL_UINT(2, n.events[0].number(LMCP::MessageEventType::Response));
}

void test_subscription_publishes_renews_and_unsubscribes() {
    Network n;
    n.authenticate();
    Messengers m(n);
    std::uint8_t counter = 100;
    TEST_ASSERT_TRUE(m.b.offer("telemetry", nullptr, telemetry, &counter));

    // A asks for 500 ms and the default 4000 ms lease; B grants its limits.
    TEST_ASSERT_TRUE(m.a.subscribe(2, "telemetry", 500, 0, 0));
    n.pump(0);
    const Recorded* started = n.events[0].last(LMCP::MessageEventType::SubscriptionStarted);
    TEST_ASSERT_NOT_NULL(started);
    TEST_ASSERT_EQUAL_UINT32(1000, started->event.interval);
    TEST_ASSERT_EQUAL_UINT32(3000, started->event.lease);

    for (std::uint32_t t = 100; t <= 6000; t += 100) {
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    // One update per second; A renewed every 1.5 s, so the 3 s lease never ran out.
    TEST_ASSERT_EQUAL_UINT(6, n.events[0].number(LMCP::MessageEventType::Update));
    const Recorded* update = n.events[0].last(LMCP::MessageEventType::Update);
    TEST_ASSERT_EQUAL_UINT8(5, update->event.sequence);
    TEST_ASSERT_EQUAL_UINT32(0, update->event.lost);
    TEST_ASSERT_EQUAL_HEX8(105, update->content[0]);
    TEST_ASSERT_EQUAL_UINT(0, n.events[0].number(LMCP::MessageEventType::SubscriptionEnded));
    // Every third publish is DATA; the rest are DATAI. See §8.5.
    TEST_ASSERT_EQUAL_UINT(4, n.dataiSent[1]);

    TEST_ASSERT_TRUE(m.a.unsubscribe(2, "telemetry", 6050));
    n.pump(6050);
    TEST_ASSERT_FALSE(n.published[1][0].active);
    const std::size_t before = n.events[0].count;
    for (std::uint32_t t = 6100; t <= 9000; t += 100) {
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    TEST_ASSERT_EQUAL_UINT(before, n.events[0].count);
}

struct Restricted {
    std::uint8_t count = 0;
    bool allowed = true;
};

bool restrictedPublish(void* context, std::uint16_t, std::uint8_t* update, std::size_t capacity,
                       std::size_t& size) {
    auto& topic = *static_cast<Restricted*>(context);
    if (capacity < 1) return false;
    update[0] = topic.count++;
    size = 1;
    return true;
}

bool restrictedCheck(void* context, std::uint16_t) {
    return static_cast<Restricted*>(context)->allowed;
}

// A subscriber that loses the permission a topic needs gets no more updates,
// even though its lease has not ended.
void test_subscriber_that_loses_permission_gets_no_more_updates() {
    Network n;
    n.authenticate();
    Messengers m(n);
    Restricted topic;
    TEST_ASSERT_TRUE(m.b.offer("health", nullptr, restrictedPublish, &topic, restrictedCheck));
    TEST_ASSERT_TRUE(m.a.subscribe(2, "health", 500, 0, 0));
    n.pump(0);
    for (std::uint32_t t = 100; t <= 2000; t += 100) {
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    const std::size_t updates = n.events[0].number(LMCP::MessageEventType::Update);
    TEST_ASSERT_TRUE(updates > 0);
    topic.allowed = false;
    for (std::uint32_t t = 2100; t <= 3500; t += 100) {
        m.b.poll(t);
        n.pump(t);
    }
    TEST_ASSERT_EQUAL_UINT(updates, n.events[0].number(LMCP::MessageEventType::Update));
    TEST_ASSERT_FALSE(n.published[1][0].active);
}

// An update delayed by retries can arrive after the next one. It was counted
// as lost when the next one arrived, and is not a jump of about 255.
void test_late_update_is_not_counted_as_lost() {
    Network n;
    n.authenticate();
    Messengers m(n);
    std::uint8_t counter = 0;
    TEST_ASSERT_TRUE(m.b.offer("telemetry", nullptr, telemetry, &counter));
    TEST_ASSERT_TRUE(m.a.subscribe(2, "telemetry", 1000, 0, 0));
    n.pump(0);
    TEST_ASSERT_NOT_NULL(n.events[0].last(LMCP::MessageEventType::SubscriptionStarted));
    const std::uint8_t order[] = {0, 1, 3, 2, 4, 5};
    const std::uint32_t lostAfter[] = {0, 0, 1, 0, 0, 0};
    const std::uint16_t topic = LMCP::topicId("telemetry");
    for (std::size_t i = 0; i < sizeof(order); ++i) {
        const std::uint8_t content[] = {order[i]};
        LMCP::AppMessage message{LMCP::MessageKind::Publish, topic, order[i], content, sizeof(content)};
        std::uint8_t bytes[16];
        std::size_t size = 0;
        TEST_ASSERT_TRUE(LMCP::writeAppMessage(message, bytes, sizeof(bytes), size));
        m.a.receive(2, bytes, size, 100 + i);
        const Recorded* update = n.events[0].last(LMCP::MessageEventType::Update);
        TEST_ASSERT_NOT_NULL(update);
        TEST_ASSERT_EQUAL_UINT8(order[i], update->event.sequence);
        TEST_ASSERT_EQUAL_UINT32(lostAfter[i], update->event.lost);
    }
}

void test_lost_update_is_counted() {
    Network n;
    n.authenticate();
    Messengers m(n);
    std::uint8_t counter = 0;
    TEST_ASSERT_TRUE(m.b.offer("telemetry", nullptr, telemetry, &counter));
    TEST_ASSERT_TRUE(m.a.subscribe(2, "telemetry", 1000, 3000, 0));
    n.pump(0);
    for (std::uint32_t t = 100; t <= 3000; t += 100) {
        if (t == 2000) n.dropData[1] = 1;
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    // Sequence 1 was lost: 0 and 2 arrived.
    TEST_ASSERT_EQUAL_UINT(2, n.events[0].number(LMCP::MessageEventType::Update));
    const Recorded* update = n.events[0].last(LMCP::MessageEventType::Update);
    TEST_ASSERT_EQUAL_UINT8(2, update->event.sequence);
    TEST_ASSERT_EQUAL_UINT32(1, update->event.lost);
}

void test_new_subscription_at_publisher_is_not_a_gap() {
    Network n;
    n.authenticate();
    Messengers m(n);
    std::uint8_t counter = 0;
    TEST_ASSERT_TRUE(m.b.offer("telemetry", nullptr, telemetry, &counter));
    TEST_ASSERT_TRUE(m.a.subscribe(2, "telemetry", 1000, 60000, 0));
    n.pump(0);
    std::uint32_t t = 100;
    for (; t <= 3000; t += 100) {
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    TEST_ASSERT_EQUAL_UINT8(2, n.events[0].last(LMCP::MessageEventType::Update)->event.sequence);
    // B lost the subscription (its lease ran out while A could not reach it);
    // A, still subscribed, asks again and B starts numbering from 0.
    n.published[1][0].active = false;
    TEST_ASSERT_TRUE(m.a.subscribe(2, "telemetry", 1000, 60000, t));
    n.pump(t);
    for (; t <= 6000; t += 100) {
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    const Recorded* update = n.events[0].last(LMCP::MessageEventType::Update);
    TEST_ASSERT_TRUE(update->event.sequence < 5);
    TEST_ASSERT_EQUAL_UINT32(0, update->event.lost);
}

// The publisher dropped the subscription after a failed DATA (§8.4), which
// the subscriber cannot see. Once updates stop for a few intervals, the
// subscriber renews at once instead of waiting until half the lease.
void test_subscriber_renews_when_updates_stop() {
    Network n;
    n.authenticate();
    LMCP::MessengerSettings longLease = settings();
    longLease.maximumLease = 60000;
    Messengers m(n, longLease);
    std::uint8_t counter = 0;
    TEST_ASSERT_TRUE(m.b.offer("telemetry", nullptr, telemetry, &counter));
    TEST_ASSERT_TRUE(m.a.subscribe(2, "telemetry", 1000, 60000, 0));
    n.pump(0);
    std::uint32_t t = 100;
    for (; t <= 3000; t += 100) {
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    const std::size_t before = n.events[0].number(LMCP::MessageEventType::Update);
    TEST_ASSERT_TRUE(before >= 2);
    m.b.dropSubscriber(1);
    for (; t <= 9000; t += 100) {
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    TEST_ASSERT_TRUE(n.events[0].number(LMCP::MessageEventType::Update) > before);
    TEST_ASSERT_EQUAL_UINT(0, n.events[0].number(LMCP::MessageEventType::SubscriptionEnded));
}

// Updates stop because the channel is busy, and the early renewal is lost
// too. That is not a broken session: it must not make the node reconnect,
// which would only load the channel more.
void test_unanswered_early_renewal_does_not_reconnect() {
    Network n;
    n.authenticate();
    LMCP::MessengerSettings longLease = settings();
    longLease.maximumLease = 60000;
    Messengers m(n, longLease);
    std::uint8_t counter = 0;
    TEST_ASSERT_TRUE(m.b.offer("telemetry", nullptr, telemetry, &counter));
    TEST_ASSERT_TRUE(m.a.subscribe(2, "telemetry", 1000, 60000, 0));
    n.pump(0);
    std::uint32_t t = 100;
    for (; t <= 3000; t += 100) {
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    m.b.dropSubscriber(1);
    n.dropData[0] = 1;  // the early renewal
    for (; t <= 7000; t += 100) {
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    TEST_ASSERT_EQUAL_UINT(0, n.dropData[0]);
    TEST_ASSERT_TRUE(n.subscribed[0][0].active);
    TEST_ASSERT_FALSE(n.subscribed[0][0].awaitingResponse);
    TEST_ASSERT_FALSE(n.subscribed[0][0].missedRenewal);
    // Still quiet: the subscriber renews early again, well before the
    // regular retry a quarter of the lease later, and updates come back.
    const std::size_t before = n.events[0].number(LMCP::MessageEventType::Update);
    for (; t <= 12000; t += 100) {
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    TEST_ASSERT_TRUE(n.events[0].number(LMCP::MessageEventType::Update) > before);
}

void test_lease_ends_when_renewals_are_lost() {
    Network n;
    n.authenticate();
    Messengers m(n);
    std::uint8_t counter = 0;
    TEST_ASSERT_TRUE(m.b.offer("telemetry", nullptr, telemetry, &counter));
    TEST_ASSERT_TRUE(m.a.subscribe(2, "telemetry", 1000, 3000, 0));
    n.pump(0);
    n.dropData[0] = 100;  // every renewal from A is lost
    for (std::uint32_t t = 100; t <= 5000; t += 100) {
        m.a.poll(t);
        m.b.poll(t);
        n.pump(t);
    }
    // B stopped at the end of the 3 s lease; A ended it at the same time.
    TEST_ASSERT_FALSE(n.published[1][0].active);
    TEST_ASSERT_EQUAL_UINT(2, n.events[0].number(LMCP::MessageEventType::Update));
    TEST_ASSERT_EQUAL_UINT(1, n.events[0].number(LMCP::MessageEventType::SubscriptionEnded));
    TEST_ASSERT_FALSE(n.subscribed[0][0].active);
}

void test_refused_and_unanswered_subscriptions() {
    Network n;
    n.authenticate();
    Messengers m(n);
    std::uint8_t counter = 0;
    TEST_ASSERT_TRUE(m.b.offer("telemetry", nullptr, telemetry, &counter));
    TEST_ASSERT_TRUE(m.b.offer("position", nullptr, telemetry, &counter));
    TEST_ASSERT_TRUE(m.b.offer("battery", battery, nullptr, nullptr));

    // A topic with only a request handler cannot be subscribed to.
    TEST_ASSERT_TRUE(m.a.subscribe(2, "battery", 1000, 3000, 0));
    n.pump(0);
    const Recorded* refused = n.events[0].last(LMCP::MessageEventType::SubscriptionRefused);
    TEST_ASSERT_NOT_NULL(refused);
    TEST_ASSERT_TRUE(refused->event.status == LMCP::ResponseStatus::UnknownTopic);

    // B has room for one subscription.
    TEST_ASSERT_TRUE(m.a.subscribe(2, "telemetry", 1000, 3000, 10));
    n.pump(10);
    TEST_ASSERT_TRUE(m.a.subscribe(2, "position", 1000, 3000, 20));
    n.pump(20);
    refused = n.events[0].last(LMCP::MessageEventType::SubscriptionRefused);
    TEST_ASSERT_TRUE(refused->event.status == LMCP::ResponseStatus::Busy);
    TEST_ASSERT_EQUAL_HEX16(LMCP::topicId("position"), refused->event.topic);
    TEST_ASSERT_EQUAL_UINT(1, n.events[0].number(LMCP::MessageEventType::SubscriptionStarted));

    TEST_ASSERT_TRUE(m.a.unsubscribe(2, "telemetry", 30));
    n.pump(30);
    TEST_ASSERT_TRUE(m.a.subscribe(2, "position", 1000, 3000, 40));
    n.dropData[1] = 1;
    n.pump(40);
    m.a.poll(540);
    TEST_ASSERT_EQUAL_UINT(1, n.events[0].number(LMCP::MessageEventType::SubscriptionTimedOut));
    TEST_ASSERT_FALSE(n.subscribed[0][0].active || n.subscribed[0][1].active);
}

void test_restarted_subscriber_stops_unwanted_updates() {
    Network n;
    n.authenticate();
    Messengers m(n);
    std::uint8_t counter = 0;
    TEST_ASSERT_TRUE(m.b.offer("telemetry", nullptr, telemetry, &counter));
    TEST_ASSERT_TRUE(m.a.subscribe(2, "telemetry", 1000, 3000, 0));
    n.pump(0);
    TEST_ASSERT_TRUE(n.published[1][0].active);
    // A loses its subscription table, as after a restart.
    LMCP::Messenger restarted(n.a, transmit, &n.endpoints[0], record, &n.events[0],
                              n.topics[0], 3, n.requests[0], 2, n.published[0], 1,
                              n.subscribed[0], 2, settings());
    n.messengers[0] = &restarted;
    m.b.poll(1000);
    n.pump(1000);
    // A answered the unwanted update with UNSUBSCRIBE. See §8.4.
    TEST_ASSERT_FALSE(n.published[1][0].active);
    TEST_ASSERT_EQUAL_UINT(0, n.events[0].number(LMCP::MessageEventType::Update));
}

void test_offer_refuses_duplicates_clashes_and_full_table() {
    Network n;
    Messengers m(n);
    std::uint8_t counter = 0;
    TEST_ASSERT_TRUE(m.a.offer("gh", battery, nullptr, nullptr));
    TEST_ASSERT_FALSE(m.a.offer("gh", battery, nullptr, nullptr));
    // "ne" has the same Topic value as "gh". See §8.2.
    TEST_ASSERT_FALSE(m.a.offer("ne", battery, nullptr, nullptr));
    TEST_ASSERT_FALSE(m.a.offer("", battery, nullptr, nullptr));
    TEST_ASSERT_FALSE(m.a.offer("none", nullptr, nullptr, nullptr));
    TEST_ASSERT_TRUE(m.a.offer("telemetry", nullptr, telemetry, &counter));
    TEST_ASSERT_TRUE(m.a.offer("battery", battery, nullptr, nullptr));
    TEST_ASSERT_FALSE(m.a.offer("altitude", battery, nullptr, nullptr));
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_request_gets_response_and_status);
    RUN_TEST(test_lost_response_times_out_and_late_answer_is_ignored);
    RUN_TEST(test_subscription_publishes_renews_and_unsubscribes);
    RUN_TEST(test_subscriber_that_loses_permission_gets_no_more_updates);
    RUN_TEST(test_late_update_is_not_counted_as_lost);
    RUN_TEST(test_lost_update_is_counted);
    RUN_TEST(test_new_subscription_at_publisher_is_not_a_gap);
    RUN_TEST(test_subscriber_renews_when_updates_stop);
    RUN_TEST(test_unanswered_early_renewal_does_not_reconnect);
    RUN_TEST(test_lease_ends_when_renewals_are_lost);
    RUN_TEST(test_refused_and_unanswered_subscriptions);
    RUN_TEST(test_restarted_subscriber_stops_unwanted_updates);
    RUN_TEST(test_offer_refuses_duplicates_clashes_and_full_table);
    return UNITY_END();
}
