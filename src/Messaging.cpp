#include "Messaging.h"
#include "internal/ByteOrder.h"

#include <cstring>

namespace LMCP {

namespace {

// True once now has reached time, allowing for the clock to wrap.
bool reached(std::uint32_t now, std::uint32_t time) {
    return static_cast<std::int32_t>(now - time) >= 0;
}

bool knownKind(std::uint8_t kind) {
    return kind >= static_cast<std::uint8_t>(MessageKind::Request) &&
           kind <= static_cast<std::uint8_t>(MessageKind::Unsubscribe);
}

} // namespace

std::uint16_t topicId(const char* name) {
    std::uint32_t hash = 0x811c9dc5u;
    for (const char* c = name; *c != '\0'; ++c) {
        // ASCII capitals become lowercase: names are case-insensitive (§8.2).
        std::uint8_t byte = static_cast<std::uint8_t>(*c);
        if (byte >= 'A' && byte <= 'Z') byte = static_cast<std::uint8_t>(byte + ('a' - 'A'));
        hash ^= byte;
        hash *= 0x01000193u;
    }
    return static_cast<std::uint16_t>((hash >> 16) ^ (hash & 0xffffu));
}

bool writeAppMessage(const AppMessage& message, std::uint8_t* buffer, std::size_t capacity,
                     std::size_t& size) {
    const std::size_t total = MESSAGE_HEADER_SIZE + message.size;
    if (buffer == nullptr || message.size > MAX_MESSAGE_CONTENT_SIZE || capacity < total ||
        (message.size != 0 && message.content == nullptr) ||
        !knownKind(static_cast<std::uint8_t>(message.kind))) return false;
    if (message.size != 0) std::memmove(buffer + MESSAGE_HEADER_SIZE, message.content, message.size);
    buffer[0] = static_cast<std::uint8_t>(message.kind);
    detail::writeUint16(buffer + 1, message.topic);
    buffer[3] = message.token;
    size = total;
    return true;
}

bool readAppMessage(const std::uint8_t* data, std::size_t size, AppMessage& message) {
    if (data == nullptr || size < MESSAGE_HEADER_SIZE || size > MAX_APPLICATION_DATA_SIZE ||
        !knownKind(data[0])) return false;
    const auto kind = static_cast<MessageKind>(data[0]);
    const std::size_t contentSize = size - MESSAGE_HEADER_SIZE;
    if ((kind == MessageKind::Response && contentSize < 1) ||
        (kind == MessageKind::Subscribe && contentSize < SUBSCRIBE_TERMS_SIZE)) return false;
    message.kind = kind;
    message.topic = detail::readUint16(data + 1);
    message.token = data[3];
    message.content = data + MESSAGE_HEADER_SIZE;
    message.size = contentSize;
    return true;
}

bool writeSubscribeTerms(const SubscribeTerms& terms, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < SUBSCRIBE_TERMS_SIZE) return false;
    detail::writeUint32(buffer, terms.interval);
    detail::writeUint32(buffer + 4, terms.lease);
    return true;
}

bool readSubscribeTerms(const std::uint8_t* buffer, std::size_t size, SubscribeTerms& terms) {
    if (buffer == nullptr || size < SUBSCRIBE_TERMS_SIZE) return false;
    terms.interval = detail::readUint32(buffer);
    terms.lease = detail::readUint32(buffer + 4);
    return true;
}

MessengerSettings defaultMessengerSettings() {
    MessengerSettings settings{};
    settings.responseWait = 10000;
    settings.defaultLease = 300000;
    settings.maximumLease = 3600000;
    settings.minimumInterval = 1000;
    settings.publishDataEvery = 5;
    settings.renewAfterQuietIntervals = 3;
    return settings;
}

Messenger::Messenger(Node& node, Transmit transmit, void* transmitContext,
                     MessageEvents events, void* eventContext,
                     OfferedTopic* topics, std::size_t topicCapacity,
                     OutstandingRequest* requests, std::size_t requestCapacity,
                     PublisherSubscription* published, std::size_t publishedCapacity,
                     SubscriberSubscription* subscribed, std::size_t subscribedCapacity,
                     const MessengerSettings& settings)
    : node_(node), transmit_(transmit), transmitContext_(transmitContext),
      events_(events), eventContext_(eventContext),
      topics_(topics), topicCapacity_(topics == nullptr ? 0 : topicCapacity),
      requests_(requests), requestCapacity_(requests == nullptr ? 0 : requestCapacity),
      published_(published), publishedCapacity_(published == nullptr ? 0 : publishedCapacity),
      subscribed_(subscribed), subscribedCapacity_(subscribed == nullptr ? 0 : subscribedCapacity),
      settings_(settings), nextToken_(0), lastSendError_(SendError::None) {
    for (std::size_t i = 0; i < topicCapacity_; ++i) topics_[i] = OfferedTopic{};
    for (std::size_t i = 0; i < requestCapacity_; ++i) requests_[i] = OutstandingRequest{};
    for (std::size_t i = 0; i < publishedCapacity_; ++i) published_[i] = PublisherSubscription{};
    for (std::size_t i = 0; i < subscribedCapacity_; ++i) subscribed_[i] = SubscriberSubscription{};
    if (settings_.publishDataEvery == 0) settings_.publishDataEvery = 1;
}

bool Messenger::offer(const char* name, RequestHandler onRequest, PublishHandler onPublish,
                      void* context, SubscriberCheck maySubscribe) {
    if (name == nullptr || *name == '\0' || (onRequest == nullptr && onPublish == nullptr))
        return false;
    const std::uint16_t id = topicId(name);
    OfferedTopic* free = nullptr;
    for (std::size_t i = 0; i < topicCapacity_; ++i) {
        if (topics_[i].name == nullptr) {
            if (free == nullptr) free = &topics_[i];
        } else if (topics_[i].id == id) {
            // The same name again, or a different name with the same value. See §8.2.
            return false;
        }
    }
    if (free == nullptr) return false;
    *free = {name, id, onRequest, onPublish, context, maySubscribe};
    return true;
}

const OfferedTopic* Messenger::findTopic(std::uint16_t id) const {
    for (std::size_t i = 0; i < topicCapacity_; ++i)
        if (topics_[i].name != nullptr && topics_[i].id == id) return &topics_[i];
    return nullptr;
}

SubscriberSubscription* Messenger::findSubscribed(std::uint16_t peer, std::uint16_t topic) {
    for (std::size_t i = 0; i < subscribedCapacity_; ++i)
        if (subscribed_[i].active && subscribed_[i].peer == peer && subscribed_[i].topic == topic)
            return &subscribed_[i];
    return nullptr;
}

PublisherSubscription* Messenger::findPublished(std::uint16_t subscriber, std::uint16_t topic) {
    for (std::size_t i = 0; i < publishedCapacity_; ++i)
        if (published_[i].active && published_[i].subscriber == subscriber &&
            published_[i].topic == topic) return &published_[i];
    return nullptr;
}

// A Token stays in use for one outstanding exchange with a peer. See §8.3.
bool Messenger::allocateToken(std::uint16_t peer, std::uint8_t& token) {
    for (unsigned attempt = 0; attempt < 256; ++attempt) {
        const std::uint8_t candidate = nextToken_++;
        bool used = false;
        for (std::size_t i = 0; i < requestCapacity_ && !used; ++i)
            used = requests_[i].active && requests_[i].peer == peer && requests_[i].token == candidate;
        for (std::size_t i = 0; i < subscribedCapacity_ && !used; ++i)
            used = subscribed_[i].active && subscribed_[i].awaitingResponse &&
                   subscribed_[i].peer == peer && subscribed_[i].pendingToken == candidate;
        if (!used) {
            token = candidate;
            return true;
        }
    }
    return false;
}

bool Messenger::send(std::uint16_t peer, MessageKind kind, std::uint16_t topic,
                     std::uint8_t token, const std::uint8_t* content, std::size_t size,
                     bool hopAcks, std::uint32_t now) {
    std::uint8_t data[MAX_APPLICATION_DATA_SIZE];
    std::size_t dataSize = 0;
    if (!writeAppMessage({kind, topic, token, content, size}, data, sizeof(data), dataSize)) {
        lastSendError_ = SendError::TooLarge;
        return false;
    }
    OutgoingPacket packet{};
    if (!node_.sendData(peer, data, dataSize, hopAcks, false, now, packet, true)) {
        lastSendError_ = node_.lastSendError();
        return false;
    }
    if (transmit_ == nullptr || !transmit_(transmitContext_, packet)) {
        lastSendError_ = SendError::Busy;
        return false;
    }
    lastSendError_ = SendError::None;
    return true;
}

bool Messenger::respond(std::uint16_t peer, std::uint16_t topic, std::uint8_t token,
                        ResponseStatus status, const std::uint8_t* content, std::size_t size,
                        std::uint32_t now) {
    std::uint8_t reply[MAX_MESSAGE_CONTENT_SIZE];
    if (size > MAX_REPLY_CONTENT_SIZE) return false;
    reply[0] = static_cast<std::uint8_t>(status);
    if (size != 0) std::memcpy(reply + 1, content, size);
    return send(peer, MessageKind::Response, topic, token, reply, size + 1, true, now);
}

bool Messenger::request(std::uint16_t peer, const char* topic, const std::uint8_t* content,
                        std::size_t size, std::uint32_t now) {
    if (topic == nullptr || size > MAX_MESSAGE_CONTENT_SIZE) {
        lastSendError_ = SendError::TooLarge;
        return false;
    }
    OutstandingRequest* slot = nullptr;
    for (std::size_t i = 0; i < requestCapacity_ && slot == nullptr; ++i)
        if (!requests_[i].active) slot = &requests_[i];
    std::uint8_t token = 0;
    if (slot == nullptr || !allocateToken(peer, token)) {
        lastSendError_ = SendError::Busy;
        return false;
    }
    const std::uint16_t id = topicId(topic);
    if (!send(peer, MessageKind::Request, id, token, content, size, true, now)) return false;
    *slot = {peer, id, token, now + settings_.responseWait, true};
    return true;
}

bool Messenger::sendSubscribe(SubscriberSubscription& entry, std::uint32_t now) {
    std::uint8_t token = 0;
    if (!allocateToken(entry.peer, token)) {
        lastSendError_ = SendError::Busy;
        return false;
    }
    std::uint8_t terms[SUBSCRIBE_TERMS_SIZE];
    writeSubscribeTerms({entry.requestedInterval, entry.requestedLease}, terms, sizeof(terms));
    if (!send(entry.peer, MessageKind::Subscribe, entry.topic, token, terms, sizeof(terms), true, now))
        return false;
    entry.pendingToken = token;
    entry.awaitingResponse = true;
    entry.responseDeadline = now + settings_.responseWait;
    return true;
}

bool Messenger::subscribe(std::uint16_t peer, const char* topic, std::uint32_t interval,
                          std::uint32_t lease, std::uint32_t now) {
    if (topic == nullptr || interval == 0) {
        lastSendError_ = SendError::TooLarge;
        return false;
    }
    if (lease == 0) lease = settings_.defaultLease;
    const std::uint16_t id = topicId(topic);
    SubscriberSubscription* entry = findSubscribed(peer, id);
    const bool existing = entry != nullptr;
    for (std::size_t i = 0; i < subscribedCapacity_ && entry == nullptr; ++i)
        if (!subscribed_[i].active) entry = &subscribed_[i];
    if (entry == nullptr) {
        lastSendError_ = SendError::Busy;
        return false;
    }
    SubscriberSubscription updated = existing ? *entry : SubscriberSubscription{};
    updated.peer = peer;
    updated.topic = id;
    updated.requestedInterval = interval;
    updated.requestedLease = lease;
    updated.active = true;
    if (!sendSubscribe(updated, now)) return false;
    *entry = updated;
    return true;
}

bool Messenger::unsubscribe(std::uint16_t peer, const char* topic, std::uint32_t now) {
    if (topic == nullptr) return false;
    const std::uint16_t id = topicId(topic);
    SubscriberSubscription* entry = findSubscribed(peer, id);
    if (entry != nullptr) *entry = SubscriberSubscription{};
    std::uint8_t token = 0;
    if (!allocateToken(peer, token)) {
        lastSendError_ = SendError::Busy;
        return false;
    }
    // The publisher's lease ends the subscription if this message is lost. See §8.4.
    return send(peer, MessageKind::Unsubscribe, id, token, nullptr, 0, true, now);
}

void Messenger::report(MessageEventType type, std::uint16_t peer, std::uint16_t topic) {
    if (events_ == nullptr) return;
    MessageEvent event{};
    event.type = type;
    event.peer = peer;
    event.topic = topic;
    events_(eventContext_, event);
}

void Messenger::receive(std::uint16_t from, const std::uint8_t* data, std::size_t size,
                        std::uint32_t now) {
    AppMessage message{};
    if (!readAppMessage(data, size, message)) return;
    switch (message.kind) {
    case MessageKind::Request: {
        const OfferedTopic* topic = findTopic(message.topic);
        if (topic == nullptr || topic->onRequest == nullptr) {
            respond(from, message.topic, message.token, ResponseStatus::UnknownTopic, nullptr, 0, now);
            return;
        }
        std::uint8_t reply[MAX_REPLY_CONTENT_SIZE];
        std::size_t replySize = 0;
        ResponseStatus status = topic->onRequest(topic->context, from, message.content,
            message.size, reply, sizeof(reply), replySize);
        if (status == ResponseStatus::Ok && replySize > sizeof(reply)) status = ResponseStatus::Refused;
        if (status != ResponseStatus::Ok) replySize = 0;
        respond(from, message.topic, message.token, status, reply, replySize, now);
        return;
    }
    case MessageKind::Subscribe:
        handleSubscribe(from, message, now);
        return;
    case MessageKind::Unsubscribe: {
        PublisherSubscription* entry = findPublished(from, message.topic);
        if (entry != nullptr) *entry = PublisherSubscription{};
        respond(from, message.topic, message.token, ResponseStatus::Ok, nullptr, 0, now);
        return;
    }
    case MessageKind::Response:
        handleResponse(from, message, now);
        return;
    case MessageKind::Publish:
        handlePublish(from, message, now);
        return;
    }
}

void Messenger::handleSubscribe(std::uint16_t from, const AppMessage& message, std::uint32_t now) {
    const OfferedTopic* topic = findTopic(message.topic);
    if (topic == nullptr || topic->onPublish == nullptr) {
        respond(from, message.topic, message.token, ResponseStatus::UnknownTopic, nullptr, 0, now);
        return;
    }
    if (topic->maySubscribe != nullptr && !topic->maySubscribe(topic->context, from)) {
        // A renewal from a peer that lost permission ends its subscription.
        if (PublisherSubscription* existing = findPublished(from, message.topic)) existing->active = false;
        respond(from, message.topic, message.token, ResponseStatus::Refused, nullptr, 0, now);
        return;
    }
    SubscribeTerms requested{};
    if (!readSubscribeTerms(message.content, message.size, requested) ||
        requested.interval == 0 || requested.lease == 0) {
        respond(from, message.topic, message.token, ResponseStatus::Invalid, nullptr, 0, now);
        return;
    }
    // The publisher may lengthen the interval and shorten the lease. See §8.4.
    SubscribeTerms granted = requested;
    if (granted.interval < settings_.minimumInterval) granted.interval = settings_.minimumInterval;
    if (settings_.maximumLease != 0 && granted.lease > settings_.maximumLease)
        granted.lease = settings_.maximumLease;

    PublisherSubscription* entry = findPublished(from, message.topic);
    if (entry == nullptr) {
        for (std::size_t i = 0; i < publishedCapacity_ && entry == nullptr; ++i)
            if (!published_[i].active) entry = &published_[i];
        if (entry == nullptr) {
            respond(from, message.topic, message.token, ResponseStatus::Busy, nullptr, 0, now);
            return;
        }
        *entry = PublisherSubscription{};
        entry->subscriber = from;
        entry->topic = message.topic;
        entry->nextPublish = now + granted.interval;
        entry->active = true;
    } else if (entry->interval != granted.interval) {
        entry->nextPublish = now + granted.interval;
    }
    // A renewal keeps the publish sequence. See §8.4.
    entry->interval = granted.interval;
    entry->leaseEnd = now + granted.lease;
    std::uint8_t terms[SUBSCRIBE_TERMS_SIZE];
    writeSubscribeTerms(granted, terms, sizeof(terms));
    respond(from, message.topic, message.token, ResponseStatus::Ok, terms, sizeof(terms), now);
}

void Messenger::handleResponse(std::uint16_t from, const AppMessage& message, std::uint32_t now) {
    const auto status = static_cast<ResponseStatus>(message.content[0]);
    for (std::size_t i = 0; i < requestCapacity_; ++i) {
        OutstandingRequest& request = requests_[i];
        if (!request.active || request.peer != from || request.topic != message.topic ||
            request.token != message.token) continue;
        request = OutstandingRequest{};
        if (events_ != nullptr) {
            MessageEvent event{};
            event.type = MessageEventType::Response;
            event.peer = from;
            event.topic = message.topic;
            event.token = message.token;
            event.status = status;
            event.content = message.content + 1;
            event.size = message.size - 1;
            events_(eventContext_, event);
        }
        return;
    }
    SubscriberSubscription* entry = findSubscribed(from, message.topic);
    if (entry == nullptr || !entry->awaitingResponse || entry->pendingToken != message.token) return;
    entry->awaitingResponse = false;
    entry->missedRenewal = false;
    entry->earlyRenewal = false;
    SubscribeTerms granted{};
    if (status != ResponseStatus::Ok ||
        !readSubscribeTerms(message.content + 1, message.size - 1, granted) ||
        granted.interval == 0 || granted.lease == 0) {
        const std::uint16_t topic = entry->topic;
        *entry = SubscriberSubscription{};
        if (events_ != nullptr) {
            MessageEvent event{};
            event.type = MessageEventType::SubscriptionRefused;
            event.peer = from;
            event.topic = topic;
            event.token = message.token;
            event.status = status == ResponseStatus::Ok ? ResponseStatus::Invalid : status;
            events_(eventContext_, event);
        }
        return;
    }
    entry->interval = granted.interval;
    entry->lease = granted.lease;
    entry->leaseEnd = now + granted.lease;
    entry->lastHeard = now;
    // Renew after half the lease, so one lost renewal does not end it. See §8.4.
    entry->renewAt = now + granted.lease / 2;
    if (!entry->started) {
        entry->started = true;
        if (events_ != nullptr) {
            MessageEvent event{};
            event.type = MessageEventType::SubscriptionStarted;
            event.peer = from;
            event.topic = entry->topic;
            event.token = message.token;
            event.interval = granted.interval;
            event.lease = granted.lease;
            events_(eventContext_, event);
        }
    }
}

void Messenger::handlePublish(std::uint16_t from, const AppMessage& message, std::uint32_t now) {
    SubscriberSubscription* entry = findSubscribed(from, message.topic);
    if (entry == nullptr) {
        // For example after this node restarted. See §8.4.
        std::uint8_t token = 0;
        if (allocateToken(from, token))
            send(from, MessageKind::Unsubscribe, message.topic, token, nullptr, 0, true, now);
        return;
    }
    // Publishes are numbered from 0 for each subscription; gaps are lost updates.
    // An unexpected 0 means the publisher created the subscription again, for
    // example after its lease ran out during an outage: a new count, not a gap.
    // See §8.4.
    const std::uint8_t expected = entry->hasSequence ?
        static_cast<std::uint8_t>(entry->lastSequence + 1) : 0;
    const std::uint8_t ahead = static_cast<std::uint8_t>(message.token - expected);
    if (message.token == 0 && expected != 0) {
        entry->lastSequence = 0;  // a new count
    } else if (entry->hasSequence && ahead >= 128) {
        // Behind the last one: an update delayed by retries, already counted
        // as lost when the later one arrived. It was not lost after all.
        if (entry->lost != 0) --entry->lost;
    } else {
        entry->lost += ahead;
        entry->lastSequence = message.token;
    }
    entry->hasSequence = true;
    entry->lastHeard = now;
    entry->nextEarlyRenewal = now;
    ++entry->received;
    if (events_ != nullptr) {
        MessageEvent event{};
        event.type = MessageEventType::Update;
        event.peer = from;
        event.topic = message.topic;
        event.token = message.token;
        event.sequence = message.token;
        event.content = message.content;
        event.size = message.size;
        event.lost = entry->lost;
        event.interval = entry->interval;
        event.lease = entry->lease;
        events_(eventContext_, event);
    }
}

void Messenger::poll(std::uint32_t now) {
    for (std::size_t i = 0; i < requestCapacity_; ++i) {
        OutstandingRequest& request = requests_[i];
        if (!request.active || !reached(now, request.deadline)) continue;
        const std::uint16_t peer = request.peer, topic = request.topic;
        request = OutstandingRequest{};
        report(MessageEventType::RequestTimedOut, peer, topic);
    }

    for (std::size_t i = 0; i < subscribedCapacity_; ++i) {
        SubscriberSubscription& entry = subscribed_[i];
        if (!entry.active) continue;
        const std::uint16_t peer = entry.peer, topic = entry.topic;
        if (entry.awaitingResponse && reached(now, entry.responseDeadline)) {
            entry.awaitingResponse = false;
            // Updates and an early renewal lost on a busy channel do not show
            // a broken session; a reconnect would only add load.
            entry.missedRenewal = entry.started && !entry.earlyRenewal;
            entry.earlyRenewal = false;
            if (!entry.started) {
                entry = SubscriberSubscription{};
                report(MessageEventType::SubscriptionTimedOut, peer, topic);
                continue;
            }
        }
        if (!entry.started) continue;
        if (reached(now, entry.leaseEnd)) {
            entry = SubscriberSubscription{};
            report(MessageEventType::SubscriptionEnded, peer, topic);
            continue;
        }
        const std::uint32_t quiet = settings_.renewAfterQuietIntervals * entry.interval;
        if (quiet != 0 && !entry.awaitingResponse && reached(now, entry.lastHeard + quiet) &&
            reached(now, entry.nextEarlyRenewal)) {
            entry.nextEarlyRenewal = now + (quiet > 2 * settings_.responseWait ? quiet : 2 * settings_.responseWait);
            entry.earlyRenewal = true;
            entry.renewAt = now;
        }
        if (!entry.awaitingResponse && reached(now, entry.renewAt)) {
            // Try again later in the lease if this renewal gets no answer.
            entry.renewAt = now + entry.lease / 4;
            sendSubscribe(entry, now);
        }
    }

    for (std::size_t i = 0; i < publishedCapacity_; ++i) {
        PublisherSubscription& entry = published_[i];
        if (!entry.active) continue;
        if (reached(now, entry.leaseEnd)) {
            entry = PublisherSubscription{};
            continue;
        }
        if (!reached(now, entry.nextPublish)) continue;
        entry.nextPublish += entry.interval;
        if (reached(now, entry.nextPublish)) entry.nextPublish = now + entry.interval;
        const OfferedTopic* topic = findTopic(entry.topic);
        // The subscriber may have lost the role the topic needs since it subscribed.
        if (topic == nullptr || topic->onPublish == nullptr ||
            (topic->maySubscribe != nullptr && !topic->maySubscribe(topic->context, entry.subscriber))) {
            entry = PublisherSubscription{};
            continue;
        }
        std::uint8_t update[MAX_MESSAGE_CONTENT_SIZE];
        std::size_t size = 0;
        if (!topic->onPublish(topic->context, entry.subscriber, update, sizeof(update), size) ||
            size > sizeof(update)) continue;
        // Most updates use DATAI; every Nth uses DATA to detect broken routes. See §8.5.
        const bool hopAcks = entry.published % settings_.publishDataEvery == 0;
        if (send(entry.subscriber, MessageKind::Publish, entry.topic, entry.sequence,
                 update, size, hopAcks, now)) {
            ++entry.sequence;
            ++entry.published;
        }
    }
}

void Messenger::renewNow(std::uint16_t peer, std::uint32_t now) {
    for (std::size_t i = 0; i < subscribedCapacity_; ++i) {
        SubscriberSubscription& entry = subscribed_[i];
        if (!entry.active || entry.peer != peer || !entry.started) continue;
        entry.renewAt = now;
        entry.missedRenewal = false;
    }
}

void Messenger::dropSubscriber(std::uint16_t peer) {
    for (std::size_t i = 0; i < publishedCapacity_; ++i)
        if (published_[i].active && published_[i].subscriber == peer)
            published_[i] = PublisherSubscription{};
}

SendError Messenger::lastSendError() const { return lastSendError_; }

} // namespace LMCP
