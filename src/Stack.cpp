#include "Stack.h"
#include "internal/ByteOrder.h"

#include <cstring>
#include <new>

namespace LMCP {

namespace {
constexpr std::size_t KNOWN_ENTRY_SIZE = 5;
constexpr std::size_t STATIC_ENTRY_SIZE = 10;
// Processing time allowed on each node, on top of time on air.
constexpr std::uint32_t PROCESSING_MS = 300;
// Radio refusals in a row before the packet at the front of the queue is dropped.
constexpr std::uint8_t MAX_TRANSMIT_FAILURES = 5;

MessageType typeOf(const OutgoingPacket& packet) {
    return static_cast<MessageType>(packet.size > 1 ? packet.bytes[1] : 0);
}

bool timeReached(std::uint32_t now, std::uint32_t deadline) {
    return static_cast<std::int32_t>(now - deadline) >= 0;
}

char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c; }

bool sameName(const char* a, const char* b) {
    for (; *a != '\0' && *b != '\0'; ++a, ++b)
        if (lower(*a) != lower(*b)) return false;
    return *a == *b;
}
} // namespace

StackSettings defaultStackSettings() {
    StackSettings settings{};
    settings.hopLimit = 4;
    settings.hopAttempts = 3;
    settings.routeAttempts = 3;
    settings.minimumRouteSnr = -20;  // -5 dB: SF7 with 2.5 dB to spare
    settings.authenticationAttempts = 3;
    settings.confirmAttempts = 3;
    settings.sessionLifetime = 3600000;
    settings.duplicateRetention = 20000;
    settings.messaging = defaultMessengerSettings();
    settings.monitoring = true;
    return settings;
}

namespace detail {
StackCore::StackCore(Stack& owner, const IdentityRecord& identity,
                     const std::uint8_t (&privateKey)[SIGNING_PRIVATE_KEY_SIZE],
                     const std::uint8_t (&root)[SIGNING_PUBLIC_KEY_SIZE],
                     const KnownIdentity* knownEntries, std::size_t knownCount,
                     const StaticCounterRecord* counters,
                     std::uint32_t sequence, const StackSettings& settings)
    : record(identity), signingKey{}, rootKey{}, routes{}, duplicates{}, known{},
      staticCounters{}, savedCounters{}, windows{}, sessionStorage{}, topics{}, requests{},
      published{}, subscribed{},
      random(&Stack::randomThunk, &owner),
      identities(known, LMCP_MAX_IDENTITIES, knownCount, &Stack::saveKnown, &owner),
      authentication(record, signingKey, rootKey, random, identities),
      staticRoutes(staticCounters, LMCP_MAX_STATIC_COUNTERS, 0, &Stack::saveStaticCounter, &owner),
      node(identity.nodeId, identity.networkId, settings.hopLimit,
           routes, LMCP_MAX_ROUTES, duplicates, LMCP_MAX_DUPLICATES,
           settings.duplicateRetention, sequence, &Stack::saveSequence, &owner,
           sessions(), LMCP_MAX_SESSIONS, nullptr, nullptr, &authentication,
           &identities, rootKey, &record, &staticRoutes, &Stack::saveIdentity),
      messenger(node, &Stack::messengerTransmit, &owner, &Stack::messengerEvent, &owner,
                topics, LMCP_MAX_TOPICS, requests, LMCP_MAX_REQUESTS,
                published, LMCP_MAX_SUBSCRIBERS, subscribed, LMCP_MAX_SUBSCRIPTIONS,
                settings.messaging),
      neighbours(), monitor(neighbours, LMCP_MAX_NEIGHBOURS) {
    // The objects above keep pointers to these arrays; fill them before use.
    std::memcpy(signingKey, privateKey, sizeof(signingKey));
    std::memcpy(rootKey, root, sizeof(rootKey));
    for (std::size_t i = 0; i < LMCP_MAX_SESSIONS; ++i)
        new (sessionStorage[i]) Session(windows[i], sizeof(windows[i]),
                                        previousWindows[i], sizeof(previousWindows[i]));
    for (std::size_t i = 0; i < knownCount && i < LMCP_MAX_IDENTITIES; ++i) known[i] = knownEntries[i];
    for (std::size_t i = 0; i < LMCP_MAX_STATIC_COUNTERS; ++i)
        staticCounters[i] = savedCounters[i] = counters[i];
}

StackCore::~StackCore() {
    for (std::size_t i = 0; i < LMCP_MAX_SESSIONS; ++i) sessions()[i].~Session();
    std::memset(signingKey, 0, sizeof(signingKey));
}

Session* StackCore::sessions() { return reinterpret_cast<Session*>(sessionStorage[0]); }
} // namespace detail

Stack::Stack(Platform& platform, const StackSettings& settings)
    : platform_(platform), settings_(settings), core_(nullptr), coreStorage_{},
      events_(nullptr), eventContext_(nullptr), names_{}, nameCount_(0), waiting_{},
      links_{}, delivery_{}, ping_{}, deliveryPacket_{}, deliveryRepeats_(0), activity_{}, queue_{}, authenticatingPeer_(0), authenticationAttempt_(0),
      authenticationDeadline_(0), sentAutho_(false), awaitingHop_(false), hopAttempt_(0),
      hopDeadline_(0), hopWaitFor_(0), hopNextHop_(0), hopHeard_(false), failedHops_{}, channelRetryAt_(0), transmitFailures_(0) {}

Stack::~Stack() {
    if (core_ != nullptr) core_->~StackCore();
}

BeginResult Stack::begin() {
    if (core_ != nullptr) return BeginResult::AlreadyStarted;
    std::uint8_t recordBytes[IDENTITY_RECORD_SIZE];
    std::uint8_t key[SIGNING_PRIVATE_KEY_SIZE];
    std::uint8_t root[SIGNING_PUBLIC_KEY_SIZE];
    std::uint8_t value[4];
    std::size_t size = 0;
    if (!platform_.load(storage::IDENTITY, recordBytes, sizeof(recordBytes), size) ||
        size != sizeof(recordBytes)) return BeginResult::NotProvisioned;
    if (!platform_.load(storage::SIGNING_KEY, key, sizeof(key), size) || size != sizeof(key) ||
        !platform_.load(storage::ROOT_KEY, root, sizeof(root), size) || size != sizeof(root)) {
        std::memset(key, 0, sizeof(key));
        return BeginResult::NotProvisioned;
    }
    IdentityRecord record{};
    // The record must be signed by the root and hold this board's public key,
    // the second half of the Ed25519 private key.
    if (!readIdentityRecord(recordBytes, sizeof(recordBytes), record) ||
        !verifyIdentityRecord(record, root) ||
        std::memcmp(record.publicSigningKey, key + 32, SIGNING_PUBLIC_KEY_SIZE) != 0) {
        std::memset(key, 0, sizeof(key));
        return BeginResult::InvalidCredentials;
    }
    // A provisioned node without its sequence must not restart it at 0. See §6.3.
    if (!platform_.load(storage::SEQUENCE, value, sizeof(value), size) || size != sizeof(value)) {
        std::memset(key, 0, sizeof(key));
        return BeginResult::StorageFailed;
    }
    const std::uint32_t sequence = detail::readUint32(value);
    if (platform_.load(storage::DEFAULT_LEASE, value, sizeof(value), size) && size == sizeof(value))
        settings_.messaging.defaultLease = detail::readUint32(value);

    KnownIdentity known[LMCP_MAX_IDENTITIES]{};
    std::size_t knownCount = 0;
    std::uint8_t knownBytes[LMCP_MAX_IDENTITIES * KNOWN_ENTRY_SIZE];
    if (platform_.load(storage::KNOWN, knownBytes, sizeof(knownBytes), size)) {
        for (std::size_t at = 0; at + KNOWN_ENTRY_SIZE <= size; at += KNOWN_ENTRY_SIZE) {
            known[knownCount].nodeId = detail::readUint16(knownBytes + at);
            known[knownCount].recordVersion = detail::readUint16(knownBytes + at + 2);
            known[knownCount].roles = knownBytes[at + 4];
            ++knownCount;
        }
    }
    StaticCounterRecord counters[LMCP_MAX_STATIC_COUNTERS]{};
    std::uint8_t staticBytes[LMCP_MAX_STATIC_COUNTERS * STATIC_ENTRY_SIZE];
    if (platform_.load(storage::STATIC, staticBytes, sizeof(staticBytes), size)) {
        for (std::size_t at = 0, i = 0; at + STATIC_ENTRY_SIZE <= size; at += STATIC_ENTRY_SIZE, ++i) {
            counters[i] = {detail::readUint16(staticBytes + at), detail::readUint16(staticBytes + at + 2),
                           detail::readUint16(staticBytes + at + 4),
                           detail::readUint32(staticBytes + at + 6), true};
        }
    }
    loadNames();

    // Derive waits from the radio's time on air. See §3.5.
    const std::uint32_t largest = platform_.timeOnAir(MAX_PACKET_SIZE);
    if (settings_.forwardDelay == 0) settings_.forwardDelay = largest;
    if (settings_.routeWait == 0)
        settings_.routeWait = settings_.hopLimit *
            (settings_.forwardDelay + platform_.timeOnAir(22) + platform_.timeOnAir(20) +
             largest + 2 * PROCESSING_MS);
    if (settings_.authenticationWait == 0)
        settings_.authenticationWait = settings_.hopLimit *
            (platform_.timeOnAir(AUTHREP_BODY_SIZE + HEADER_SIZE) + largest + PROCESSING_MS) +
            2 * PROCESSING_MS;
    // The data and its ACK each cross every hop, with hop retries. See §7.1.
    if (settings_.confirmWait == 0)
        settings_.confirmWait = settings_.hopAttempts * 2u * settings_.hopLimit *
            (largest + platform_.timeOnAir(19) + PROCESSING_MS);
    if (settings_.confirmAttempts == 0) settings_.confirmAttempts = 1;
    if (settings_.sessionRenewal == 0) settings_.sessionRenewal = settings_.sessionLifetime / 10;
    if (settings_.sessionRenewal >= settings_.sessionLifetime) return BeginResult::InvalidSettings;
    // One packet with its hop retries, across every hop. See §4.3.1.
    if (settings_.sessionGrace == 0)
        settings_.sessionGrace = settings_.hopAttempts * settings_.hopLimit *
            (largest + platform_.timeOnAir(19) + PROCESSING_MS);
    if (settings_.sessionGrace >= settings_.sessionRenewal) return BeginResult::InvalidSettings;

    std::uint8_t position[2];
    const bool resumes = platform_.load(storage::PACKET_POSITION, position, sizeof(position), size) &&
                         size == sizeof(position);

    core_ = new (coreStorage_) detail::StackCore(*this, record, key, root, known, knownCount, counters,
                                                 sequence, settings_);
    std::memset(key, 0, sizeof(key));
    // The responder waits for every AUTHO the initiator may send. See §4.2.
    core_->node.setResponderWait((settings_.authenticationAttempts + 1u) * settings_.authenticationWait);
    const bool nodeStarted = resumes
        ? core_->node.start(platform_.now(), settings_.duplicateRetention,
                            detail::readUint16(position), &Stack::savePacketPosition)
        : core_->node.start(platform_.now(), settings_.duplicateRetention);
    if (!nodeStarted) {
        core_->~StackCore();
        core_ = nullptr;
        return BeginResult::InvalidSettings;
    }
    core_->monitor.start(platform_.now());
    if (settings_.monitoring)
        core_->messenger.offer(HEALTH_TOPIC, nullptr, &Stack::publishHealth, this, &Stack::administratorOnly);
    return BeginResult::Ok;
}

// Network monitoring. See §9.
bool Stack::publishHealth(void* context, std::uint16_t, std::uint8_t* update,
                          std::size_t capacity, std::size_t& size) {
    return static_cast<Stack*>(context)->healthReport(update, capacity, size);
}

// Reports reveal the network's layout, so only administrators get them. See §9.2.
bool Stack::administratorOnly(void* context, std::uint16_t subscriber) {
    const Stack& stack = *static_cast<Stack*>(context);
    const KnownIdentity* known = stack.core_->identities.find(subscriber);
    return known != nullptr && (known->roles & ROLE_ADMINISTRATOR) != 0;
}

bool Stack::healthReport(std::uint8_t* buffer, std::size_t capacity, std::size_t& size) {
    if (core_ == nullptr) return false;
    if (capacity > MAX_MESSAGE_CONTENT_SIZE) capacity = MAX_MESSAGE_CONTENT_SIZE;
    return core_->monitor.writeReport(platform_.now(), core_->routes, LMCP_MAX_ROUTES, buffer, capacity, size);
}

const Monitor* Stack::monitor() const { return core_ != nullptr ? &core_->monitor : nullptr; }

bool Stack::transmit(const OutgoingPacket& packet) {
    if (!platform_.transmit(packet.bytes, packet.size)) return false;
    core_->monitor.transmitted(platform_.timeOnAir(packet.size));
    return true;
}

bool Stack::started() const { return core_ != nullptr; }

bool Stack::setMinimumRouteSnr(std::int16_t quarterDb) {
    if (core_ != nullptr) return false;
    settings_.minimumRouteSnr = quarterDb;
    return true;
}
std::uint16_t Stack::nodeId() const { return core_ != nullptr ? core_->record.nodeId : 0; }
std::uint16_t Stack::networkId() const { return core_ != nullptr ? core_->record.networkId : 0; }
Node* Stack::node() { return core_ != nullptr ? &core_->node : nullptr; }

void Stack::onEvent(StackEvents events, void* context) {
    events_ = events;
    eventContext_ = context;
}

// Stored as repeated entries: Node ID (uint16), name length (uint8), name bytes.
void Stack::loadNames() {
    std::uint8_t bytes[LMCP_MAX_NAMES * 19];
    std::size_t size = 0;
    nameCount_ = 0;
    if (!platform_.load(storage::NAMES, bytes, sizeof(bytes), size)) return;
    for (std::size_t at = 0; at + 3 <= size && nameCount_ < LMCP_MAX_NAMES;) {
        const std::uint16_t id = detail::readUint16(bytes + at);
        const std::size_t length = bytes[at + 2];
        if (length == 0 || length > 16 || at + 3 + length > size) return;
        Name& name = names_[nameCount_++];
        name.id = id;
        for (std::size_t i = 0; i < length; ++i) name.text[i] = lower(static_cast<char>(bytes[at + 3 + i]));
        name.text[length] = '\0';
        at += 3 + length;
    }
}

std::uint16_t Stack::idOf(const char* name) const {
    if (name == nullptr) return 0;
    for (std::size_t i = 0; i < nameCount_; ++i)
        if (sameName(names_[i].text, name)) return names_[i].id;
    return 0;
}

const char* Stack::nameOf(std::uint16_t id) const {
    for (std::size_t i = 0; i < nameCount_; ++i)
        if (names_[i].id == id) return names_[i].text;
    return nullptr;
}

std::size_t Stack::nameCount() const { return nameCount_; }

const char* Stack::nameAt(std::size_t index, std::uint16_t& id) const {
    if (index >= nameCount_) return nullptr;
    id = names_[index].id;
    return names_[index].text;
}

bool Stack::broadcastIdentity(const std::uint8_t* bytes, std::size_t size) {
    IdentityRecord record{};
    OutgoingPacket packet{};
    return core_ != nullptr && bytes != nullptr && size == IDENTITY_RECORD_SIZE &&
           readIdentityRecord(bytes, size, record) &&
           core_->node.broadcastIdentityUpdate(record, platform_.now(), packet) && enqueue(packet, 0);
}

bool Stack::ignore(std::uint16_t id) { return core_ != nullptr && core_->node.ignore(id); }
void Stack::stopIgnoring() { if (core_ != nullptr) core_->node.stopIgnoring(); }

// Storage callbacks.
bool Stack::randomThunk(void* context, std::uint8_t* buffer, std::size_t size) {
    return static_cast<Stack*>(context)->platform_.randomBytes(buffer, size);
}

bool Stack::saveSequence(void* context, std::uint32_t value) {
    std::uint8_t bytes[4];
    detail::writeUint32(bytes, value);
    return static_cast<Stack*>(context)->platform_.save(storage::SEQUENCE, bytes, sizeof(bytes));
}

bool Stack::savePacketPosition(void* context, std::uint16_t resumeAt) {
    std::uint8_t bytes[2];
    detail::writeUint16(bytes, resumeAt);
    return static_cast<Stack*>(context)->platform_.save(storage::PACKET_POSITION, bytes, sizeof(bytes));
}

bool Stack::saveIdentity(void* context, const IdentityRecord& record) {
    std::uint8_t bytes[IDENTITY_RECORD_SIZE];
    return writeIdentityRecord(record, bytes, sizeof(bytes)) &&
           static_cast<Stack*>(context)->platform_.save(storage::IDENTITY, bytes, sizeof(bytes));
}

// The store has already updated its entry; save the whole table.
bool Stack::saveKnown(void* context, const KnownIdentity&) {
    auto& stack = *static_cast<Stack*>(context);
    std::uint8_t bytes[LMCP_MAX_IDENTITIES * KNOWN_ENTRY_SIZE];
    std::size_t size = 0;
    for (const KnownIdentity& entry : stack.core_->known) {
        if (entry.nodeId == 0) continue;
        detail::writeUint16(bytes + size, entry.nodeId);
        detail::writeUint16(bytes + size + 2, entry.recordVersion);
        bytes[size + 4] = entry.roles;
        size += KNOWN_ENTRY_SIZE;
    }
    return stack.platform_.save(storage::KNOWN, bytes, size);
}

// Called before the route state updates its entry, so keep a saved copy.
bool Stack::saveStaticCounter(void* context, std::uint16_t administrator, std::uint16_t source,
                              std::uint16_t destination, std::uint32_t counter) {
    auto& stack = *static_cast<Stack*>(context);
    if (source == 0 && destination == 0) return false;  // this node is not an administrator here
    StaticCounterRecord* entry = nullptr;
    for (StaticCounterRecord& record : stack.core_->savedCounters) {
        if (record.valid && record.administratorId == administrator &&
            record.sourceId == source && record.destinationId == destination) { entry = &record; break; }
        if (!record.valid && entry == nullptr) entry = &record;
    }
    if (entry == nullptr) return false;
    const StaticCounterRecord previous = *entry;
    *entry = {administrator, source, destination, counter, true};
    std::uint8_t bytes[LMCP_MAX_STATIC_COUNTERS * STATIC_ENTRY_SIZE];
    std::size_t size = 0;
    for (const StaticCounterRecord& record : stack.core_->savedCounters) {
        if (!record.valid) continue;
        detail::writeUint16(bytes + size, record.administratorId);
        detail::writeUint16(bytes + size + 2, record.sourceId);
        detail::writeUint16(bytes + size + 4, record.destinationId);
        detail::writeUint32(bytes + size + 6, record.counter);
        size += STATIC_ENTRY_SIZE;
    }
    if (stack.platform_.save(storage::STATIC, bytes, size)) return true;
    *entry = previous;
    return false;
}

bool Stack::messengerTransmit(void* context, const OutgoingPacket& packet) {
    auto& stack = *static_cast<Stack*>(context);
    if (packet.size >= HEADER_SIZE)
        stack.noteActivity(detail::readUint16(packet.bytes + 6), stack.platform_.now());
    return stack.enqueue(packet, 0);
}

void Stack::messengerEvent(void* context, const MessageEvent& event) {
    auto& stack = *static_cast<Stack*>(context);
    // No answer over an existing session: the peer may have lost it, for
    // example by restarting, so authenticate again. See §4.3.1.
    if ((event.type == MessageEventType::RequestTimedOut ||
         event.type == MessageEventType::SubscriptionTimedOut) &&
        stack.core_ != nullptr && stack.core_->node.sessionWith(event.peer) != nullptr &&
        stack.missedAnswer(event.peer, stack.platform_.now()))
        stack.reconnect(event.peer, true);
    if (stack.events_ == nullptr) return;
    StackEvent out{};
    out.type = StackEventType::Message;
    out.peer = event.peer;
    out.message = &event;
    stack.events_(stack.eventContext_, out);
}

void Stack::emit(StackEventType type, std::uint16_t peer, const std::uint8_t* data,
                 std::size_t size, SendError error) {
    if (events_ == nullptr) return;
    StackEvent event{};
    event.type = type;
    event.peer = peer;
    event.data = data;
    event.size = size;
    event.error = error;
    events_(eventContext_, event);
}

std::uint32_t Stack::randomBelow(std::uint32_t limit) {
    if (limit == 0) return 0;
    std::uint8_t bytes[4]{};
    if (!platform_.randomBytes(bytes, sizeof(bytes))) return limit / 2;
    return detail::readUint32(bytes) % limit;
}

// Transmit queue.
bool Stack::enqueue(const OutgoingPacket& packet, std::uint32_t delay) {
    if (packet.size == 0 || packet.size > MAX_PACKET_SIZE) return false;
    for (Queued& item : queue_) {
        if (item.active) continue;
        item.packet = packet;
        item.notBefore = platform_.now() + delay;
        item.active = true;
        return true;
    }
    if (core_ != nullptr) ++core_->monitor.counters().otherDrops;  // queue full
    return false;
}

std::size_t Stack::queuedPackets() const {
    std::size_t count = 0;
    for (const Queued& item : queue_) count += item.active ? 1 : 0;
    return count;
}

bool Stack::queuedAuthentication(std::uint16_t peer) const {
    for (const Queued& item : queue_)
        if (item.active && typeOf(item.packet) == MessageType::AUTHA &&
            detail::readUint16(item.packet.bytes + 6) == peer) return true;
    return false;
}

// A forward of the same packet is already waiting. See §5.6.2.
bool Stack::queuedForward(const std::uint8_t* packet, std::size_t size) const {
    if (size < HEADER_SIZE) return false;
    for (const Queued& item : queue_) {
        if (!item.active || item.packet.size < HEADER_SIZE) continue;
        if (item.packet.bytes[1] == packet[1] &&
            std::memcmp(item.packet.bytes + 4, packet + 4, 2) == 0 &&     // Source ID
            std::memcmp(item.packet.bytes + 13, packet + 13, 2) == 0)     // Packet ID
            return true;
    }
    return false;
}

bool Stack::sendNow(const OutgoingPacket& packet, std::uint32_t now) {
    if (!transmit(packet)) return false;
    const MessageType type = typeOf(packet);
    const bool hopAcked = type == MessageType::DATA || type == MessageType::RREP ||
                          type == MessageType::PING || type == MessageType::PONG;
    if (hopAcked && core_->node.rememberSent(packet)) {
        awaitingHop_ = true;
        hopAttempt_ = 1;
        hopNextHop_ = detail::readUint16(packet.bytes + 8);
        hopHeard_ = false;
        core_->monitor.hopSent(hopNextHop_, now);
        // The next hop's forward is the same size, so wait for that too. See §5.3.3.
        hopWaitFor_ = settings_.hopWait != 0 ? settings_.hopWait
            : 2 * platform_.timeOnAir(packet.size) + platform_.timeOnAir(19) +
              platform_.timeOnAir(MAX_PACKET_SIZE) + PROCESSING_MS;
        hopDeadline_ = now + hopWait();
    }
    return true;
}

void Stack::runQueue(std::uint32_t now) {
    if (!timeReached(now, channelRetryAt_)) return;
    // Oldest due packet first. A packet that needs a hop acknowledgement
    // waits while another one is outstanding.
    Queued* next = nullptr;
    for (Queued& item : queue_) {
        if (!item.active || !timeReached(now, item.notBefore)) continue;
        const MessageType type = typeOf(item.packet);
        const bool hopAcked = (type == MessageType::DATA || type == MessageType::RREP ||
                               type == MessageType::PING || type == MessageType::PONG) &&
                              detail::readUint16(item.packet.bytes + 6) != 0xffff;
        if (hopAcked && awaitingHop_) continue;
        if (next == nullptr || static_cast<std::int32_t>(item.notBefore - next->notBefore) < 0)
            next = &item;
    }
    if (next == nullptr) return;
    if (platform_.channelBusy()) {
        ++core_->monitor.counters().channelBusy;
        // Wait a random time before checking again. See §3.5.
        channelRetryAt_ = now + 20 + randomBelow(platform_.timeOnAir(MAX_PACKET_SIZE) / 2 + 1);
        return;
    }
    if (sendNow(next->packet, now)) {
        next->active = false;
        transmitFailures_ = 0;
        return;
    }
    // A packet the radio keeps refusing is dropped, so it cannot hold up the
    // packets behind it. Its message fails as if the packet was lost.
    if (++transmitFailures_ >= MAX_TRANSMIT_FAILURES) {
        next->active = false;
        transmitFailures_ = 0;
    }
    channelRetryAt_ = now + 50;
}

// Two nodes whose packets collided at a relay would retry at the same moment
// and collide again, and nodes out of each other's range cannot hear that the
// channel is busy. A random part of up to one largest packet keeps them apart.
std::uint32_t Stack::hopWait() {
    return hopWaitFor_ + randomBelow(platform_.timeOnAir(MAX_PACKET_SIZE) + 1);
}

void Stack::runHopWait(std::uint32_t now) {
    if (!awaitingHop_ || !timeReached(now, hopDeadline_)) return;
    OutgoingPacket retry{};
    if (hopAttempt_ < settings_.hopAttempts && core_->node.retryPending(retry)) {
        if (platform_.channelBusy()) {
            ++core_->monitor.counters().channelBusy;
            hopDeadline_ = now + 20 + randomBelow(platform_.timeOnAir(MAX_PACKET_SIZE) / 2 + 1);
            return;
        }
        if (transmit(retry)) {
            ++hopAttempt_;
            core_->monitor.hopRetransmitted(hopNextHop_, now);
        }
        hopDeadline_ = now + hopWait();
        return;
    }
    // No hop acknowledgement: drop the packet. If the next hop was heard
    // meanwhile and its last packet got through, this was a collision and
    // the route stays. Otherwise the next hop is unreachable. See §6.4.
    PacketHeader header{};
    const bool own = core_->node.retryPending(retry) && readHeader(retry.bytes, retry.size, header) &&
                     header.sourceId == core_->record.nodeId;
    const bool collision = hopHeard_ && !lastHopFailed(hopNextHop_);
    setHopFailed(hopNextHop_, true);
    core_->node.failPending(collision);
    awaitingHop_ = false;
    core_->monitor.hopFailed(hopNextHop_, now);
    if (own) {
        core_->messenger.dropSubscriber(header.destinationId);
        emit(StackEventType::SendFailed, header.destinationId, nullptr, 0, SendError::NoRoute);
        // A confirmed send or ping to that peer cannot be answered now.
        if (delivery_.active && delivery_.sent && delivery_.peer == header.destinationId) {
            core_->node.abandonDeliveryWait();
            finish(delivery_, StackEventType::Delivery, CheckResult::Failed, SendError::NoRoute, now);
        }
        if (ping_.active && ping_.sent && ping_.peer == header.destinationId) {
            core_->node.abandonPingWait();
            finish(ping_, StackEventType::Pong, CheckResult::Failed, SendError::NoRoute, now);
        }
    }
}

bool Stack::lastHopFailed(std::uint16_t nextHop) const {
    for (std::uint16_t id : failedHops_)
        if (id == nextHop) return true;
    return false;
}

// A full list forgets its oldest entry; that next hop's next failure then
// counts as its first.
void Stack::setHopFailed(std::uint16_t nextHop, bool failed) {
    const std::size_t count = sizeof(failedHops_) / sizeof(failedHops_[0]);
    for (std::size_t i = 0; i < count; ++i)
        if (failedHops_[i] == nextHop) {
            if (failed) return;
            for (std::size_t j = i; j + 1 < count; ++j) failedHops_[j] = failedHops_[j + 1];
            failedHops_[count - 1] = 0;
            return;
        }
    if (!failed || nextHop == 0) return;
    for (std::size_t j = count - 1; j > 0; --j) failedHops_[j] = failedHops_[j - 1];
    failedHops_[0] = nextHop;
}

// Routes and sessions.
Stack::Link* Stack::link(std::uint16_t peer, bool create) {
    Link* free = nullptr;
    for (Link& entry : links_) {
        if (entry.active && entry.peer == peer) return &entry;
        if (!entry.active && free == nullptr) free = &entry;
    }
    if (!create || free == nullptr) return nullptr;
    *free = {peer, LinkState::Idle, 0, 0, 0, false, true};
    return free;
}

bool Stack::ready(std::uint16_t peer) {
    if (core_ == nullptr) return false;
    const Session* session = core_->node.sessionWith(peer);
    return session != nullptr && session->isActive() && core_->node.routes().select(peer) != nullptr;
}

bool Stack::isConnected(std::uint16_t peer) { return ready(peer); }

bool Stack::wait(Operation operation, std::uint16_t peer, const char* topic,
                 const std::uint8_t* content, std::size_t size,
                 std::uint32_t interval, std::uint32_t lease) {
    if (core_ == nullptr || peer == 0 || peer == 0xffff || peer == core_->record.nodeId ||
        size > MAX_APPLICATION_DATA_SIZE || (size != 0 && content == nullptr)) return false;
    // A confirmed send or ping is tracked from here until its one outcome event.
    Check* check = checkFor(operation);
    if (check != nullptr) {
        if (check->active) return false;
        *check = {peer, 0, 0, false, true};
    }
    const bool accepted = queueOrPerform(operation, peer, topic, content, size, interval, lease);
    if (!accepted && check != nullptr) check->active = false;
    return accepted;
}

bool Stack::queueOrPerform(Operation operation, std::uint16_t peer, const char* topic,
                           const std::uint8_t* content, std::size_t size,
                           std::uint32_t interval, std::uint32_t lease) {
    Waiting job{};
    job.operation = operation;
    job.peer = peer;
    job.topic = topic;
    job.interval = interval;
    job.lease = lease;
    if (size != 0) std::memcpy(job.content, content, size);
    job.size = size;
    job.active = true;
    if (ready(peer)) return perform(job);
    if (link(peer, true) == nullptr) return false;
    for (Waiting& entry : waiting_) {
        if (entry.active) continue;
        entry = job;
        return true;
    }
    return false;
}

Stack::Check* Stack::checkFor(Operation operation) {
    if (operation == Operation::SendConfirmed || operation == Operation::SendConfirmedUnreliable)
        return &delivery_;
    if (operation == Operation::Ping) return &ping_;
    return nullptr;
}

bool Stack::perform(const Waiting& job) {
    const std::uint32_t now = platform_.now();
    noteActivity(job.peer, now);
    switch (job.operation) {
    case Operation::Send:
    case Operation::SendUnreliable: {
        OutgoingPacket packet{};
        return core_->node.sendData(job.peer, job.content, job.size,
                                    job.operation == Operation::Send, false, now, packet) &&
               enqueue(packet, 0);
    }
    case Operation::SendConfirmed:
    case Operation::SendConfirmedUnreliable: {
        OutgoingPacket packet{};
        if (!core_->node.sendData(job.peer, job.content, job.size,
                                  job.operation == Operation::SendConfirmed, true, now, packet))
            return false;
        if (!enqueue(packet, 0)) {
            core_->node.abandonDeliveryWait();
            return false;
        }
        deliveryPacket_ = packet;
        deliveryRepeats_ = 0;
        delivery_ = {job.peer, now, now + settings_.confirmWait / settings_.confirmAttempts, true, true};
        return true;
    }
    case Operation::Ping: {
        OutgoingPacket packet{};
        if (!core_->node.sendPing(job.peer, now, packet)) return false;
        if (!enqueue(packet, 0)) {
            core_->node.abandonPingWait();
            return false;
        }
        ping_ = {job.peer, now, now + settings_.confirmWait, true, true};
        return true;
    }
    case Operation::Request:
        return core_->messenger.request(job.peer, job.topic, job.content, job.size, now);
    case Operation::Subscribe:
        return core_->messenger.subscribe(job.peer, job.topic, job.interval, job.lease, now);
    case Operation::Unsubscribe:
        return core_->messenger.unsubscribe(job.peer, job.topic, now);
    }
    return false;
}

bool Stack::send(std::uint16_t peer, const std::uint8_t* data, std::size_t size, bool reliable) {
    return wait(reliable ? Operation::Send : Operation::SendUnreliable, peer, nullptr, data, size, 0, 0);
}

bool Stack::sendConfirmed(std::uint16_t peer, const std::uint8_t* data, std::size_t size, bool reliable) {
    return wait(reliable ? Operation::SendConfirmed : Operation::SendConfirmedUnreliable,
                peer, nullptr, data, size, 0, 0);
}

bool Stack::ping(std::uint16_t peer) { return wait(Operation::Ping, peer, nullptr, nullptr, 0, 0, 0); }

void Stack::finish(Check& check, StackEventType type, CheckResult result, SendError error,
                   std::uint32_t now) {
    if (!check.active) return;
    const std::uint16_t peer = check.peer;
    const std::uint32_t roundTrip = check.sent ? now - check.sentAt : 0;
    check.active = false;
    if (events_ == nullptr) return;
    StackEvent event{};
    event.type = type;
    event.peer = peer;
    event.error = error;
    event.result = result;
    event.roundTrip = result == CheckResult::Ok ? roundTrip : 0;
    events_(eventContext_, event);
}

void Stack::runChecks(std::uint32_t now) {
    // No answer in time: delivery is unknown, and the session may be broken,
    // so authenticate again. See §4.3.1 and §7.1.
    if (delivery_.active && delivery_.sent && timeReached(now, delivery_.deadline) &&
        deliveryRepeats_ + 1u < settings_.confirmAttempts && core_->node.sessionWith(delivery_.peer) != nullptr) {
        // The data or its ACK was lost. Send the same packet again: the
        // destination delivers it once and answers each copy. See §7.1.
        if (enqueue(deliveryPacket_, 0)) ++deliveryRepeats_;
        else deliveryRepeats_ = settings_.confirmAttempts;
        delivery_.deadline = now + settings_.confirmWait / settings_.confirmAttempts;
    }
    if (delivery_.active && delivery_.sent && timeReached(now, delivery_.deadline)) {
        core_->node.abandonDeliveryWait();
        const std::uint16_t peer = delivery_.peer;
        finish(delivery_, StackEventType::Delivery, CheckResult::NoAnswer, SendError::None, now);
        if (missedAnswer(peer, now)) reconnect(peer, true);
    }
    if (ping_.active && ping_.sent && timeReached(now, ping_.deadline)) {
        core_->node.abandonPingWait();
        const std::uint16_t peer = ping_.peer;
        finish(ping_, StackEventType::Pong, CheckResult::NoAnswer, SendError::None, now);
        if (missedAnswer(peer, now)) reconnect(peer, true);
    }
}

void Stack::noteActivity(std::uint16_t peer, std::uint32_t now) {
    if (peer == 0 || peer == 0xffff) return;
    Activity* slot = nullptr;  // a free entry, or else the least recently used one
    for (Activity& entry : activity_) {
        if (entry.active && entry.peer == peer) {
            entry.last = now;
            return;
        }
        const bool better = slot == nullptr || (slot->active && !entry.active) ||
            (slot->active && entry.active && static_cast<std::int32_t>(entry.last - slot->last) < 0);
        if (better) slot = &entry;
    }
    *slot = {peer, now, 0, true, 0};
}

// One exchange got no answer. A peer that lost its session, for example by
// restarting, answers nothing, so the next exchange fails too. One answer lost
// on a busy channel is not worth a route discovery and a new authentication,
// which load the channel further, so only the second miss in a row counts.
bool Stack::missedAnswer(std::uint16_t peer, std::uint32_t now) {
    noteActivity(peer, now);
    for (Activity& entry : activity_) {
        if (!entry.active || entry.peer != peer) continue;
        if (++entry.unanswered < 2) return false;
        entry.unanswered = 0;
        return true;
    }
    return true;
}

void Stack::answered(std::uint16_t peer) {
    for (Activity& entry : activity_)
        if (entry.active && entry.peer == peer) entry.unanswered = 0;
}

void Stack::reconnect(std::uint16_t peer, bool unanswered) {
    if (link(peer, false) != nullptr) return;  // already connecting
    Link* entry = link(peer, true);
    if (entry == nullptr) return;  // no free link: the next send connects
    entry->renewing = core_->node.sessionWith(peer) != nullptr;
    // A peer that lost its session drops our packets without a hop
    // acknowledgement, so the relay before it may have removed its route.
    // Finding the route again repairs the route on every relay. See §6.4.
    if (unanswered) core_->node.routes().remove(peer, RouteType::Dynamic);
}

void Stack::runSessions(std::uint32_t now) {
    Node& node = core_->node;
    // Renew a session in use before it expires. Only the node that started it
    // does, so the two nodes do not both authenticate. See §4.3.1.
    for (Activity& entry : activity_) {
        if (!entry.active) continue;
        Session* session = node.sessionWith(entry.peer);
        std::uint32_t expiry = 0;
        if (session == nullptr || !session->isInitiator() || !session->expiryTime(expiry)) continue;
        if (now - entry.last > settings_.sessionLifetime / 2) continue;  // not in use
        if (!timeReached(now, expiry - settings_.sessionRenewal) || entry.renewedFor == expiry) continue;
        entry.renewedFor = expiry;
        reconnect(entry.peer);
    }
    // Keep subscriptions alive: reconnect when a renewal is due but there is
    // no session or route, or when a renewal got no answer. See §8.4.
    for (SubscriberSubscription& entry : core_->subscribed) {
        if (!entry.active || !entry.started) continue;
        if (entry.missedRenewal) {
            entry.missedRenewal = false;
            reconnect(entry.peer, true);
        } else if (!entry.awaitingResponse && timeReached(now, entry.renewAt) && !ready(entry.peer)) {
            reconnect(entry.peer);
        }
    }
    // The same for the subscriptions this node publishes to: an update is due
    // but cannot be sent, so connect again rather than skip updates until the
    // subscriber renews. See §8.4.
    for (PublisherSubscription& entry : core_->published) {
        if (entry.active && timeReached(now, entry.nextPublish) && !ready(entry.subscriber))
            reconnect(entry.subscriber);
    }
}

bool Stack::offer(const char* topic, RequestHandler onRequest, PublishHandler onPublish, void* context) {
    // lmcp.health is reserved for network monitoring, even when it is off. See §9.2.
    if (topic == nullptr || topicId(topic) == HEALTH_TOPIC_ID) return false;
    return core_ != nullptr && core_->messenger.offer(topic, onRequest, onPublish, context);
}

bool Stack::request(std::uint16_t peer, const char* topic, const std::uint8_t* content, std::size_t size) {
    return topic != nullptr && size <= MAX_MESSAGE_CONTENT_SIZE &&
           wait(Operation::Request, peer, topic, content, size, 0, 0);
}

bool Stack::subscribe(std::uint16_t peer, const char* topic, std::uint32_t interval, std::uint32_t lease) {
    return topic != nullptr && wait(Operation::Subscribe, peer, topic, nullptr, 0, interval, lease);
}

bool Stack::unsubscribe(std::uint16_t peer, const char* topic) {
    return topic != nullptr && wait(Operation::Unsubscribe, peer, topic, nullptr, 0, 0, 0);
}

void Stack::fail(std::uint16_t peer, SendError error) {
    const std::uint32_t now = platform_.now();
    for (Waiting& job : waiting_) {
        if (!job.active || job.peer != peer) continue;
        job.active = false;
        if (Check* check = checkFor(job.operation))
            finish(*check, job.operation == Operation::Ping ? StackEventType::Pong : StackEventType::Delivery,
                   CheckResult::Failed, error, now);
        else
            emit(StackEventType::SendFailed, peer, nullptr, 0, error);
    }
    if (Link* entry = link(peer, false)) entry->active = false;
}

void Stack::connected(std::uint16_t peer) {
    const std::uint32_t now = platform_.now();
    Link* entry = link(peer, false);
    const bool renewed = entry != nullptr && entry->renewing;
    if (entry != nullptr) entry->active = false;
    if (!renewed) emit(StackEventType::Connected, peer);
    // Subscriptions with this peer renew at once on the new session.
    core_->messenger.renewNow(peer, now);
    for (Waiting& job : waiting_) {
        if (!job.active || job.peer != peer) continue;
        job.active = false;
        if (perform(job)) continue;
        const bool data = job.operation != Operation::Request && job.operation != Operation::Subscribe &&
                          job.operation != Operation::Unsubscribe;
        const SendError error = data ? core_->node.lastSendError() : core_->messenger.lastSendError();
        if (Check* check = checkFor(job.operation))
            finish(*check, job.operation == Operation::Ping ? StackEventType::Pong : StackEventType::Delivery,
                   CheckResult::Failed, error, now);
        else
            emit(StackEventType::SendFailed, peer, nullptr, 0, error);
    }
}

void Stack::runLinks(std::uint32_t now) {
    Node& node = core_->node;
    for (Link& entry : links_) {
        if (!entry.active) continue;
        const std::uint16_t peer = entry.peer;
        // A renewal whose old session expired meanwhile becomes a plain connect.
        if (entry.renewing && node.sessionWith(peer) == nullptr) entry.renewing = false;
        if (!entry.renewing && ready(peer)) { connected(peer); continue; }
        if (node.routes().select(peer) == nullptr) {
            // The route went away during an authentication: that attempt
            // cannot finish, so start it again once the route is found.
            if (authenticatingPeer_ == peer) {
                node.cancelAuthentication();
                authenticatingPeer_ = 0;
            }
            // Find a route. See §6.2.
            if (entry.state == LinkState::Discovering && !timeReached(now, entry.deadline)) continue;
            if (entry.state == LinkState::Discovering && entry.attempts >= settings_.routeAttempts) {
                ++core_->monitor.counters().discoveryFailures;
                fail(peer, SendError::NoRoute);
                continue;
            }
            OutgoingPacket request{};
            if (!node.requestRoute(peer, settings_.hopLimit, now, request)) {
                if (node.lastSendError() != SendError::NotReady) fail(peer, node.lastSendError());
                continue;
            }
            enqueue(request, 0);
            if (entry.state != LinkState::Discovering) ++core_->monitor.counters().routeDiscoveries;
            entry.attempts = entry.state == LinkState::Discovering ? entry.attempts + 1 : 1;
            entry.state = LinkState::Discovering;
            entry.deadline = now + settings_.routeWait;
            continue;
        }
        // Authenticate, one peer at a time. See §4.2.
        if (authenticatingPeer_ != 0 && authenticatingPeer_ != peer) continue;
        if (authenticatingPeer_ == peer) {
            if (!timeReached(now, authenticationDeadline_)) continue;
            // This node gave way to the peer's own attempt and answered it. The
            // peer retries its AUTHO, so keep waiting for that. See §4.2.
            if (node.respondingTo(peer, now)) {
                authenticationDeadline_ = now + settings_.authenticationWait;
                continue;
            }
            OutgoingPacket retry{};
            if (sentAutho_ && authenticationAttempt_ < settings_.authenticationAttempts &&
                node.retryAuthenticationFinish(retry)) {
                // The ACK for AUTHO was lost; send the same AUTHO. See §4.3.1.
                enqueue(retry, 0);
                entry.authenticationAttempts = ++authenticationAttempt_;
                authenticationDeadline_ = now + settings_.authenticationWait;
                continue;
            }
            node.cancelAuthentication();
            authenticatingPeer_ = 0;
            if (authenticationAttempt_ >= settings_.authenticationAttempts) {
                fail(peer, SendError::AuthenticationFailed);
                continue;
            }
            if (!sentAutho_ && !entry.renewing) {
                // No AUTHREP: the peer may have no route back to this node, for
                // example after relays dropped it. A new route discovery
                // rebuilds the route at every node on the path. See §6.3. A
                // renewal keeps its route: the old session still works over it.
                node.routes().remove(peer, RouteType::Dynamic);
                continue;
            }
        }
        OutgoingPacket start{};
        if (!node.beginAuthentication(peer, now, start)) {
            if (node.lastSendError() != SendError::NotReady) fail(peer, node.lastSendError());
            continue;
        }
        enqueue(start, 0);
        authenticationAttempt_ = ++entry.authenticationAttempts;
        entry.state = LinkState::Authenticating;
        authenticatingPeer_ = peer;
        sentAutho_ = false;
        authenticationDeadline_ = now + settings_.authenticationWait;
    }
}

void Stack::receive(const std::uint8_t* packet, std::size_t size, std::int16_t rssi, std::int8_t snr) {
    if (core_ == nullptr || packet == nullptr || size < HEADER_SIZE || size > MAX_PACKET_SIZE) return;
    const std::uint32_t now = platform_.now();
    Node& node = core_->node;
    OutgoingPacket outputs[2]{};
    std::uint8_t plaintext[MAX_ENCRYPTED_BODY_SIZE];
    // Every packet heard from another node of this network, also those for
    // another next hop, measures the link to its current sender. See §9.1.
    PacketHeader heard{};
    const bool measured = checkPacketFormat(packet, size, core_->record.networkId, heard) == PacketFormatResult::Ok &&
                          heard.currentSenderId != core_->record.nodeId && !node.isIgnoring(heard.currentSenderId);
    if (measured) {
        core_->monitor.heard(heard.currentSenderId, rssi, snr, now);
        if (awaitingHop_ && heard.currentSenderId == hopNextHop_) hopHeard_ = true;
        // Routes are built only from links that work. See §6.3.
        const MessageType type = static_cast<MessageType>(heard.messageType);
        std::int16_t recent = snr;
        core_->monitor.recentSnr(heard.currentSenderId, recent);
        if ((type == MessageType::RREQ || type == MessageType::RREP) &&
            settings_.minimumRouteSnr != ANY_ROUTE_SNR &&
            (snr < settings_.minimumRouteSnr || recent < settings_.minimumRouteSnr)) {
            ++core_->monitor.counters().otherDrops;
            return;
        }
    }
    const std::uint16_t sender = detail::readUint16(packet + 4);
    const bool hadSession = node.sessionWith(sender) != nullptr;
    const ReceiveOutcome outcome = node.receive(packet, size, now, queuedForward(packet, size),
                                                outputs, plaintext, sizeof(plaintext));
    if (outcome.check == ProcessResult::Ignored) return;
    if (outcome.check == ProcessResult::SecurityFailed || outcome.check == ProcessResult::TooOld ||
        outcome.check == ProcessResult::MissingSession)
        ++core_->monitor.counters().securityDrops;
    if (outcome.hopAcknowledged && awaitingHop_) {
        awaitingHop_ = false;
        setHopFailed(hopNextHop_, false);
    }
    const std::uint16_t source = detail::readUint16(packet + 4);
    for (std::uint8_t i = 0; i < outcome.outgoingCount; ++i) {
        const OutgoingPacket& out = outputs[i];
        const bool broadcast = out.size >= HEADER_SIZE && detail::readUint16(out.bytes + 6) == 0xffff;
        const bool forward = out.size >= HEADER_SIZE &&
            detail::readUint16(out.bytes + 4) != core_->record.nodeId;
        // Nodes that heard the same broadcast must not forward it at once. See §3.5.
        if (enqueue(out, broadcast && forward ? randomBelow(settings_.forwardDelay + 1) : 0) && forward)
            ++core_->monitor.counters().packetsForwarded;
        if (typeOf(out) == MessageType::AUTHO && source == authenticatingPeer_) sentAutho_ = true;
    }
    // The peer started its own attempt, which this node ignores because it has
    // the higher ID. Had the peer received this node's AUTHA it would have
    // answered it, so that AUTHA was lost: start again now rather than at the
    // timeout, when both nodes would give up together and repeat. See §4.2.
    if (outcome.authenticationIgnored && source == authenticatingPeer_ && !sentAutho_ &&
        !queuedAuthentication(source)) {
        node.cancelAuthentication();
        OutgoingPacket start{};
        if (node.beginAuthentication(source, now, start)) {
            enqueue(start, 0);
            authenticationDeadline_ = now + settings_.authenticationWait;
        } else {
            authenticatingPeer_ = 0;
        }
    }
    if (outcome.sessionEstablished) {
        if (Session* session = node.sessionWith(source)) {
            session->setExpiry(now + settings_.sessionLifetime);
            session->keepPreviousUntil(now + settings_.sessionGrace);
        }
        if (source == authenticatingPeer_) authenticatingPeer_ = 0;
        if (link(source, false) != nullptr) connected(source);
        else if (!hadSession) emit(StackEventType::Connected, source);  // not for a renewal
    }
    // Anything protected from the peer shows its session works.
    if (outcome.deliveryAcknowledged || outcome.pongReceived) answered(source);
    if (outcome.deliverData) answered(outcome.dataSource);
    if (outcome.deliveryAcknowledged && delivery_.active && delivery_.sent && source == delivery_.peer) {
        noteActivity(source, now);
        finish(delivery_, StackEventType::Delivery, CheckResult::Ok, SendError::None, now);
    }
    if (outcome.pongReceived && ping_.active && ping_.sent && source == ping_.peer) {
        noteActivity(source, now);
        finish(ping_, StackEventType::Pong, CheckResult::Ok, SendError::None, now);
    }
    if (outcome.deliverData) {
        noteActivity(outcome.dataSource, now);
        if (outcome.messaging)
            core_->messenger.receive(outcome.dataSource, plaintext + 1, outcome.dataSize, now);
        else
            emit(StackEventType::Data, outcome.dataSource, plaintext + 1, outcome.dataSize);
    }
    std::memset(plaintext, 0, sizeof(plaintext));
}

void Stack::poll() {
    if (core_ == nullptr) return;
    const std::uint32_t now = platform_.now();
    core_->node.expireSessions(now);
    runHopWait(now);
    runChecks(now);
    runSessions(now);
    runLinks(now);
    core_->messenger.poll(now);
    runQueue(now);
}

} // namespace LMCP
