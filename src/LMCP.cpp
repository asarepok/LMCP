#include "LMCP.h"
#include "internal/ByteOrder.h"

#include <cstring>

namespace LMCP {

Node::Node(std::uint16_t nodeId, std::uint16_t networkId,
           std::uint8_t initialHopLimit,
           RouteEntry* routeStorage, std::size_t routeCapacity,
           DuplicateRecord* duplicateStorage, std::size_t duplicateCapacity,
           std::uint32_t duplicateRetention, std::uint32_t retainedSequence,
           SaveSequence saveSequence, void* storageContext,
           Session* sessions, std::size_t sessionCount,
           VerifyControl verifyControl, void* verifyContext,
           AuthenticationAttempt* authentication, IdentityStore* identities,
           const std::uint8_t* rootPublicKey, IdentityRecord* ownIdentity,
           StaticRouteState* staticRoutes, SaveIdentity saveIdentity)
    : nodeId_(nodeId), networkId_(networkId), relayEnabled_(false),
      initialHopLimit_(initialHopLimit),
      routes_(routeStorage, routeCapacity),
      duplicates_(duplicateStorage, duplicateCapacity, duplicateRetention),
      sequence_(retainedSequence), saveSequence_(saveSequence), storageContext_(storageContext),
      ids_(), sessions_(sessions), sessionCount_(sessions == nullptr ? 0 : sessionCount),
      verifyControl_(verifyControl), verifyContext_(verifyContext),
      authentication_(authentication), identities_(identities), rootPublicKey_(rootPublicKey),
      ownIdentity_(ownIdentity), staticRoutes_(staticRoutes),
      authoBytes_{}, authoSize_(0), authoPacketId_(0), respondedAt_(0), responderWait_(DEFAULT_RESPONDER_WAIT_MS),
      deliveryHeader_{}, awaitingDelivery_(false), pingPacketId_(0), pingPeerId_(0),
      awaitingPong_(false),
      pendingBytes_{}, pending_(pendingBytes_, sizeof(pendingBytes_)),
      pendingHeader_{}, hasPending_(false), lastSendError_(SendError::None),
      saveIdentity_(saveIdentity), storageFailed_(false), ignored_{}, ignoredCount_(0) {}

bool Node::ignore(std::uint16_t nodeId) {
    if (nodeId == nodeId_ || nodeId == 0 || nodeId == 0xffff) return false;
    if (isIgnoring(nodeId)) return true;
    if (ignoredCount_ == MAX_IGNORED_NODES) return false;
    ignored_[ignoredCount_++] = nodeId;
    return true;
}

void Node::stopIgnoring() { ignoredCount_ = 0; }

bool Node::isIgnoring(std::uint16_t nodeId) const {
    for (std::size_t i = 0; i < ignoredCount_; ++i)
        if (ignored_[i] == nodeId) return true;
    return false;
}

std::size_t Node::ignoredCount() const { return ignoredCount_; }

bool Node::start(std::uint32_t now, std::uint32_t packetIdReuseWait) {
    return start(now, packetIdReuseWait, 0, nullptr);
}

bool Node::start(std::uint32_t now, std::uint32_t packetIdReuseWait, std::uint16_t savedPosition,
                 SavePacketPosition savePosition) {
    // A separate copy would keep authenticating with roles replaced by MODI.
    if (authentication_ != nullptr &&
        (ownIdentity_ == nullptr || &authentication_->identityRecord() != ownIdentity_)) return false;
    if (initialHopLimit_ == 0) return false;
    const bool idsStarted = savePosition != nullptr
        ? ids_.resume(now, packetIdReuseWait, savedPosition, savePosition, storageContext_)
        : ids_.start(now, packetIdReuseWait);
    if (!idsStarted) return false;
    relayEnabled_ = ownIdentity_ != nullptr && rootPublicKey_ != nullptr &&
                    ownIdentity_->nodeId == nodeId_ && ownIdentity_->networkId == networkId_ &&
                    verifyIdentityRecord(*ownIdentity_, rootPublicKey_) &&
                    (ownIdentity_->roles & ROLE_RELAY) != 0;
    return true;
}

bool Node::allocateId(std::uint32_t now, std::uint16_t& id) {
    if (ids_.allocate(now, id)) return true;
    lastSendError_ = ids_.saveFailed() ? SendError::StorageFailed : SendError::NotReady;
    return false;
}

bool Node::takeStorageFailure() {
    const bool identitiesFailed = identities_ != nullptr && identities_->takeSaveFailure();
    const bool failed = storageFailed_ || identitiesFailed;
    storageFailed_ = false;
    return failed;
}

Session* Node::sessionWith(std::uint16_t peerId) {
    for (std::size_t i = 0; i < sessionCount_; ++i)
        if (sessions_[i].matchesPeer(networkId_, nodeId_, peerId)) return &sessions_[i];
    return nullptr;
}

void Node::expireSessions(std::uint32_t now) {
    for (std::size_t i = 0; i < sessionCount_; ++i) sessions_[i].expireIfDue(now);
}

Session* Node::slotForAuthentication(std::uint16_t peerId) {
    if (Session* current = sessionWith(peerId)) return current;
    for (std::size_t i = 0; i < sessionCount_; ++i)
        if (!sessions_[i].isActive()) return &sessions_[i];
    return nullptr;
}

// The caller verified the record and that it is newer. See §4.1.2.
void Node::applyOwnIdentity(const IdentityRecord& record) {
    *ownIdentity_ = record;
    relayEnabled_ = (record.roles & ROLE_RELAY) != 0;
    if (saveIdentity_ != nullptr && !saveIdentity_(storageContext_, record)) storageFailed_ = true;
}

RoutingTable& Node::routes() { return routes_; }

std::uint32_t Node::destinationSequence() const { return sequence_.value(); }
SendError Node::lastSendError() const { return lastSendError_; }

bool Node::makePlain(MessageType type, std::uint16_t destinationId,
                     const std::uint8_t* body, std::size_t bodySize,
                     std::uint32_t now, OutgoingPacket& output) {
    output.size = 0;
    lastSendError_ = SendError::None;
    const RouteEntry* route = routes_.select(destinationId);
    if (route == nullptr || destinationId == nodeId_ || destinationId == 0xffff) {
        lastSendError_ = SendError::NoRoute;
        return false;
    }
    if (bodySize > MAX_PACKET_SIZE - HEADER_SIZE || (bodySize != 0 && body == nullptr)) {
        lastSendError_ = SendError::TooLarge;
        return false;
    }
    std::uint16_t id;
    if (!allocateId(now, id)) return false;
    PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(type);
    header.networkId = networkId_;
    header.sourceId = nodeId_;
    header.destinationId = destinationId;
    header.nextHopId = route->nextHopId;
    header.currentSenderId = nodeId_;
    header.hopLimit = initialHopLimit_;
    header.packetId = id;
    if (!writeHeader(header, output.bytes, sizeof(output.bytes))) return false;
    if (bodySize != 0) std::memcpy(output.bytes + HEADER_SIZE, body, bodySize);
    output.size = HEADER_SIZE + bodySize;
    return true;
}

bool Node::makeProtected(MessageType type, std::uint16_t destinationId,
                         const std::uint8_t* body, std::size_t bodySize,
                         std::uint32_t now, OutgoingPacket& output) {
    output.size = 0;
    expireSessions(now);
    Session* session = sessionWith(destinationId);
    if (session == nullptr || bodySize > MAX_ENCRYPTED_BODY_SIZE || (bodySize != 0 && body == nullptr)) {
        lastSendError_ = bodySize > MAX_ENCRYPTED_BODY_SIZE ? SendError::TooLarge : SendError::NoSession;
        return false;
    }
    if (!makePlain(type, destinationId, nullptr, 0, now, output)) return false;
    output.size = 0;
    if (!session->encrypt(body, bodySize, output.bytes, sizeof(output.bytes), output.size)) {
        lastSendError_ = SendError::NotReady;
        return false;
    }
    return true;
}

bool Node::beginAuthentication(std::uint16_t peerId, std::uint32_t now, OutgoingPacket& output) {
    output.size = 0;
    if (authentication_ == nullptr || sessionCount_ == 0) {
        lastSendError_ = SendError::NotReady;
        return false;
    }
    if (routes_.select(peerId) == nullptr) { lastSendError_ = SendError::NoRoute; return false; }
    expireSessions(now);
    if (slotForAuthentication(peerId) == nullptr) { lastSendError_ = SendError::Busy; return false; }
    endStaleResponse(0, now);
    AuthA message{};
    std::uint8_t body[AUTHA_BODY_SIZE]{};
    if (!authentication_->start(peerId, message)) {
        lastSendError_ = SendError::AuthenticationFailed;
        return false;
    }
    if (!writeAuthA(message, body, sizeof(body)) ||
        !makePlain(MessageType::AUTHA, peerId, body, sizeof(body), now, output)) {
        authentication_->cancel();
        if (lastSendError_ == SendError::None) lastSendError_ = SendError::AuthenticationFailed;
        return false;
    }
    authoSize_ = 0;
    return true;
}

bool Node::retryAuthenticationFinish(OutgoingPacket& output) const {
    output.size = 0;
    AuthO message{};
    if (authentication_ == nullptr || !authentication_->retryFinish(message) || authoSize_ == 0) return false;
    std::memcpy(output.bytes, authoBytes_, authoSize_);
    output.size = authoSize_;
    return true;
}

void Node::setResponderWait(std::uint32_t milliseconds) {
    responderWait_ = milliseconds;
}

// A responder whose AUTHREP was lost would otherwise wait for an AUTHO forever,
// refusing every later AUTHA. The initiator sends a new AUTHA only after giving
// up on its earlier attempt, so that attempt can no longer finish. See §4.2.
void Node::endStaleResponse(std::uint16_t newPeerId, std::uint32_t now) {
    std::uint16_t peer = 0;
    if (authentication_ == nullptr || !authentication_->respondingTo(peer)) return;
    if (peer == newPeerId || static_cast<std::int32_t>(now - (respondedAt_ + responderWait_)) >= 0)
        authentication_->cancel();
}

bool Node::respondingTo(std::uint16_t peerId, std::uint32_t now) const {
    std::uint16_t peer = 0;
    return authentication_ != nullptr && authentication_->respondingTo(peer) && peer == peerId &&
           static_cast<std::int32_t>(now - (respondedAt_ + responderWait_)) < 0;
}

void Node::cancelAuthentication() {
    if (authentication_ != nullptr) authentication_->cancel();
    authoSize_ = 0;
}

bool Node::sendData(std::uint16_t destinationId, const std::uint8_t* data, std::size_t size,
                    bool hopAcks, bool deliveryAck, std::uint32_t now, OutgoingPacket& output,
                    bool messaging) {
    output.size = 0;
    if (destinationId == 0xffff || destinationId == nodeId_) {
        lastSendError_ = SendError::NoRoute;
        return false;
    }
    if (size > MAX_APPLICATION_DATA_SIZE || (size != 0 && data == nullptr)) {
        lastSendError_ = SendError::TooLarge;
        return false;
    }
    if (deliveryAck && awaitingDelivery_) { lastSendError_ = SendError::Busy; return false; }
    std::uint8_t body[1 + MAX_APPLICATION_DATA_SIZE]{};
    if (!writeData({deliveryAck, data, size, messaging}, body, size + 1)) return false;
    if (!makeProtected(hopAcks ? MessageType::DATA : MessageType::DATAI,
                       destinationId, body, size + 1, now, output)) return false;
    if (deliveryAck) {
        readHeader(output.bytes, output.size, deliveryHeader_);
        awaitingDelivery_ = true;
    }
    return true;
}

bool Node::sendPing(std::uint16_t destinationId, std::uint32_t now, OutgoingPacket& output) {
    output.size = 0;
    if (awaitingPong_) { lastSendError_ = SendError::Busy; return false; }
    if (!makeProtected(MessageType::PING, destinationId, nullptr, 0, now, output)) return false;
    PacketHeader header{};
    readHeader(output.bytes, output.size, header);
    pingPacketId_ = header.packetId;
    pingPeerId_ = destinationId;
    awaitingPong_ = true;
    return true;
}

bool Node::abandonDeliveryWait() {
    if (!awaitingDelivery_) return false;
    awaitingDelivery_ = false;
    return true;
}

bool Node::abandonPingWait() {
    if (!awaitingPong_) return false;
    awaitingPong_ = false;
    return true;
}

bool Node::broadcastIdentityUpdate(const IdentityRecord& record, std::uint32_t now,
                                   OutgoingPacket& output) {
    output.size = 0;
    lastSendError_ = SendError::None;
    if (rootPublicKey_ == nullptr || identities_ == nullptr || record.networkId != networkId_ ||
        record.nodeId == 0xffff || record.recordVersion == 0 || (record.roles & ROLE_RESERVED_MASK) != 0 ||
        !verifyIdentityRecord(record, rootPublicKey_)) {
        lastSendError_ = SendError::AuthenticationFailed;
        return false;
    }
    std::uint16_t id;
    if (!allocateId(now, id)) return false;
    PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(MessageType::MODI);
    header.networkId = networkId_;
    header.sourceId = nodeId_;
    header.destinationId = 0xffff;
    header.nextHopId = 0xffff;
    header.currentSenderId = nodeId_;
    header.hopLimit = initialHopLimit_;
    header.packetId = id;
    if (!writeHeader(header, output.bytes, sizeof(output.bytes)) ||
        !writeModi({record}, output.bytes + HEADER_SIZE, MODI_BODY_SIZE)) return false;
    if (!acceptIdentityUpdate(record)) {
        lastSendError_ = SendError::AuthenticationFailed;
        return false;
    }
    output.size = HEADER_SIZE + MODI_BODY_SIZE;
    duplicates_.remember(header, now);
    return true;
}

bool Node::acceptIdentityUpdate(const IdentityRecord& record) {
    const KnownIdentity* known = identities_->find(record.nodeId);
    const std::uint16_t before = known != nullptr ? known->recordVersion : 0;
    if (identities_->accept(record, rootPublicKey_, networkId_, record.nodeId) != IdentityResult::Accepted)
        return false;
    if (record.nodeId == nodeId_) {
        if (ownIdentity_ != nullptr && record.recordVersion > ownIdentity_->recordVersion) {
            applyOwnIdentity(record);
            endSessionsWith(record.nodeId);
        }
    } else if (record.recordVersion > before) {
        endSessionsWith(record.nodeId);
    }
    return true;
}

// Sessions authenticated with a replaced record end on both sides, so a
// revoked node is stopped at once and peers authenticate again. A handshake
// still in progress used the old record too, so it ends as well. See §4.1.2.
void Node::endSessionsWith(std::uint16_t nodeId) {
    if (nodeId == nodeId_) {
        for (std::size_t i = 0; i < sessionCount_; ++i) sessions_[i].clear();
        cancelAuthentication();
        return;
    }
    if (Session* session = sessionWith(nodeId)) session->clear();
    if (authentication_ != nullptr && authentication_->pendingPeer() == nodeId) cancelAuthentication();
}

bool Node::applyStaticRoute(const Src& route, bool& installed) {
    installed = false;
    if (staticRoutes_ == nullptr) return false;
    const std::uint16_t first = route.nodeIds[0];
    const std::uint16_t last = route.nodeIds[route.nodeCount - 1];
    for (std::size_t i = 0; i < route.nodeCount; ++i) {
        if (route.nodeIds[i] != nodeId_) continue;
        const bool intermediate = i != 0 && i + 1 != route.nodeCount;
        if (intermediate && !relayEnabled_) return false;
        if (intermediate ? !routes_.canInstallStaticPair(first, last)
                         : !routes_.canInstallStatic(i == 0 ? last : first)) return false;
        const auto result = staticRoutes_->accept(route.administrator.nodeId,
            first, last, route.configurationCounter);
        if (result == StaticCounterResult::Old) return true;
        if (result != StaticCounterResult::New) return false;
        const bool saved = intermediate
            ? routes_.installStaticPair(first, route.nodeIds[i - 1],
                  static_cast<std::uint8_t>(i), last, route.nodeIds[i + 1],
                  static_cast<std::uint8_t>(route.nodeCount - i - 1))
            : i == 0
                ? routes_.installStatic(last, route.nodeIds[1],
                    static_cast<std::uint8_t>(route.nodeCount - 1))
                : routes_.installStatic(first, route.nodeIds[i - 1],
                    static_cast<std::uint8_t>(i));
        if (!saved) return false;
        installed = true;
        return true;
    }
    return true;
}

bool Node::broadcastStaticRoute(const std::uint16_t* path, std::uint8_t nodeCount,
                                const std::uint8_t (&signingKey)[SIGNING_PRIVATE_KEY_SIZE],
                                std::uint32_t now, OutgoingPacket& output) {
    output.size = 0;
    lastSendError_ = SendError::None;
    if (staticRoutes_ == nullptr || ownIdentity_ == nullptr || identities_ == nullptr ||
        rootPublicKey_ == nullptr || path == nullptr || srcBodySize(nodeCount) == 0 ||
        ownIdentity_->nodeId != nodeId_ || ownIdentity_->networkId != networkId_ ||
        (ownIdentity_->roles & ROLE_ADMINISTRATOR) == 0 ||
        !verifyIdentityRecord(*ownIdentity_, rootPublicKey_)) {
        lastSendError_ = SendError::AuthenticationFailed;
        return false;
    }
    for (std::size_t i = 0; i < nodeCount; ++i) {
        if (path[i] == 0xffff) { lastSendError_ = SendError::NoRoute; return false; }
        for (std::size_t j = 0; j < i; ++j)
            if (path[i] == path[j]) { lastSendError_ = SendError::NoRoute; return false; }
    }
    std::uint16_t id;
    if (!allocateId(now, id)) return false;
    Src route{};
    route.administrator = *ownIdentity_;
    route.nodeCount = nodeCount;
    for (std::size_t i = 0; i < nodeCount; ++i) route.nodeIds[i] = path[i];
    if (!staticRoutes_->advanceOwn(nodeId_, route.configurationCounter)) {
        lastSendError_ = SendError::StorageFailed;
        return false;
    }
    PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(MessageType::SRC);
    header.networkId = networkId_;
    header.sourceId = nodeId_;
    header.destinationId = 0xffff;
    header.nextHopId = 0xffff;
    header.currentSenderId = nodeId_;
    header.hopLimit = initialHopLimit_;
    header.packetId = id;
    const std::size_t size = HEADER_SIZE + srcBodySize(nodeCount);
    if (!writeHeader(header, output.bytes, size) ||
        !writeSrc(route, output.bytes + HEADER_SIZE, size - HEADER_SIZE) ||
        !signSrcPacket(output.bytes, size, signingKey) ||
        !verifySrcPacket(output.bytes, size, networkId_, rootPublicKey_, *identities_, route)) {
        lastSendError_ = SendError::AuthenticationFailed;
        return false;
    }
    bool installed = false;
    if (!applyStaticRoute(route, installed)) { lastSendError_ = SendError::StorageFailed; return false; }
    output.size = size;
    duplicates_.remember(header, now);
    return true;
}

bool Node::retryStaticRoute(const OutgoingPacket& previous,
                            const std::uint8_t (&signingKey)[SIGNING_PRIVATE_KEY_SIZE],
                            std::uint32_t now, OutgoingPacket& output) {
    if (&previous == &output) return false;
    output.size = 0;
    lastSendError_ = SendError::None;
    if (staticRoutes_ == nullptr || identities_ == nullptr || rootPublicKey_ == nullptr ||
        previous.size > MAX_PACKET_SIZE) return false;
    Src route{};
    PacketHeader header{};
    if (!verifySrcPacket(previous.bytes, previous.size, networkId_, rootPublicKey_, *identities_, route) ||
        !readHeader(previous.bytes, previous.size, header) || header.sourceId != nodeId_ ||
        route.configurationCounter != staticRoutes_->ownCounter()) return false;
    std::uint16_t id;
    if (!allocateId(now, id)) return false;
    std::memcpy(output.bytes, previous.bytes, previous.size);
    header.packetId = id;
    header.currentSenderId = nodeId_;
    header.hopLimit = initialHopLimit_;
    if (!writeHeader(header, output.bytes, previous.size) ||
        !signSrcPacket(output.bytes, previous.size, signingKey) ||
        !verifySrcPacket(output.bytes, previous.size, networkId_, rootPublicKey_,
                         *identities_, route)) {
        lastSendError_ = SendError::AuthenticationFailed;
        return false;
    }
    output.size = previous.size;
    duplicates_.remember(header, now);
    return true;
}

bool Node::requestRoute(std::uint16_t destinationId, std::uint8_t hopLimit,
                        std::uint32_t now, OutgoingPacket& output) {
    output.size = 0;
    lastSendError_ = SendError::None;
    if (!makeRouteRequest(nodeId_, networkId_, destinationId, hopLimit,
                          sequence_, ids_, now, output.bytes, sizeof(output.bytes), output.size)) {
        lastSendError_ = ids_.saveFailed() ? SendError::StorageFailed : SendError::NotReady;
        return false;
    }
    if (saveSequence_ == nullptr || !saveSequence_(storageContext_, sequence_.value())) {
        output.size = 0;
        lastSendError_ = SendError::StorageFailed;
        return false;
    }
    PacketHeader header{};
    if (!readHeader(output.bytes, output.size, header)) return false;
    duplicates_.remember(header, now);
    return true;
}

ReceiveOutcome Node::receive(const std::uint8_t* packet, std::size_t packetSize,
                             std::uint32_t now, bool alreadyForwarding,
                             OutgoingPacket (&output)[2],
                             std::uint8_t* plaintext, std::size_t plaintextCapacity) {
    output[0].size = output[1].size = 0;
    ReceiveOutcome outcome{};
    outcome.check = ProcessResult::InvalidPacket;
    // Bench tests: a packet transmitted by an ignored node was never heard.
    if (ignoredCount_ != 0 && packet != nullptr && packetSize >= HEADER_SIZE &&
        isIgnoring(detail::readUint16(packet + 10))) {
        outcome.check = ProcessResult::Ignored;
        return outcome;
    }
    expireSessions(now);
    PacketHeader header{};
    if (identities_ != nullptr && rootPublicKey_ != nullptr &&
        checkReceivedPacket(packet, packetSize, networkId_, nodeId_, header) == ReceiveCheckResult::Accepted &&
        static_cast<MessageType>(header.messageType) == MessageType::SRC) {
        Src route{};
        const KnownIdentity* known = identities_->find(header.sourceId);
        const std::uint16_t before = known != nullptr ? known->recordVersion : 0;
        if (!verifySrcPacket(packet, packetSize, networkId_, rootPublicKey_, *identities_, route)) {
            outcome.check = ProcessResult::SecurityFailed;
            return outcome;
        }
        // The route may carry a newer record for its administrator. See §4.1.2.
        if (route.administrator.nodeId != nodeId_ && route.administrator.recordVersion > before)
            endSessionsWith(route.administrator.nodeId);
        if (duplicates_.contains(header, now)) {
            outcome.check = ProcessResult::Repeated;
            return outcome;
        }
        duplicates_.remember(header, now);
        outcome.check = ProcessResult::Accepted;
        if (staticRoutes_ != nullptr && !applyStaticRoute(route, outcome.staticRouteInstalled))
            outcome.staticRouteInstallFailed = true;
        if (header.hopLimit > 1) {
            std::memcpy(output[0].bytes, packet, packetSize);
            header.currentSenderId = nodeId_;
            --header.hopLimit;
            if (writeHeader(header, output[0].bytes, packetSize)) {
                output[0].size = packetSize;
                outcome.outgoingCount = 1;
            }
        }
        return outcome;
    }
    if (identities_ != nullptr && rootPublicKey_ != nullptr &&
        checkReceivedPacket(packet, packetSize, networkId_, nodeId_, header) == ReceiveCheckResult::Accepted &&
        static_cast<MessageType>(header.messageType) == MessageType::MODI) {
        Modi update{};
        if (!readModi(packet + HEADER_SIZE, packetSize - HEADER_SIZE, update) ||
            !acceptIdentityUpdate(update.identity)) {
            outcome.check = ProcessResult::SecurityFailed;
            return outcome;
        }
        if (duplicates_.contains(header, now)) {
            outcome.check = ProcessResult::Repeated;
            return outcome;
        }
        duplicates_.remember(header, now);
        outcome.check = ProcessResult::Accepted;
        if (header.hopLimit > 1) {
            std::memcpy(output[0].bytes, packet, packetSize);
            header.currentSenderId = nodeId_;
            --header.hopLimit;
            if (writeHeader(header, output[0].bytes, packetSize)) {
                output[0].size = packetSize;
                outcome.outgoingCount = 1;
            }
        }
        return outcome;
    }
    // Authentication bodies verify themselves. A failed signature must not enter
    // the duplicate cache. See architecture.md §3.4 and §4.2.
    if (authentication_ != nullptr && sessionCount_ != 0 &&
        checkReceivedPacket(packet, packetSize, networkId_, nodeId_, header) == ReceiveCheckResult::Accepted &&
        header.destinationId == nodeId_) {
        const auto authType = static_cast<MessageType>(header.messageType);
        const RouteEntry* back = routes_.select(header.sourceId);
        Session* slot = slotForAuthentication(header.sourceId);
        if (authType == MessageType::ACK && authoSize_ != 0 && slot != nullptr &&
            authentication_->confirmInitiator(*slot, authoPacketId_, packet, packetSize)) {
            duplicates_.remember(header, now);
            authoSize_ = 0;
            outcome.check = ProcessResult::Accepted;
            outcome.sessionEstablished = true;
            return outcome;
        }
        if (authType == MessageType::AUTHA || authType == MessageType::AUTHREP ||
            authType == MessageType::AUTHO) {
            // Without a free slot, the confirmed session could not be stored. See §4.3.1.
            if (back == nullptr || slot == nullptr) {
                outcome.check = ProcessResult::SecurityFailed;
                return outcome;
            }
            const bool repeated = duplicates_.contains(header, now);
            if (repeated && authType != MessageType::AUTHO) {
                outcome.check = ProcessResult::Repeated;
                return outcome;
            }
            if (authType == MessageType::AUTHA) {
                AuthA request{};
                AuthRep reply{};
                std::uint8_t body[AUTHREP_BODY_SIZE]{};
                endStaleResponse(header.sourceId, now);
                // The higher ID keeps its own attempt when both start. See §4.2.
                const bool keepsOwn = authentication_->pendingPeer() == header.sourceId &&
                                      nodeId_ > header.sourceId && authoSize_ == 0;
                if (!readAuthA(packet + HEADER_SIZE, packetSize - HEADER_SIZE, request) ||
                    !authentication_->respond(header.sourceId, request, reply) ||
                    !writeAuthRep(reply, body, sizeof(body)) ||
                    !makePlain(MessageType::AUTHREP, header.sourceId, body, sizeof(body), now, output[0])) {
                    outcome.check = ProcessResult::SecurityFailed;
                    outcome.authenticationIgnored = keepsOwn;
                    return outcome;
                }
                respondedAt_ = now;
            } else if (authType == MessageType::AUTHREP) {
                AuthRep reply{};
                AuthO finish{};
                std::uint8_t body[AUTHO_BODY_SIZE]{};
                if (!readAuthRep(packet + HEADER_SIZE, packetSize - HEADER_SIZE, reply) ||
                    !authentication_->finish(header.sourceId, reply, finish) ||
                    !writeAuthO(finish, body, sizeof(body)) ||
                    !makePlain(MessageType::AUTHO, header.sourceId, body, sizeof(body), now, output[0])) {
                    outcome.check = ProcessResult::SecurityFailed;
                    return outcome;
                }
                std::memcpy(authoBytes_, output[0].bytes, output[0].size);
                authoSize_ = output[0].size;
                PacketHeader sent{};
                readHeader(output[0].bytes, output[0].size, sent);
                authoPacketId_ = sent.packetId;
            } else {
                AuthO finish{};
                if (!readAuthO(packet + HEADER_SIZE, packetSize - HEADER_SIZE, finish)) {
                    outcome.check = ProcessResult::SecurityFailed;
                    return outcome;
                }
                std::uint16_t id;
                if (!allocateId(now, id)) return outcome;
                PacketHeader ack{};
                ack.messageType = static_cast<std::uint8_t>(MessageType::ACK);
                ack.networkId = networkId_;
                ack.sourceId = nodeId_;
                ack.destinationId = header.sourceId;
                ack.nextHopId = back->nextHopId;
                ack.currentSenderId = nodeId_;
                ack.hopLimit = initialHopLimit_;
                ack.packetId = id;
                // The active session remembers AUTHO longer than the duplicate
                // cache may retain its Packet ID. See architecture.md §4.3.1.
                Session* current = sessionWith(header.sourceId);
                const bool confirmedBefore = current != nullptr &&
                    authentication_->resendResponderConfirmation(
                    *current, header.sourceId, header.packetId, finish, ack,
                    output[0].bytes, sizeof(output[0].bytes), output[0].size);
                const bool ok = confirmedBefore || (!repeated &&
                    authentication_->receiveFinish(header.sourceId, finish) &&
                    authentication_->confirmResponder(*slot, ack, header.packetId,
                        output[0].bytes, sizeof(output[0].bytes), output[0].size));
                if (!ok) { outcome.check = ProcessResult::SecurityFailed; return outcome; }
                outcome.sessionEstablished = !confirmedBefore;
                if (confirmedBefore) {
                    outcome.check = ProcessResult::Repeated;
                    outcome.outgoingCount = 1;
                    return outcome;
                }
            }
            if (!repeated) duplicates_.remember(header, now);
            outcome.check = repeated ? ProcessResult::Repeated : ProcessResult::Accepted;
            outcome.outgoingCount = 1;
            return outcome;
        }
    }
    std::size_t bodySize = 0;
    PacketHeader visible{};
    Session* peerSession = readHeader(packet, packetSize, visible) ? sessionWith(visible.sourceId) : nullptr;
    outcome.check = processReceivedPacket(packet, packetSize, networkId_, nodeId_, now,
        duplicates_, peerSession, verifyControl_, verifyContext_, header,
        plaintext, plaintextCapacity, bodySize);
    // Hearing the next hop forward the pending packet acknowledges it. The
    // packet is otherwise ignored, as for any other node. See §3.1 and §5.3.3.
    if (outcome.check == ProcessResult::WrongNextHop && hasPending_) {
        PacketHeader overheard{};
        std::uint8_t sent[MAX_PACKET_SIZE];
        std::size_t sentSize = 0;
        if (checkPacketFormat(packet, packetSize, networkId_, overheard) == PacketFormatResult::Ok &&
            pending_.copy(sent, sizeof(sent), sentSize) &&
            matchesForwardedPacket(sent, sentSize, pendingHeader_, packet, packetSize, overheard)) {
            pending_.clear();
            hasPending_ = false;
            outcome.hopAcknowledged = true;
        }
        return outcome;
    }
    if (outcome.check != ProcessResult::Accepted && outcome.check != ProcessResult::Repeated)
        return outcome;

    const auto type = static_cast<MessageType>(header.messageType);
    if (type == MessageType::HACK) {
        if (hasPending_ && matchesHopAck(pendingHeader_, pendingHeader_.nextHopId,
            header, packet + HEADER_SIZE, packetSize - HEADER_SIZE)) {
            pending_.clear();
            hasPending_ = false;
            outcome.hopAcknowledged = true;
        }
        return outcome;
    }

    if (type == MessageType::ACK && header.destinationId == nodeId_) {
        if (outcome.check == ProcessResult::Accepted && awaitingDelivery_ &&
            matchesDeliveryAck(deliveryHeader_, header, plaintext, bodySize)) {
            awaitingDelivery_ = false;
            outcome.deliveryAcknowledged = true;
        }
        return outcome;
    }

    if (type == MessageType::PONG && header.destinationId == nodeId_ &&
        outcome.check == ProcessResult::Accepted) {
        Pong pong{};
        if (readPong(plaintext, bodySize, pong) && awaitingPong_ &&
            header.sourceId == pingPeerId_ && pong.pingPacketId == pingPacketId_) {
            awaitingPong_ = false;
            outcome.pongReceived = true;
        }
    }

    if (type == MessageType::RREQ) {
        if (outcome.check == ProcessResult::Repeated) return outcome;
        Rreq request{};
        if (!readRreq(packet + HEADER_SIZE, packetSize - HEADER_SIZE, request)) return outcome;
        const auto action = handleRouteRequest(header, request, nodeId_, relayEnabled_,
            routes_, sequence_, ids_, now, initialHopLimit_, output[0].bytes,
            sizeof(output[0].bytes), output[0].size);
        if (action == RouteMessageAction::Reply &&
            (saveSequence_ == nullptr || !saveSequence_(storageContext_, sequence_.value()))) {
            output[0].size = 0;
            return outcome;
        }
        if (action == RouteMessageAction::Forward || action == RouteMessageAction::Reply)
            outcome.outgoingCount = 1;
        return outcome;
    }

    if (type == MessageType::RREP) {
        if (outcome.check == ProcessResult::Repeated) {
            if (header.destinationId != nodeId_ &&
                (header.hopLimit <= 1 || routes_.select(header.destinationId) == nullptr)) return outcome;
            if (makeHopAck(header, nodeId_, networkId_, ids_, now,
                output[0].bytes, sizeof(output[0].bytes), output[0].size))
                outcome.outgoingCount = 1;
            return outcome;
        }
        Rrep reply{};
        if (!readRrep(packet + HEADER_SIZE, packetSize - HEADER_SIZE, reply)) return outcome;
        const auto action = handleRouteReply(header, reply, nodeId_, routes_,
            output[0].bytes, sizeof(output[0].bytes), output[0].size);
        if (action == RouteMessageAction::Dropped) return outcome;
        // The forwarded RREP is the hop acknowledgement. See §5.3.3.
        if (action == RouteMessageAction::Forward ||
            makeHopAck(header, nodeId_, networkId_, ids_, now,
                output[0].bytes, sizeof(output[0].bytes), output[0].size))
            outcome.outgoingCount = 1;
        return outcome;
    }

    const PacketActions actions = packetActions(outcome.check, header, nodeId_,
        plaintext, bodySize, alreadyForwarding);
    const bool local = header.destinationId == nodeId_;
    const bool broadcast = header.destinationId == 0xffff;
    if (local && type == MessageType::PING && outcome.check == ProcessResult::Accepted) {
        const RouteEntry* back = routes_.select(header.sourceId);
        if (back != nullptr) {
            std::uint8_t body[PONG_BODY_SIZE]{};
            if (writePong({header.packetId}, body, sizeof(body)) &&
                makeProtected(MessageType::PONG, header.sourceId, body, sizeof(body), now, output[1])) {
                outcome.outgoingCount = 2;
            }
        }
    }
    if (local && (type == MessageType::DATA || type == MessageType::DATAI)) {
        outcome.deliverData = actions.process;
        outcome.dataSize = actions.process && bodySize != 0 ? bodySize - 1 : 0;
        if (actions.process) {
            outcome.dataSource = header.sourceId;
            outcome.messaging = (plaintext[0] & 2) != 0;
        }
        if (actions.sendHack && makeHopAck(header, nodeId_, networkId_, ids_, now,
            output[0].bytes, sizeof(output[0].bytes), output[0].size)) outcome.outgoingCount = 1;
        if (actions.sendAck && peerSession != nullptr) {
            const RouteEntry* back = routes_.select(header.sourceId);
            if (back != nullptr && makeDeliveryAck(header, nodeId_, back->nextHopId,
                initialHopLimit_, ids_, now, *peerSession, output[outcome.outgoingCount].bytes,
                sizeof(output[0].bytes), output[outcome.outgoingCount].size)) ++outcome.outgoingCount;
        }
        return outcome;
    }

    if (broadcast) {
        if (actions.forward && header.hopLimit > 1) {
            std::memcpy(output[0].bytes, packet, packetSize);
            PacketHeader forwarded = header;
            forwarded.currentSenderId = nodeId_;
            --forwarded.hopLimit;
            if (writeHeader(forwarded, output[0].bytes, packetSize)) {
                output[0].size = packetSize;
                outcome.outgoingCount = 1;
            }
        }
        return outcome;
    }

    if (!local) {
        const RouteEntry* route = routes_.select(header.destinationId);
        if (route == nullptr || ((type == MessageType::DATA || type == MessageType::DATAI) && !relayEnabled_))
            return outcome;
        if (actions.forward && forwardUnicast(packet, packetSize, header, nodeId_, relayEnabled_,
            routes_, output[1].bytes, sizeof(output[1].bytes))) {
            output[1].size = packetSize;
        }
        // A first copy is acknowledged by forwarding it; a repeat means the
        // sender missed that, so it gets a HACK. See §5.3.2 and §5.3.3.
        if (actions.sendHack && header.hopLimit > 1 && outcome.check == ProcessResult::Repeated &&
            makeHopAck(header, nodeId_, networkId_, ids_, now,
                output[0].bytes, sizeof(output[0].bytes), output[0].size)) {
            outcome.outgoingCount = 1;
            if (output[1].size != 0) outcome.outgoingCount = 2;
        } else if (output[1].size != 0) {
            std::memcpy(output[0].bytes, output[1].bytes, output[1].size);
            output[0].size = output[1].size;
            output[1].size = 0;
            outcome.outgoingCount = 1;
        }
        return outcome;
    }

    if (actions.sendHack && makeHopAck(header, nodeId_, networkId_, ids_, now,
        output[0].bytes, sizeof(output[0].bytes), output[0].size)) {
        if (outcome.outgoingCount == 0) outcome.outgoingCount = 1;
    } else if (outcome.outgoingCount == 2) {
        std::memcpy(output[0].bytes, output[1].bytes, output[1].size);
        output[0].size = output[1].size;
        output[1].size = 0;
        outcome.outgoingCount = 1;
    }
    return outcome;
}

bool Node::rememberSent(const OutgoingPacket& packet) {
    if (hasPending_ || packet.size > MAX_PACKET_SIZE) return false;
    PacketHeader header{};
    if (!readHeader(packet.bytes, packet.size, header) ||
        header.currentSenderId != nodeId_ || header.destinationId == 0xffff) return false;
    const auto type = static_cast<MessageType>(header.messageType);
    if (type != MessageType::DATA && type != MessageType::RREP &&
        type != MessageType::PING && type != MessageType::PONG) return false;
    if (!pending_.store(packet.bytes, packet.size)) return false;
    pendingHeader_ = header;
    hasPending_ = true;
    return true;
}

bool Node::retryPending(OutgoingPacket& output) const {
    return pending_.copy(output.bytes, sizeof(output.bytes), output.size);
}

RouteFailure Node::failPending(bool keepRoute) {
    if (!hasPending_) return RouteFailure::None;
    const RouteFailure failure = keepRoute ? RouteFailure::None
        : routes_.failSelected(pendingHeader_.destinationId, pendingHeader_.nextHopId);
    pending_.clear();
    hasPending_ = false;
    return failure;
}

} // namespace LMCP
