-- LMCP packet fields for the USER0 captures produced by the simulation.
-- The layouts are defined in architecture.md §3 and §5.
local lmcp = Proto("lmcp", "LoRa Mesh Communication Protocol")
local capture_comment = Field.new("frame.comment")
local names = {
    [0x01] = "DATA", [0x02] = "DATAI", [0x03] = "AUTHA", [0x04] = "AUTHREP",
    [0x05] = "AUTHO", [0x06] = "RREQ", [0x07] = "RREP", [0x09] = "ACK",
    [0x0a] = "HACK", [0x0b] = "MODI", [0x0c] = "SRC", [0x0d] = "PING", [0x0e] = "PONG"
}
-- Application messaging, architecture.md §8.
local message_kinds = { [0x01] = "REQUEST", [0x02] = "RESPONSE", [0x03] = "SUBSCRIBE",
                        [0x04] = "PUBLISH", [0x05] = "UNSUBSCRIBE" }
local response_statuses = { [0x00] = "OK", [0x01] = "Unknown topic", [0x02] = "Busy",
                            [0x03] = "Refused", [0x04] = "Invalid" }
lmcp.prefs.topics = Pref.string("Topic names", "telemetry,battery",
    "Comma-separated topic names, shown next to their 16-bit Topic values")

-- The Topic value of a name: ASCII capitals lowercased, 32-bit FNV-1a, upper
-- half XOR lower half (§8.2).
local function topic_value(name)
    local hash = 0x811c9dc5
    for i = 1, #name do
        local byte = name:byte(i)
        if byte >= 65 and byte <= 90 then byte = byte + 32 end
        hash = ((hash ~ byte) * 0x01000193) % 0x100000000
    end
    return ((hash >> 16) ~ (hash & 0xffff)) & 0xffff
end

-- SUBSCRIBE messages seen, so their RESPONSE can show the granted terms.
local subscriptions_seen = {}
local function subscription_key(subscriber, publisher, topic, token)
    return string.format("%04x>%04x:%04x:%d", subscriber, publisher, topic, token)
end

local function topic_name(value)
    for name in string.gmatch(lmcp.prefs.topics, "[^,%s]+") do
        if topic_value(name) == value then return name end
    end
    return nil
end

-- Session keys from the capture's key-log frames, newest last (like a TLS key log).
local session_keys = {}

local function remember_session_keys(buffer)
    local entry = {
        network = buffer(0, 2):uint(), initiator = buffer(2, 2):uint(), responder = buffer(4, 2):uint(),
        value = buffer(6, 8):raw(), forward = buffer(14, 16):raw(), backward = buffer(30, 16):raw()
    }
    for _, known in ipairs(session_keys) do
        if known.value == entry.value then return entry end
    end
    session_keys[#session_keys + 1] = entry
    return entry
end

-- AES-128-CCM with a 12-byte nonce and a 12-byte tag (§4.3.2), built on AES
-- blocks from Wireshark's libgcrypt binding. Returns the plaintext, or nil when
-- the tag does not match.
local function xor_block(a, b)
    local out = {}
    for i = 1, 16 do out[i] = string.char(a:byte(i) ~ (b:byte(i) or 0)) end
    return table.concat(out)
end

local function ccm_decrypt(key, nonce, aad, ciphertext, tag)
    if not GcryptCipher then return nil end
    local cipher = GcryptCipher.open(GCRY_CIPHER_AES, GCRY_CIPHER_MODE_ECB, 0)
    cipher:setkey(ByteArray.new(key, true))
    local function aes(block)
        return cipher:encrypt(NULL, ByteArray.new(block, true)):raw()
    end
    local size = #ciphertext
    local function counter_block(i)
        return string.char(2) .. nonce .. string.char((i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff)
    end
    local plain = {}
    for i = 0, (size + 15) // 16 - 1 do
        local chunk = ciphertext:sub(16 * i + 1, 16 * i + 16)
        local stream = aes(counter_block(i + 1))
        for j = 1, #chunk do plain[#plain + 1] = string.char(chunk:byte(j) ~ stream:byte(j)) end
    end
    plain = table.concat(plain)
    -- CBC-MAC over B0, the length-prefixed header bytes and the plaintext.
    local flags = 0x40 | (((#tag - 2) // 2) << 3) | 2
    local mac = aes(string.char(flags) .. nonce ..
        string.char((size >> 16) & 0xff, (size >> 8) & 0xff, size & 0xff))
    local function absorb(data)
        for i = 1, #data, 16 do mac = aes(xor_block(mac, data:sub(i, i + 15))) end
    end
    absorb(string.char((#aad >> 8) & 0xff, #aad & 0xff) .. aad)
    if size > 0 then absorb(plain) end
    local expected = xor_block(mac, aes(counter_block(0))):sub(1, #tag)
    if expected ~= tag then return nil end
    return plain
end

-- Decrypts an encrypted packet with the logged keys for its source and
-- destination. Returns the plaintext body or nil.
local function decrypt_packet(buffer)
    local length = buffer:len()
    local network, source, destination = buffer(2, 2):uint(), buffer(4, 2):uint(), buffer(6, 2):uint()
    local aad = buffer(0, 8):raw() .. buffer(13, 2):raw()
    local ciphertext = length > 31 and buffer(15, length - 31):raw() or ""
    local counter = buffer(length - 16, 4):raw()
    local tag = buffer(length - 12, 12):raw()
    for i = #session_keys, 1, -1 do
        local keys = session_keys[i]
        local key
        if keys.network == network and keys.initiator == source and keys.responder == destination then
            key = keys.forward
        elseif keys.network == network and keys.initiator == destination and keys.responder == source then
            key = keys.backward
        end
        if key then
            local plain = ccm_decrypt(key, keys.value .. counter, aad, ciphertext, tag)
            if plain then return plain end
        end
    end
    return nil
end

local f = {
    version = ProtoField.uint8("lmcp.version", "Version", base.HEX),
    message_type = ProtoField.uint8("lmcp.type", "Message type", base.HEX, names),
    network = ProtoField.uint16("lmcp.network", "Network ID", base.HEX),
    source = ProtoField.uint16("lmcp.source", "Source ID", base.HEX),
    destination = ProtoField.uint16("lmcp.destination", "Destination ID", base.HEX),
    next_hop = ProtoField.uint16("lmcp.next_hop", "Next Hop ID", base.HEX),
    current_sender = ProtoField.uint16("lmcp.current_sender", "Current Sender ID", base.HEX),
    hop_limit = ProtoField.uint8("lmcp.hop_limit", "Hop limit", base.DEC),
    packet_id = ProtoField.uint16("lmcp.packet_id", "Packet ID", base.HEX),
    identity_network = ProtoField.uint16("lmcp.identity.network", "Network ID", base.HEX),
    identity_node = ProtoField.uint16("lmcp.identity.node", "Node ID", base.HEX),
    identity_roles = ProtoField.uint8("lmcp.identity.roles", "Roles", base.HEX),
    identity_version = ProtoField.uint16("lmcp.identity.version", "Record version", base.DEC),
    identity_key = ProtoField.bytes("lmcp.identity.key", "Public signing key"),
    identity_signature = ProtoField.bytes("lmcp.identity.signature", "Root signature"),
    challenge = ProtoField.bytes("lmcp.challenge", "Challenge"),
    temporary_key = ProtoField.bytes("lmcp.temporary_key", "Temporary public key"),
    signature = ProtoField.bytes("lmcp.signature", "Signed response"),
    admin_signature = ProtoField.bytes("lmcp.admin_signature", "Administrator signature"),
    radio_source = ProtoField.string("lmcp.sim.radio_source", "Radio source"),
    radio_destination = ProtoField.string("lmcp.sim.radio_destination", "Radio destination"),
    radio_event = ProtoField.string("lmcp.sim.radio_event", "Radio event"),
    requested_destination = ProtoField.uint16("lmcp.requested_destination", "Requested Destination ID", base.HEX),
    sequence = ProtoField.uint32("lmcp.sequence", "Sequence number", base.DEC),
    hop_count = ProtoField.uint8("lmcp.hop_count", "Hop count", base.DEC),
    original_source = ProtoField.uint16("lmcp.original_source", "Original Source ID", base.HEX),
    original_packet = ProtoField.uint16("lmcp.original_packet", "Original Packet ID", base.HEX),
    config_counter = ProtoField.uint32("lmcp.config_counter", "Configuration counter", base.DEC),
    node_count = ProtoField.uint8("lmcp.node_count", "Node count", base.DEC),
    route_node = ProtoField.uint16("lmcp.route_node", "Route node ID", base.HEX),
    encrypted_body = ProtoField.bytes("lmcp.encrypted_body", "Encrypted message body"),
    encryption_counter = ProtoField.uint32("lmcp.encryption_counter", "Encryption counter", base.DEC),
    tag = ProtoField.bytes("lmcp.tag", "Authentication tag"),
    raw_body = ProtoField.bytes("lmcp.raw_body", "Message body"),
    flags = ProtoField.uint8("lmcp.flags", "Flags", base.HEX),
    flag_ack = ProtoField.bool("lmcp.flags.ack", "Delivery acknowledgement requested", 8, nil, 0x01),
    flag_messaging = ProtoField.bool("lmcp.flags.messaging", "Application messaging header", 8, nil, 0x02),
    app_data = ProtoField.bytes("lmcp.app_data", "Application data"),
    msg_kind = ProtoField.uint8("lmcp.msg.kind", "Kind", base.HEX, message_kinds),
    msg_topic = ProtoField.uint16("lmcp.msg.topic", "Topic", base.HEX),
    msg_topic_name = ProtoField.string("lmcp.msg.topic_name", "Topic name"),
    msg_token = ProtoField.uint8("lmcp.msg.token", "Token", base.DEC),
    msg_sequence = ProtoField.uint8("lmcp.msg.sequence", "Publish sequence", base.DEC),
    msg_status = ProtoField.uint8("lmcp.msg.status", "Status", base.HEX, response_statuses),
    msg_interval = ProtoField.uint32("lmcp.msg.interval", "Interval (ms)", base.DEC),
    msg_lease = ProtoField.uint32("lmcp.msg.lease", "Lease (ms)", base.DEC),
    msg_content = ProtoField.bytes("lmcp.msg.content", "Content"),
    key_initiator = ProtoField.uint16("lmcp.keys.initiator", "Initiator ID", base.HEX),
    key_responder = ProtoField.uint16("lmcp.keys.responder", "Responder ID", base.HEX),
    session_value = ProtoField.bytes("lmcp.keys.session_value", "Session value"),
    key_forward = ProtoField.bytes("lmcp.keys.initiator_to_responder", "Initiator-to-responder key"),
    key_backward = ProtoField.bytes("lmcp.keys.responder_to_initiator", "Responder-to-initiator key"),
    decrypted = ProtoField.bool("lmcp.decrypted", "Decrypted with logged session keys")
}
lmcp.fields = f
local malformed = ProtoExpert.new("lmcp.malformed", "Invalid LMCP packet size", expert.group.MALFORMED, expert.severity.ERROR)
lmcp.experts = {malformed}
local encrypted = { [0x01] = true, [0x02] = true, [0x09] = true, [0x0d] = true, [0x0e] = true }
local fixed_lengths = { [0x03] = 134, [0x04] = 230, [0x05] = 111, [0x06] = 22,
                        [0x07] = 20, [0x09] = 33, [0x0a] = 19, [0x0b] = 118,
                        [0x0d] = 31, [0x0e] = 33 }

local function identity(tree, buffer, offset, label)
    local item = tree:add(lmcp, buffer(offset, 103), label)
    item:add(f.identity_network, buffer(offset, 2))
    item:add(f.identity_node, buffer(offset + 2, 2))
    item:add(f.identity_roles, buffer(offset + 4, 1))
    item:add(f.identity_version, buffer(offset + 5, 2))
    item:add(f.identity_key, buffer(offset + 7, 32))
    item:add(f.identity_signature, buffer(offset + 39, 64))
end

-- Decodes a DATA or DATAI plaintext body: the Flags byte, then the application
-- data, which may start with a messaging header (§5.6.1, §8.1). The body starts
-- at offset base in tvb. Returns the summary for the Info column.
local function dissect_data_body(tvb, base, tree, source, destination)
    local length = tvb:len() - base
    if length < 1 then return "Empty body" end
    local flags = tvb(base, 1):uint()
    local flag_item = tree:add(f.flags, tvb(base, 1))
    flag_item:add(f.flag_ack, tvb(base, 1))
    flag_item:add(f.flag_messaging, tvb(base, 1))
    if flags & 0x02 == 0 or length < 5 then
        if length > 1 then tree:add(f.app_data, tvb(base + 1)) end
        return "Application data"
    end
    local at = function(offset, size) return tvb(base + offset, size) end
    local kind, topic, token = at(1, 1):uint(), at(2, 2):uint(), at(4, 1):uint()
    local name = topic_name(topic)
    local message = tree:add(lmcp, tvb(base + 1), "Application message")
    message:add(f.msg_kind, at(1, 1))
    message:add(f.msg_topic, at(2, 2))
    if name then message:add(f.msg_topic_name, at(2, 2), name) end
    local summary = string.format("%s %s", message_kinds[kind] or "Unknown", name or string.format("0x%04x", topic))
    if kind == 0x04 then
        message:add(f.msg_sequence, at(4, 1))
        summary = summary .. string.format(" #%d", token)
    else
        message:add(f.msg_token, at(4, 1))
        summary = summary .. string.format(" token %d", token)
    end
    local content = 5
    if kind == 0x02 and length >= 6 then
        local status = at(5, 1):uint()
        message:add(f.msg_status, at(5, 1))
        summary = summary .. " " .. (response_statuses[status] or "Unknown status")
        content = 6
        if status == 0 and length == 14 and
           subscriptions_seen[subscription_key(destination, source, topic, token)] then
            -- An OK answer to SUBSCRIBE carries the granted terms (§8.4).
            message:add(f.msg_interval, at(6, 4))
            message:add(f.msg_lease, at(10, 4))
            summary = summary .. string.format(" granted %d ms / lease %d ms",
                at(6, 4):uint(), at(10, 4):uint())
            content = 14
        end
    elseif kind == 0x03 and length >= 13 then
        subscriptions_seen[subscription_key(source, destination, topic, token)] = true
        message:add(f.msg_interval, at(5, 4))
        message:add(f.msg_lease, at(9, 4))
        summary = summary .. string.format(" every %d ms, lease %d ms", at(5, 4):uint(), at(9, 4):uint())
        content = 13
    end
    if length > content then
        message:add(f.msg_content, tvb(base + content))
        summary = summary .. "  " .. tostring(tvb(base + content):bytes())
    end
    return summary
end

function lmcp.init()
    session_keys = {}
    subscriptions_seen = {}
end

local function simulation_comment()
    for _, field in ipairs({capture_comment()}) do
        local radio_source, radio_destination, radio_event =
            tostring(field):match("^LMCP%-SIM|([^|]+)|([^|]+)|([^|]+)$")
        if radio_source then return radio_source, radio_destination, radio_event end
    end
end

function lmcp.dissector(buffer, pinfo, tree)
    local length = buffer:len()
    local radio_source, radio_destination, simulation_event = simulation_comment()
    -- Session keys written by the simulation, not a radio packet.
    if simulation_event == "keys" then
        pinfo.cols.protocol = "LMCP"
        pinfo.cols.src = radio_source
        pinfo.cols.dst = radio_destination
        local item = tree:add(lmcp, buffer(), "Session keys (simulation only, not sent over the air)")
        if length ~= 46 then
            item:add_proto_expert_info(malformed, "Session key record must be 46 bytes")
            return
        end
        local keys = remember_session_keys(buffer)
        item:add(f.network, buffer(0, 2))
        item:add(f.key_initiator, buffer(2, 2))
        item:add(f.key_responder, buffer(4, 2))
        item:add(f.session_value, buffer(6, 8))
        item:add(f.key_forward, buffer(14, 16))
        item:add(f.key_backward, buffer(30, 16))
        pinfo.cols.info = string.format("Session keys  0x%04x <-> 0x%04x", keys.initiator, keys.responder)
        return
    end
    if length == 0 or buffer(0, 1):uint() ~= 1 then
        Dissector.get("data"):call(buffer:tvb(), pinfo, tree)
        return
    end
    pinfo.cols.protocol = "LMCP"
    local item = tree:add(lmcp, buffer(), "LoRa Mesh Communication Protocol")
    if length < 15 then
        item:add_proto_expert_info(malformed, "Incomplete common header")
        return
    end
    local kind = buffer(1, 1):uint()
    local source, destination = buffer(4, 2):uint(), buffer(6, 2):uint()
    local name = names[kind] or string.format("Unknown 0x%02x", kind)
    pinfo.cols.src = string.format("0x%04x", source)
    pinfo.cols.dst = destination == 0xffff and "Broadcast" or string.format("0x%04x", destination)
    if radio_source then
        pinfo.cols.src = radio_source
        pinfo.cols.dst = radio_destination
        local radio = item:add(lmcp, "Simulation radio event (not part of the packet)")
        radio:add(f.radio_source, radio_source)
        radio:add(f.radio_destination, radio_destination)
        radio:add(f.radio_event, simulation_event)
    end
    local info = string.format("%s  0x%04x -> %s  Packet 0x%04x", name, source,
        destination == 0xffff and "Broadcast" or string.format("0x%04x", destination), buffer(13, 2):uint())
    if simulation_event then
        info = info .. "  [" .. string.upper(simulation_event) .. "]"
    end
    pinfo.cols.info = info
    item:add(f.version, buffer(0, 1))
    item:add(f.message_type, buffer(1, 1))
    item:add(f.network, buffer(2, 2))
    item:add(f.source, buffer(4, 2))
    item:add(f.destination, buffer(6, 2))
    item:add(f.next_hop, buffer(8, 2))
    item:add(f.current_sender, buffer(10, 2))
    item:add(f.hop_limit, buffer(12, 1))
    item:add(f.packet_id, buffer(13, 2))

    -- Plaintext reported by the simulation after the receiver decrypted the
    -- packet: the header, then the Flags byte and the application data (§5.6.1).
    if simulation_event == "decrypted" then
        local body = item:add(lmcp, buffer(15), "Decrypted body (simulation only, not sent over the air)")
        pinfo.cols.info = info .. "  " .. dissect_data_body(buffer, 15, body, source, destination)
        return
    end

    local invalid = length > 255 or (fixed_lengths[kind] and length ~= fixed_lengths[kind])
    invalid = invalid or ((kind == 0x01 or kind == 0x02) and length < 32)
    if kind == 0x0c then
        invalid = length < 191
        if not invalid then
            local count = buffer(122, 1):uint()
            invalid = count < 2 or length ~= 187 + 2 * count or length > 255
        end
    end
    if invalid then
        item:add_proto_expert_info(malformed, "Packet length does not match its message type")
        if length > 15 then item:add(f.raw_body, buffer(15, length - 15)) end
        return
    end

    if kind == 0x0c then
        local count = buffer(122, 1):uint()
        local path = {}
        for i = 0, count - 1 do
            path[#path + 1] = string.format("0x%04x", buffer(123 + 2 * i, 2):uint())
        end
        pinfo.cols.info = info .. "  Route " .. table.concat(path, " -> ")
    end

    if encrypted[kind] then
        local body_size = length - 31
        if body_size > 0 then item:add(f.encrypted_body, buffer(15, body_size)) end
        item:add(f.encryption_counter, buffer(length - 16, 4))
        item:add(f.tag, buffer(length - 12, 12))
        local plain = decrypt_packet(buffer)
        if plain and #plain > 0 then
            local plain_tvb = ByteArray.new(plain, true):tvb("Decrypted body")
            local body = item:add(lmcp, plain_tvb(), "Decrypted body (with logged session keys)")
            body:add(f.decrypted, true):set_generated()
            if kind == 0x01 or kind == 0x02 then
                pinfo.cols.info = info .. "  " .. dissect_data_body(plain_tvb, 0, body, source, destination)
            else
                body:add(f.raw_body, plain_tvb())
            end
        end
    elseif kind == 0x03 or kind == 0x04 then
        identity(item, buffer, 15, "Sender identity record")
        item:add(f.challenge, buffer(118, 16))
        if kind == 0x04 then
            item:add(f.temporary_key, buffer(134, 32))
            item:add(f.signature, buffer(166, 64))
        end
    elseif kind == 0x05 then
        item:add(f.temporary_key, buffer(15, 32))
        item:add(f.signature, buffer(47, 64))
    elseif kind == 0x06 then
        item:add(f.requested_destination, buffer(15, 2))
        item:add(f.sequence, buffer(17, 4))
        item:add(f.hop_count, buffer(21, 1))
    elseif kind == 0x07 then
        item:add(f.sequence, buffer(15, 4))
        item:add(f.hop_count, buffer(19, 1))
    elseif kind == 0x0a then
        item:add(f.original_source, buffer(15, 2))
        item:add(f.original_packet, buffer(17, 2))
    elseif kind == 0x0b then
        identity(item, buffer, 15, "Updated identity record")
    elseif kind == 0x0c then
        item:add(f.config_counter, buffer(15, 4))
        identity(item, buffer, 19, "Administrator identity record")
        local count = buffer(122, 1):uint()
        item:add(f.node_count, buffer(122, 1))
        for i = 0, count - 1 do item:add(f.route_node, buffer(123 + 2 * i, 2)) end
        item:add(f.admin_signature, buffer(123 + 2 * count, 64))
    elseif length > 15 then
        item:add(f.raw_body, buffer(15, length - 15))
    end
end

DissectorTable.get("wtap_encap"):add(wtap.USER0, lmcp)
