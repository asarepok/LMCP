-- LMCP packet fields for the USER0 captures produced by the simulation.
-- The layouts are defined in architecture.md §3 and §5.
local lmcp = Proto("lmcp", "LoRa Mesh Communication Protocol")
local capture_comment = Field.new("frame.comment")
local names = {
    [0x01] = "DATA", [0x02] = "DATAI", [0x03] = "AUTHA", [0x04] = "AUTHREP",
    [0x05] = "AUTHO", [0x06] = "RREQ", [0x07] = "RREP", [0x09] = "ACK",
    [0x0a] = "HACK", [0x0b] = "MODI", [0x0c] = "SRC", [0x0d] = "PING", [0x0e] = "PONG"
}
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
    raw_body = ProtoField.bytes("lmcp.raw_body", "Message body")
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

function lmcp.dissector(buffer, pinfo, tree)
    local length = buffer:len()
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
    local simulation_event
    pinfo.cols.src = string.format("0x%04x", source)
    pinfo.cols.dst = destination == 0xffff and "Broadcast" or string.format("0x%04x", destination)
    for _, field in ipairs({capture_comment()}) do
        local radio_source, radio_destination, radio_event = tostring(field):match("^LMCP%-SIM|([^|]+)|([^|]+)|([^|]+)$")
        if radio_source then
            simulation_event = radio_event
            pinfo.cols.src = radio_source
            pinfo.cols.dst = radio_destination
            local radio = item:add(lmcp, "Simulation radio event (not part of the packet)")
            radio:add(f.radio_source, radio_source)
            radio:add(f.radio_destination, radio_destination)
            radio:add(f.radio_event, radio_event)
            break
        end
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
