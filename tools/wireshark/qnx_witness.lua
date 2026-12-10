-- Wireshark® is a registered trademark of the Wireshark Foundation. QNX Witness is an independent project and is not affiliated with or endorsed by the Wireshark Foundation.
local witness = Proto("qnx_witness", "QNX Witness traceevent_t")
local fields = {
    header = ProtoField.uint32("qnx_witness.header", "Header", base.HEX),
    time_low = ProtoField.uint32("qnx_witness.time_low", "Time low", base.HEX),
    d1 = ProtoField.uint32("qnx_witness.d1", "Data 1", base.DEC),
    d2 = ProtoField.uint32("qnx_witness.d2", "Data 2", base.DEC),
    cpu = ProtoField.uint8("qnx_witness.cpu", "CPU", base.DEC),
    class = ProtoField.uint8("qnx_witness.class", "Class", base.DEC),
    event = ProtoField.uint16("qnx_witness.event", "Event", base.DEC)
}
witness.fields = fields

function witness.dissector(buffer, pinfo, tree)
    if buffer:len() ~= 16 then
        return 0
    end
    local header = buffer(0, 4):le_uint()
    local class = math.floor(header / 1024) % 32
    local event = header % 1024
    local cpu = math.floor(header / 16777216) % 64
    local subtree = tree:add(witness, buffer(), "QNX Witness traceevent_t")
    subtree:add_le(fields.header, buffer(0, 4))
    subtree:add_le(fields.time_low, buffer(4, 4))
    subtree:add_le(fields.d1, buffer(8, 4))
    subtree:add_le(fields.d2, buffer(12, 4))
    subtree:add(fields.cpu, cpu)
    subtree:add(fields.class, class)
    subtree:add(fields.event, event)
    pinfo.cols.protocol = "QNX Witness"
    if class == 2 and event == 26 then
        pinfo.cols.info = string.format("KER_CALL:SIGNAL_KILL/26 pid=%d signo=%d",
                                        buffer(8, 4):le_uint(), buffer(12, 4):le_uint())
    elseif class == 7 and event == 7 then
        pinfo.cols.info = string.format("COMM:SND_PULSE_UN/7 scoid=0x%08x pid=%d",
                                        buffer(8, 4):le_uint(), buffer(12, 4):le_uint())
    else
        pinfo.cols.info = string.format("traceevent_t class=%d event=%d", class, event)
    end
    return 16
end

local user0 = wtap.USER0
DissectorTable.get("wtap_encap"):add(user0, witness)
