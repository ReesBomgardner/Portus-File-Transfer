-- Wireshark dissector for the Portus protocol (docs/protocol.md), on an unencrypted capture.
-- Written from the frame table in section 4 and the layouts in sections 5 to 8 of that
-- document, not from the Java. If a capture decodes cleanly here, the bytes on the wire match
-- the document.
--
--   tshark -X lua_script:tools/wireshark/portus.lua -d tcp.port==3002,portus -r capture.pcap -V
--   wireshark -X lua_script:tools/wireshark/portus.lua      (then Decode As… PORTUS)
--
-- Anything the document calls malformed is flagged with an expert error, so
--   tshark … -Y "_ws.expert.severity == error"
-- lists every frame that breaks the specification.

local portus = Proto("portus", "Portus Protocol")

local MAX_PAYLOAD = 65536
local HEADER = 5

local TYPES = {
  [0x10] = "HELLO", [0x11] = "HELLO_OK", [0x12] = "ERROR", [0x13] = "PING", [0x14] = "PONG",
  [0x15] = "OK", [0x20] = "LIST_SHARES", [0x21] = "SHARES", [0x22] = "LIST", [0x23] = "LIST_PAGE",
  [0x24] = "DELETE", [0x25] = "RENAME", [0x26] = "MKDIR", [0x30] = "DOWNLOAD", [0x31] = "DOWNLOAD_OK",
  [0x32] = "UPLOAD", [0x33] = "UPLOAD_OK", [0x34] = "DATA", [0x35] = "END",
}

local ERRORS = {
  [0x0001] = "MALFORMED_FRAME", [0x0002] = "FRAME_TOO_LARGE", [0x0003] = "UNEXPECTED_FRAME",
  [0x0004] = "UNSUPPORTED_VERSION", [0x0005] = "TOO_MANY_CONNECTIONS", [0x0006] = "TIMEOUT",
  [0x0007] = "INTERNAL_ERROR", [0x0008] = "ACCESS_REVOKED", [0x0100] = "ACCESS_DENIED",
  [0x0101] = "READ_ONLY", [0x0102] = "NOT_FOUND", [0x0103] = "INVALID_NAME",
  [0x0104] = "ALREADY_EXISTS", [0x0105] = "NAME_UNAVAILABLE", [0x0106] = "BUSY",
  [0x0107] = "FILE_TOO_LARGE", [0x0108] = "QUOTA_EXCEEDED", [0x0109] = "INVALID_OFFSET",
  [0x010A] = "HASH_MISMATCH", [0x010B] = "STORAGE_ERROR", [0x010C] = "FOLDER_NOT_EMPTY",
  [0x010D] = "INVALID_MOVE",
}

local f = {
  type    = ProtoField.uint8("portus.type", "Type", base.HEX, TYPES),
  length  = ProtoField.uint32("portus.length", "Payload length", base.DEC),
  magic   = ProtoField.bytes("portus.magic", "Magic"),
  min     = ProtoField.uint16("portus.min_version", "Minimum version", base.DEC),
  max     = ProtoField.uint16("portus.max_version", "Maximum version", base.DEC),
  extra   = ProtoField.bytes("portus.hello_extra", "Ignored bytes after max_version"),
  version = ProtoField.uint16("portus.version", "Version", base.DEC),
  maxname = ProtoField.uint16("portus.max_name_bytes", "Maximum name bytes", base.DEC),
  idle    = ProtoField.uint16("portus.idle_timeout_s", "Idle timeout (s)", base.DEC),
  maxfile = ProtoField.uint64("portus.max_file_size", "Maximum file size", base.DEC),
  code    = ProtoField.uint16("portus.error", "Error", base.HEX, ERRORS),
  fatal   = ProtoField.uint8("portus.fatal", "Fatal", base.DEC),
  count   = ProtoField.uint16("portus.count", "Count", base.DEC),
  share   = ProtoField.string("portus.share", "Share", base.UNICODE),
  name    = ProtoField.string("portus.name", "Name", base.UNICODE),
  path    = ProtoField.string("portus.path", "Path", base.UNICODE),
  folder  = ProtoField.string("portus.folder", "Folder", base.UNICODE),
  kind    = ProtoField.uint8("portus.kind", "Kind", base.DEC, { [1] = "file", [2] = "folder" }),
  from    = ProtoField.string("portus.from", "From", base.UNICODE),
  to      = ProtoField.string("portus.to", "To", base.UNICODE),
  after   = ProtoField.string("portus.after", "After", base.UNICODE),
  namelen = ProtoField.uint16("portus.name_length", "Name length", base.DEC),
  access  = ProtoField.uint8("portus.access", "Access", base.DEC, { [1] = "read-only", [2] = "read-write" }),
  cap     = ProtoField.uint64("portus.capacity", "Capacity", base.DEC),
  used    = ProtoField.uint64("portus.used", "Used", base.DEC),
  limit   = ProtoField.uint16("portus.limit", "Limit", base.DEC),
  more    = ProtoField.uint8("portus.more", "More", base.DEC),
  size    = ProtoField.uint64("portus.size", "Size", base.DEC),
  mtime   = ProtoField.int64("portus.mtime", "Modified (ms since 1970)", base.DEC),
  offset  = ProtoField.uint64("portus.offset", "Offset", base.DEC),
  flags   = ProtoField.uint8("portus.flags", "Flags", base.HEX),
  fover   = ProtoField.bool("portus.flags.overwrite", "OVERWRITE", 8, nil, 0x01),
  fres    = ProtoField.bool("portus.flags.resume", "RESUME", 8, nil, 0x02),
  frec    = ProtoField.bool("portus.flags.recursive", "RECURSIVE", 8, nil, 0x04),
  data    = ProtoField.bytes("portus.data", "File content"),
  sha256  = ProtoField.bytes("portus.sha256", "SHA-256"),
}
portus.fields = f

local e = {
  malformed = ProtoExpert.new("portus.malformed", "Malformed frame", expert.group.MALFORMED, expert.severity.ERROR),
  toolarge  = ProtoExpert.new("portus.too_large", "Frame too large", expert.group.MALFORMED, expert.severity.ERROR),
  unknown   = ProtoExpert.new("portus.unknown_type", "Unknown frame type", expert.group.PROTOCOL, expert.severity.ERROR),
}
portus.experts = e

-- A cursor over one payload. Every read is checked against what is left; running out is
-- reported once and stops the frame, as the specification's "payload shorter than its layout".
local function cursor(tvb, tree)
  local c = { pos = 0, len = tvb:len(), ok = true }
  function c.need(n, what)
    if not c.ok then return false end
    if c.pos + n > c.len then
      tree:add_proto_expert_info(e.malformed, "payload ends inside " .. what)
      c.ok = false
      return false
    end
    return true
  end
  function c.take(n) local r = tvb(c.pos, n); c.pos = c.pos + n; return r end
  function c.uint(field, n, what)
    if not c.need(n, what) then return nil end
    local r = c.take(n); tree:add(field, r); return r
  end
  function c.u64(field, what)
    if not c.need(8, what) then return nil end
    local r = c.take(8)
    local item = tree:add(field, r)
    if r(0, 1):uint() >= 0x80 then item:add_proto_expert_info(e.malformed, what .. " is above 2^63-1") end
    return r
  end
  function c.flag01(field, what)
    local r = c.uint(field, 1, what)
    if r and r:uint() > 1 then tree:add_proto_expert_info(e.malformed, what .. " must be 0 or 1") end
    return r
  end
  -- A name (section 5.1, at most 1,024 bytes) or a path (section 5.2, at most 4,096): the
  -- same encoding, a two-byte length and then UTF-8.
  function c.text(field, what, may_be_empty, limit)
    if not c.need(2, what .. " length") then return nil end
    local l = c.take(2)
    local n = l:uint()
    tree:add(f.namelen, l)
    if n > limit then tree:add_proto_expert_info(e.malformed, what .. " is longer than " .. limit .. " bytes") end
    if n == 0 and not may_be_empty then tree:add_proto_expert_info(e.malformed, what .. " is empty") end
    if not c.need(n, what) then return nil end
    if n == 0 then tree:add(field, ""):set_generated(); return "" end
    local r = c.take(n)
    tree:add(field, r, r:string(ENC_UTF_8))
    return r:string(ENC_UTF_8)
  end
  function c.name(field, what, may_be_empty) return c.text(field, what, may_be_empty, 1024) end
  function c.path(field, what, may_be_empty) return c.text(field, what, may_be_empty, 4096) end
  function c.finish(what)
    if c.ok and c.pos < c.len then
      tree:add_proto_expert_info(e.malformed, what .. " has " .. (c.len - c.pos) .. " bytes after its last field")
    end
  end
  return c
end

local function empty(tvb, tree, what)
  if tvb:len() > 0 then tree:add_proto_expert_info(e.malformed, what .. " must have no payload") end
end

local PAYLOAD = {}

PAYLOAD[0x10] = function(tvb, tree)
  local c = cursor(tvb, tree)
  if not c.need(8, "HELLO") then return "" end
  local magic = c.take(4)
  local item = tree:add(f.magic, magic)
  if magic:uint() ~= 0x50525453 then item:add_proto_expert_info(e.malformed, "not the Portus magic number") end
  local min = c.uint(f.min, 2, "min_version"):uint()
  local max = c.uint(f.max, 2, "max_version"):uint()
  if min > max then tree:add_proto_expert_info(e.malformed, "min_version is above max_version") end
  if c.pos < c.len then tree:add(f.extra, tvb(c.pos)) end -- allowed in HELLO only
  return string.format("versions %d-%d", min, max)
end

PAYLOAD[0x11] = function(tvb, tree)
  local c = cursor(tvb, tree)
  local v = c.uint(f.version, 2, "version")
  c.uint(f.maxname, 2, "max_name_bytes"); c.uint(f.idle, 2, "idle_timeout_s"); c.u64(f.maxfile, "max_file_size")
  c.finish("HELLO_OK")
  return v and ("version " .. v:uint()) or ""
end

PAYLOAD[0x12] = function(tvb, tree)
  local c = cursor(tvb, tree)
  local code = c.uint(f.code, 2, "code")
  local fatal = c.flag01(f.fatal, "fatal")
  c.finish("ERROR")
  if not code then return "" end
  return (ERRORS[code:uint()] or string.format("0x%04x", code:uint())) .. ((fatal and fatal:uint() == 1) and " (fatal)" or "")
end

PAYLOAD[0x13] = function(tvb, tree) empty(tvb, tree, "PING"); return "" end
PAYLOAD[0x14] = function(tvb, tree) empty(tvb, tree, "PONG"); return "" end
PAYLOAD[0x15] = function(tvb, tree) empty(tvb, tree, "OK"); return "" end
PAYLOAD[0x20] = function(tvb, tree) empty(tvb, tree, "LIST_SHARES"); return "" end

PAYLOAD[0x21] = function(tvb, tree)
  local c = cursor(tvb, tree)
  local count = c.uint(f.count, 2, "count")
  local n = count and count:uint() or 0
  for _ = 1, n do
    if not c.ok then break end
    c.name(f.share, "share name", false)
    local a = c.uint(f.access, 1, "access")
    if a and a:uint() ~= 1 and a:uint() ~= 2 then tree:add_proto_expert_info(e.malformed, "access must be 1 or 2") end
    c.u64(f.cap, "capacity"); c.u64(f.used, "used")
  end
  c.finish("SHARES")
  return n .. " shares"
end

PAYLOAD[0x22] = function(tvb, tree)
  local c = cursor(tvb, tree)
  local share = c.name(f.share, "share", false)
  local folder = c.path(f.folder, "folder", true)
  local after = c.name(f.after, "after", true)
  c.uint(f.limit, 2, "limit"); c.finish("LIST")
  return (share or "") .. "/" .. (folder or "") .. ((after and after ~= "") and (" after " .. after) or "")
end

PAYLOAD[0x23] = function(tvb, tree)
  local c = cursor(tvb, tree)
  local more = c.flag01(f.more, "more")
  local count = c.uint(f.count, 2, "count")
  local n = count and count:uint() or 0
  for _ = 1, n do
    if not c.ok then break end
    c.name(f.name, "name", false)
    local k = c.uint(f.kind, 1, "kind")
    if k and k:uint() ~= 1 and k:uint() ~= 2 then tree:add_proto_expert_info(e.malformed, "kind must be 1 or 2") end
    c.u64(f.size, "size"); c.uint(f.mtime, 8, "mtime")
  end
  c.finish("LIST_PAGE")
  return n .. " entries" .. ((more and more:uint() == 1) and ", more" or "")
end

-- Section 5.3: OVERWRITE (0x01) for RENAME and UPLOAD, RESUME (0x02) for UPLOAD, RECURSIVE
-- (0x04) for DELETE; any other bit set is malformed.
local FLAG_VALUES = {   -- the values each mask allows, without bit operations (Lua 5.1 to 5.4)
  [0x01] = { [0] = true, [1] = true },
  [0x03] = { [0] = true, [1] = true, [2] = true, [3] = true },
  [0x04] = { [0] = true, [4] = true },
}

local function flags(c, tree, allowed, what)
  if not c.need(1, "flags") then return nil end
  local r = c.take(1)
  local item = tree:add(f.flags, r)
  if allowed ~= 0x04 then item:add(f.fover, r) end
  if allowed == 0x03 then item:add(f.fres, r) end
  if allowed == 0x04 then item:add(f.frec, r) end
  if not FLAG_VALUES[allowed][r:uint()] then
    item:add_proto_expert_info(e.malformed, what .. " flags has undefined bits set")
  end
  return r
end

PAYLOAD[0x24] = function(tvb, tree)
  local c = cursor(tvb, tree)
  c.name(f.share, "share", false)
  local path = c.path(f.path, "path", false)
  local fl = flags(c, tree, 0x04, "DELETE")
  c.finish("DELETE")
  return (path or "") .. ((fl and fl:uint() == 4) and ", RECURSIVE" or "")
end

PAYLOAD[0x26] = function(tvb, tree)
  local c = cursor(tvb, tree)
  c.name(f.share, "share", false)
  local path = c.path(f.path, "path", false)
  c.finish("MKDIR")
  return path or ""
end

PAYLOAD[0x25] = function(tvb, tree)
  local c = cursor(tvb, tree)
  c.name(f.share, "share", false)
  local from = c.path(f.from, "from", false)
  local to = c.path(f.to, "to", false)
  flags(c, tree, 0x01, "RENAME"); c.finish("RENAME")
  return (from or "") .. " -> " .. (to or "")
end

PAYLOAD[0x30] = function(tvb, tree)
  local c = cursor(tvb, tree)
  c.name(f.share, "share", false)
  local name = c.path(f.path, "path", false)
  local off = c.u64(f.offset, "offset"); c.finish("DOWNLOAD")
  return (name or "") .. (off and (" from " .. tostring(off:uint64())) or "")
end

PAYLOAD[0x31] = function(tvb, tree)
  local c = cursor(tvb, tree)
  local size = c.u64(f.size, "size"); c.uint(f.mtime, 8, "mtime"); c.finish("DOWNLOAD_OK")
  return size and (tostring(size:uint64()) .. " bytes") or ""
end

PAYLOAD[0x32] = function(tvb, tree)
  local c = cursor(tvb, tree)
  c.name(f.share, "share", false)
  local name = c.path(f.path, "path", false)
  local size = c.u64(f.size, "size")
  flags(c, tree, 0x03, "UPLOAD"); c.finish("UPLOAD")
  return (name or "") .. (size and (", " .. tostring(size:uint64()) .. " bytes") or "")
end

PAYLOAD[0x33] = function(tvb, tree)
  local c = cursor(tvb, tree)
  local off = c.u64(f.offset, "offset"); c.finish("UPLOAD_OK")
  return off and ("offset " .. tostring(off:uint64())) or ""
end

PAYLOAD[0x34] = function(tvb, tree)
  if tvb:len() == 0 then tree:add_proto_expert_info(e.malformed, "DATA with no bytes"); return "" end
  tree:add(f.data, tvb())
  return tvb:len() .. " bytes"
end

PAYLOAD[0x35] = function(tvb, tree)
  local c = cursor(tvb, tree)
  if c.need(32, "sha256") then tree:add(f.sha256, c.take(32)) end
  c.finish("END")
  return ""
end

local function frame_length(tvb, pinfo, offset)
  local length = tvb(offset + 1, 4):uint()
  -- A length above the limit is an error at the header; don't ask TCP for 4 GiB more.
  if length > MAX_PAYLOAD then return HEADER end
  return HEADER + length
end

local function dissect_frame(tvb, pinfo, root)
  local kind = tvb(0, 1):uint()
  local length = tvb(1, 4):uint()
  local name = TYPES[kind]
  local tree = root:add(portus, tvb(), "Portus, " .. (name or string.format("unknown type 0x%02x", kind)))
  tree:add(f.type, tvb(0, 1))
  local litem = tree:add(f.length, tvb(1, 4))
  local summary = name or string.format("type 0x%02x", kind)
  if length > MAX_PAYLOAD then
    litem:add_proto_expert_info(e.toolarge, "length " .. length .. " is above 65,536")
    summary = summary .. " [frame too large]"
  elseif not name then
    tree:add_proto_expert_info(e.unknown, "this version defines no such frame type")
  else
    -- A zero-length range at the end of a buffer is not a valid range, so an empty payload
    -- gets an empty buffer of its own.
    local payload = length > 0 and tvb(HEADER, length):tvb() or ByteArray.new():tvb("empty payload")
    local detail = PAYLOAD[kind](payload, tree)
    if detail ~= "" then summary = summary .. " " .. detail end
  end
  pinfo.cols.protocol = "PORTUS"
  local info = tostring(pinfo.cols.info)
  if pinfo.private.portus_seen then pinfo.cols.info = info .. " | " .. summary else pinfo.cols.info = summary end
  pinfo.private.portus_seen = "1"
  return tvb:len()
end

function portus.dissector(tvb, pinfo, tree)
  dissect_tcp_pdus(tvb, tree, HEADER, frame_length, dissect_frame)
  return tvb:len()
end

DissectorTable.get("tcp.port"):add_for_decode_as(portus)
