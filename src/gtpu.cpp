#include "gtpu.hpp"
#include <cstring>

static inline uint16_t be16(const uint8_t* p) {
  return (uint16_t(p[0]) << 8) | uint16_t(p[1]);
}
static inline uint32_t be32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

std::optional<GtpuInfo> parse_gtpu(const uint8_t* buf, size_t len) {
  // Minimum GTPv1 header is 8 bytes:
  // Flags(1), MsgType(1), Length(2), TEID(4)
  if (!buf || len < 8) return std::nullopt;

  uint8_t flags = buf[0];
  uint8_t version = (flags >> 5) & 0x07;  // bits 5..7
  bool pt = (flags >> 4) & 0x01;          // protocol type (should be 1 for GTP)
  bool ext = (flags >> 2) & 0x01;         // E
  bool seq = (flags >> 1) & 0x01;         // S
  bool npdu = (flags >> 0) & 0x01;        // PN

  if (version != 1) return std::nullopt;
  if (!pt) return std::nullopt;

  uint8_t msg_type = buf[1];
  uint16_t payload_len = be16(buf + 2);
  uint32_t teid = be32(buf + 4);

  size_t offset = 8;

  std::optional<uint16_t> seqno;
  // Optional fields exist if any of E/S/PN is set. In GTPv1-U, if any is set,
  // the next 4 bytes are: Sequence(2), N-PDU(1), NextExt(1)
  if (ext || seq || npdu) {
    if (len < offset + 4) return std::nullopt;
    uint16_t s = be16(buf + offset);
    uint8_t next_ext = buf[offset + 3];
    if (seq) seqno = s;
    offset += 4;

    // Extension headers chain if E=1. Each ext header:
    // ExtType(1 already in "next_ext"), Length(1 in 4-octet units excluding first 2 octets),
    // Content(variable), NextExtType(1)
    // Note: This implementation safely skips extension headers without decoding IE content.
    if (ext) {
      uint8_t ext_type = next_ext;
      while (ext_type != 0) {
        if (len < offset + 2) return std::nullopt;
        // buf[offset] = ext_type (some docs place ext type here), but we already have ext_type.
        uint8_t ext_len_units = buf[offset + 1];
        size_t ext_bytes = size_t(ext_len_units) * 4; // length in 4-octet units
        // total ext header bytes after the first 2 octets includes ext_bytes, plus 1 octet for next ext at end
        if (len < offset + 2 + ext_bytes + 1) return std::nullopt;
        // next ext type is last octet
        ext_type = buf[offset + 2 + ext_bytes];
        offset += 2 + ext_bytes + 1;
      }
    }
  }

  if (offset > len) return std::nullopt;

  // payload_len is length of "payload" after the first 8 bytes.
  // But if optional headers exist, they are included in that payload length.
  // We'll treat remaining buffer as inner payload for G-PDU (0xFF); for control messages it may differ.
  const uint8_t* inner = buf + offset;
  size_t inner_len = (len >= offset) ? (len - offset) : 0;

  GtpuInfo out;
  out.version = version;
  out.has_ext = ext;
  out.has_seq = seq;
  out.has_npdu = npdu;
  out.msg_type = msg_type;
  out.payload_len = payload_len;
  out.teid = teid;
  out.seq = seqno;
  out.header_bytes = offset;
  out.inner_payload = inner;
  out.inner_len = inner_len;

  return out;
}