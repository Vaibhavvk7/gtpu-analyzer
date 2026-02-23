#pragma once
#include <cstdint>
#include <cstddef>
#include <optional>

struct GtpuInfo {
  uint8_t version;       // should be 1
  bool has_ext;
  bool has_seq;
  bool has_npdu;
  uint8_t msg_type;      // 0xFF = G-PDU (most common)
  uint16_t payload_len;  // per GTP header
  uint32_t teid;

  std::optional<uint16_t> seq; // only if has_seq
  size_t header_bytes;         // total bytes consumed by GTP-U header (incl optional/ext)
  const uint8_t* inner_payload;
  size_t inner_len;
};

// Parse GTPv1-U from buffer that starts at GTP header.
// Returns nullopt if invalid or incomplete.
std::optional<GtpuInfo> parse_gtpu(const uint8_t* buf, size_t len);