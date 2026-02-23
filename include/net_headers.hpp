#pragma once
#include <cstdint>

#pragma pack(push, 1)

struct EthHeader {
  uint8_t dst[6];
  uint8_t src[6];
  uint16_t ethertype; // big-endian
};

struct IPv4Header {
  uint8_t ver_ihl;
  uint8_t tos;
  uint16_t total_len;
  uint16_t id;
  uint16_t frag_off;
  uint8_t ttl;
  uint8_t protocol;
  uint16_t checksum;
  uint32_t src;
  uint32_t dst;
};

struct IPv6Header {
  uint32_t ver_tc_fl; // version(4), tc(8), flowlabel(20)
  uint16_t payload_len;
  uint8_t next_header;
  uint8_t hop_limit;
  uint8_t src[16];
  uint8_t dst[16];
};

struct UDPHeader {
  uint16_t src_port;
  uint16_t dst_port;
  uint16_t len;
  uint16_t checksum;
};

#pragma pack(pop)