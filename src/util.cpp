#include "util.hpp"

uint16_t ntoh16(uint16_t x) {
  return uint16_t((x >> 8) | (x << 8));
}

uint32_t ntoh32(uint32_t x) {
  return ((x & 0xFF000000) >> 24) |
         ((x & 0x00FF0000) >> 8)  |
         ((x & 0x0000FF00) << 8)  |
         ((x & 0x000000FF) << 24);
}

size_t ipv4_header_len(uint8_t ver_ihl) {
  uint8_t ihl = ver_ihl & 0x0F;
  if (ihl < 5) return 0;
  return size_t(ihl) * 4;
}