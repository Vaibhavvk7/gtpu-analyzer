#pragma once
#include <cstdint>
#include <cstddef>

uint16_t ntoh16(uint16_t x);
uint32_t ntoh32(uint32_t x);

// returns IP header length (bytes) for IPv4, 0 if invalid
size_t ipv4_header_len(uint8_t ver_ihl);