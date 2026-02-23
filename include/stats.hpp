#pragma once
#include <cstdint>
#include <unordered_map>
#include <optional>
#include <string>

struct TeidStats {
  uint64_t packets = 0;
  uint64_t bytes = 0;

  // sequence tracking (only if we observe seq numbers)
  bool seq_seen = false;
  uint16_t last_seq = 0;
  uint64_t seq_gaps = 0;
  uint64_t out_of_order = 0;

  // interval counters
  uint64_t interval_packets = 0;
  uint64_t interval_bytes = 0;
};

class StatsStore {
public:
  void on_packet(uint32_t teid, uint32_t bytes, std::optional<uint16_t> seq);
  void report_and_reset_interval(double interval_sec);

private:
  std::unordered_map<uint32_t, TeidStats> by_teid_;
};