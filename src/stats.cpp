#include "stats.hpp"
#include <iostream>
#include <iomanip>

void StatsStore::on_packet(uint32_t teid, uint32_t bytes, std::optional<uint16_t> seq) {
  auto& s = by_teid_[teid];
  s.packets++;
  s.bytes += bytes;
  s.interval_packets++;
  s.interval_bytes += bytes;

  if (seq.has_value()) {
    uint16_t cur = seq.value();
    if (!s.seq_seen) {
      s.seq_seen = true;
      s.last_seq = cur;
    } else {
      // naive gap detection in modulo-16bit space
      uint16_t expected = uint16_t(s.last_seq + 1);
      if (cur == expected) {
        // ok
      } else {
        // detect out-of-order vs gap
        // compute forward distance
        uint16_t dist = uint16_t(cur - expected);
        if (dist < 0x8000) {
          // likely gap forward
          s.seq_gaps += dist;
        } else {
          // likely out-of-order/backward
          s.out_of_order++;
        }
      }
      s.last_seq = cur;
    }
  }
}

void StatsStore::report_and_reset_interval(double interval_sec) {
  std::cout << "\n=== Interval Report (" << interval_sec << "s) ===\n";
  std::cout << std::left
            << std::setw(12) << "TEID"
            << std::setw(12) << "pps"
            << std::setw(14) << "Mbps"
            << std::setw(12) << "pkts"
            << std::setw(14) << "bytes"
            << std::setw(12) << "gaps"
            << std::setw(12) << "ooo"
            << "\n";

  for (auto& kv : by_teid_) {
    uint32_t teid = kv.first;
    TeidStats& s = kv.second;

    double pps = interval_sec > 0 ? (double)s.interval_packets / interval_sec : 0;
    double mbps = interval_sec > 0 ? (double)s.interval_bytes * 8.0 / interval_sec / 1e6 : 0;

    std::cout << std::left
              << std::setw(12) << teid
              << std::setw(12) << std::fixed << std::setprecision(1) << pps
              << std::setw(14) << std::fixed << std::setprecision(3) << mbps
              << std::setw(12) << s.interval_packets
              << std::setw(14) << s.interval_bytes
              << std::setw(12) << s.seq_gaps
              << std::setw(12) << s.out_of_order
              << "\n";

    // reset interval
    s.interval_packets = 0;
    s.interval_bytes = 0;
  }
}