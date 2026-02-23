#include <pcap.h>
#include <iostream>
#include <string>
#include <cstring>
#include <chrono>

#include "net_headers.hpp"
#include "gtpu.hpp"
#include "stats.hpp"
#include "util.hpp"

struct Config {
  std::string pcap_file;
  std::string iface;
  std::string filter = "udp port 2152";
  int interval_sec = 2;
};

static void usage() {
  std::cout <<
    "Usage:\n"
    "  gtpu_analyzer --pcap <file> [--interval N] [--filter \"...\"]\n"
    "  gtpu_analyzer --iface <iface> [--interval N] [--filter \"...\"]\n";
}

static bool parse_args(int argc, char** argv, Config& cfg) {
  for (int i = 1; i < argc; i++) {
    std::string a = argv[i];
    if (a == "--pcap" && i + 1 < argc) cfg.pcap_file = argv[++i];
    else if (a == "--iface" && i + 1 < argc) cfg.iface = argv[++i];
    else if (a == "--filter" && i + 1 < argc) cfg.filter = argv[++i];
    else if (a == "--interval" && i + 1 < argc) cfg.interval_sec = std::stoi(argv[++i]);
    else if (a == "--help") { usage(); return false; }
    else { std::cerr << "Unknown arg: " << a << "\n"; usage(); return false; }
  }
  if (cfg.pcap_file.empty() && cfg.iface.empty()) return false;
  if (!cfg.pcap_file.empty() && !cfg.iface.empty()) return false;
  return true;
}

struct Context {
  StatsStore stats;
  std::chrono::steady_clock::time_point last_report = std::chrono::steady_clock::now();
  int interval_sec = 2;
};

static void packet_cb(u_char* user, const pcap_pkthdr* h, const u_char* bytes) {
  auto* ctx = reinterpret_cast<Context*>(user);

  // Periodic report
  auto now = std::chrono::steady_clock::now();
  auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - ctx->last_report).count();
  if (elapsed >= ctx->interval_sec) {
    ctx->stats.report_and_reset_interval((double)elapsed);
    ctx->last_report = now;
  }

  if (!bytes || h->caplen < sizeof(EthHeader)) return;
  const uint8_t* p = bytes;
  size_t len = h->caplen;

  const EthHeader* eth = reinterpret_cast<const EthHeader*>(p);
  uint16_t ethertype = ntoh16(eth->ethertype);

  p += sizeof(EthHeader);
  len -= sizeof(EthHeader);

  // Handle VLAN tagged frames (0x8100) basic skip (optional)
  if (ethertype == 0x8100 && len >= 4) {
    // VLAN tag is 4 bytes; next ethertype at offset 2
    ethertype = ntoh16(*reinterpret_cast<const uint16_t*>(p + 2));
    p += 4;
    len -= 4;
  }

  // IP parsing
  const UDPHeader* udp = nullptr;
  const uint8_t* l4 = nullptr;
  size_t l4_len = 0;

  if (ethertype == 0x0800) {
    // IPv4
    if (len < sizeof(IPv4Header)) return;
    const IPv4Header* ip4 = reinterpret_cast<const IPv4Header*>(p);
    size_t ip_hl = ipv4_header_len(ip4->ver_ihl);
    if (ip_hl == 0 || len < ip_hl) return;
    if (ip4->protocol != 17) return; // UDP

    l4 = p + ip_hl;
    l4_len = len - ip_hl;
    if (l4_len < sizeof(UDPHeader)) return;
    udp = reinterpret_cast<const UDPHeader*>(l4);
  } else if (ethertype == 0x86DD) {
    // IPv6 (no extension-header walking in this minimal version)
    if (len < sizeof(IPv6Header)) return;
    const IPv6Header* ip6 = reinterpret_cast<const IPv6Header*>(p);
    if (ip6->next_header != 17) return; // UDP

    l4 = p + sizeof(IPv6Header);
    l4_len = len - sizeof(IPv6Header);
    if (l4_len < sizeof(UDPHeader)) return;
    udp = reinterpret_cast<const UDPHeader*>(l4);
  } else {
    return;
  }

  uint16_t sport = ntoh16(udp->src_port);
  uint16_t dport = ntoh16(udp->dst_port);
  if (!(sport == 2152 || dport == 2152)) return;

  const uint8_t* payload = reinterpret_cast<const uint8_t*>(l4) + sizeof(UDPHeader);
  size_t payload_len = l4_len - sizeof(UDPHeader);
  if (payload_len < 8) return;

  auto gtpu = parse_gtpu(payload, payload_len);
  if (!gtpu.has_value()) return;

  // Most user-plane packets are G-PDU (0xFF). We still count others.
  uint32_t teid = gtpu->teid;

  // Count bytes as UDP payload bytes (or inner payload bytes—your choice).
  ctx->stats.on_packet(teid, (uint32_t)payload_len, gtpu->seq);
}

int main(int argc, char** argv) {
  Config cfg;
  if (!parse_args(argc, argv, cfg)) { usage(); return 1; }

  char errbuf[PCAP_ERRBUF_SIZE]{0};
  pcap_t* handle = nullptr;

  if (!cfg.pcap_file.empty()) {
    handle = pcap_open_offline(cfg.pcap_file.c_str(), errbuf);
    if (!handle) { std::cerr << "pcap_open_offline failed: " << errbuf << "\n"; return 1; }
  } else {
    handle = pcap_open_live(cfg.iface.c_str(), 65535, 1, 1000, errbuf);
    if (!handle) { std::cerr << "pcap_open_live failed: " << errbuf << "\n"; return 1; }
  }

  // Compile & set filter
  bpf_program fp{};
  if (pcap_compile(handle, &fp, cfg.filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) == -1) {
    std::cerr << "pcap_compile failed: " << pcap_geterr(handle) << "\n";
    pcap_close(handle); return 1;
  }
  if (pcap_setfilter(handle, &fp) == -1) {
    std::cerr << "pcap_setfilter failed: " << pcap_geterr(handle) << "\n";
    pcap_freecode(&fp);
    pcap_close(handle); return 1;
  }
  pcap_freecode(&fp);

  Context ctx;
  ctx.interval_sec = cfg.interval_sec;

  std::cout << "GTP-U Analyzer running. Filter: " << cfg.filter << "\n";
  if (!cfg.pcap_file.empty()) std::cout << "Mode: offline pcap=" << cfg.pcap_file << "\n";
  else std::cout << "Mode: live iface=" << cfg.iface << "\n";

  int rc = pcap_loop(handle, 0, packet_cb, reinterpret_cast<u_char*>(&ctx));
  if (rc == -1) {
    std::cerr << "pcap_loop error: " << pcap_geterr(handle) << "\n";
  }

  // final report
  ctx.stats.report_and_reset_interval((double)cfg.interval_sec);

  pcap_close(handle);
  return (rc == -1) ? 1 : 0;
}