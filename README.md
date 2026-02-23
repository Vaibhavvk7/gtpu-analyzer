# 5G GTP-U Packet Analyzer (C++ / libpcap)

A lightweight C++ analyzer for **GTPv1-U (UDP/2152)** traffic that extracts **per-TEID tunnel telemetry** from offline PCAP/PCAPNG files or live interfaces.

## Features
- Offline parsing of `.pcap` / `.pcapng` and live capture mode
- GTPv1-U header parsing: TEID + optional fields (sequence, extensions when present)
- Per-TEID aggregation: packets/sec, Mbps, bytes, sequence gaps / out-of-order counters
- Configurable reporting interval and BPF filter

## Build
### macOS
```bash
brew install cmake libpcap
mkdir -p build && cd build
cmake ..
cmake --build . -j
```

## Run
### Offline (PCAP/PCAPNG)
```bash
./gtpu_analyzer --pcap ../samples/sample.pcapng --interval 2
```
### Live capture
```bash
sudo ./gtpu_analyzer --iface <iface> --interval 2
```

### Custom filter
```bash
./gtpu_analyzer --pcap ../samples/sample.pcapng --filter "udp and port 2152" --interval 2
```

### Custom filter
```code
=== Interval Report (2s) ===
TEID        pps         Mbps          pkts        bytes         gaps        ooo
925827072   3237.5      28.642        6475        7160408       0           0
134348800   1752.0      1.006         3504        251513        0           0
```