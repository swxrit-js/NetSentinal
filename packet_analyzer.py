"""PCAP reading (metadata only) and synthetic demo events.

Scapy is imported lazily so the rest of the app (and demo mode) works even
if Scapy is not installed. Payloads are never stored.
"""
import random
from pathlib import Path


class PcapError(Exception):
    """Raised for user-facing problems reading a capture."""


def _tcp_flags_to_str(flags):
    return str(flags) if flags is not None else ""


def read_pcap(path):
    """Read a .pcap/.pcapng and return (events, skipped_count).

    Only metadata is extracted: timestamp, IPs, protocol, ports, TCP flags, length.
    Non-IP packets are skipped and counted.
    """
    path = Path(path)
    if not path.is_file():
        raise PcapError("The capture file was not found.")
    if path.stat().st_size == 0:
        raise PcapError("The capture file is empty.")
    try:
        from scapy.all import PcapReader, IP, IPv6, TCP, UDP, ICMP  # noqa: F401
    except ImportError as exc:
        raise PcapError("Scapy is not installed. Run: pip install -r requirements.txt") from exc

    events, skipped = [], 0
    try:
        with PcapReader(str(path)) as reader:
            for pkt in reader:
                try:
                    if IP in pkt:
                        ip = pkt[IP]
                        src, dst, proto_num = ip.src, ip.dst, ip.proto
                    elif IPv6 in pkt:
                        ip = pkt[IPv6]
                        src, dst, proto_num = ip.src, ip.dst, ip.nh
                    else:
                        skipped += 1
                        continue
                    sport = dport = None
                    flags = ""
                    if TCP in pkt:
                        proto = "TCP"
                        sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
                        flags = _tcp_flags_to_str(pkt[TCP].flags)
                    elif UDP in pkt:
                        proto = "UDP"
                        sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
                    elif ICMP in pkt or proto_num in (1, 58):
                        proto = "ICMP"
                    else:
                        proto = f"IP-{proto_num}"
                    events.append({
                        "ts": float(pkt.time), "src": src, "dst": dst, "proto": proto,
                        "sport": sport, "dport": dport, "flags": flags,
                        "length": len(pkt),
                    })
                except Exception:
                    skipped += 1  # unsupported/malformed single packet
    except Exception as exc:
        if events:  # truncated file: keep what we could read
            return events, skipped
        raise PcapError(
            "This file could not be read as a valid PCAP/PCAPNG capture.") from exc
    return events, skipped


def synthetic_events(base_ts=1_700_000_000.0, seed=42):
    """Clearly synthetic, deterministic events that trigger at least one alert per rule (a growing SYN burst escalates MEDIUM to HIGH).

    Addresses use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
    that are reserved and never routed on the Internet.
    """
    rng = random.Random(seed)
    ev = []

    # Normal background traffic from 5 hosts
    for i in range(120):
        ev.append({"ts": base_ts + i * 2.5, "src": f"192.0.2.{10 + i % 5}",
                   "dst": "198.51.100.10", "proto": "TCP", "sport": 40000 + i,
                   "dport": rng.choice([80, 443]), "flags": "PA", "length": 120})

    # Port-scan-like: one source, 40 distinct ports, 0.1s apart
    for i in range(40):
        ev.append({"ts": base_ts + 100 + i * 0.1, "src": "203.0.113.50",
                   "dst": "198.51.100.10", "proto": "TCP", "sport": 50000,
                   "dport": 1000 + i, "flags": "S", "length": 60})

    # SYN burst: one source, 160 SYNs to one port in 8 s
    for i in range(160):
        ev.append({"ts": base_ts + 150 + i * 0.05, "src": "203.0.113.77",
                   "dst": "198.51.100.20", "proto": "TCP", "sport": 30000 + i,
                   "dport": 8080, "flags": "S", "length": 60})

    # Traffic spike: one source, 250 UDP packets in 5 s
    for i in range(250):
        ev.append({"ts": base_ts + 200 + i * 0.02, "src": "203.0.113.99",
                   "dst": "198.51.100.30", "proto": "UDP", "sport": 5000,
                   "dport": 5353, "flags": "", "length": 200})
    return ev
