"""Bounded offline classic PCAP analysis. No network IO or packet persistence."""
from __future__ import annotations

import ipaddress
import math
import struct
from dataclasses import asdict, dataclass
from typing import Iterable

import dpkt

SCHEMA_VERSION = "flow-v1"
MAX_CAPTURE_BYTES = 10 * 1024 * 1024
MAX_PACKETS = 50_000
MAX_FLOWS = 10_000
IDLE_SECONDS = 60.0
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


class CaptureError(ValueError):
    """A user-safe error for invalid or unsupported captures."""


@dataclass
class Flow:
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    protocol: str
    first_seen: float
    last_seen: float
    forward_packets: int = 0
    reverse_packets: int = 0
    forward_bytes: int = 0
    reverse_bytes: int = 0
    syn_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    ack_count: int = 0
    packet_timestamps: list[float] | None = None

    def record(self, timestamp: float, length: int, source: tuple, flags: int = 0):
        if self.packet_timestamps is not None:
            self.packet_timestamps.append(timestamp)
        self.first_seen = min(self.first_seen, timestamp)
        self.last_seen = max(self.last_seen, timestamp)
        if source == (self.source_ip, self.source_port):
            self.forward_packets += 1
            self.forward_bytes += length
        else:
            self.reverse_packets += 1
            self.reverse_bytes += length
        self.syn_count += bool(flags & dpkt.tcp.TH_SYN)
        self.fin_count += bool(flags & dpkt.tcp.TH_FIN)
        self.rst_count += bool(flags & dpkt.tcp.TH_RST)
        self.ack_count += bool(flags & dpkt.tcp.TH_ACK)

    def result(self):
        result = asdict(self)
        if self.packet_timestamps is None:
            result.pop("packet_timestamps")
        duration = max(0.0, self.last_seen - self.first_seen)
        total_packets = self.forward_packets + self.reverse_packets
        total_bytes = self.forward_bytes + self.reverse_bytes
        result.update(duration_seconds=duration, total_packets=total_packets,
                      total_bytes=total_bytes, bytes_per_second=total_bytes / duration if duration else None,
                      packets_per_second=total_packets / duration if duration else None,
                      verdict="insufficient_evidence")
        return result


def _pcap_records(data: bytes, max_capture_bytes: int, max_packets: int) -> Iterable[tuple[float, bytes, int]]:
    if not 24 <= len(data) <= max_capture_bytes:
        raise CaptureError(f"Capture must be a classic PCAP file of at most {max_capture_bytes // (1024 * 1024)} MiB.")
    magic = _MAGIC.get(data[:4])
    if not magic:
        raise CaptureError("Unsupported file format. Use a classic PCAP capture (not PCAPNG).")
    order, scale = magic
    major, minor, _, _, snaplen, linktype = struct.unpack_from(order + "HHIIII", data, 4)
    if (major, minor) != (2, 4) or not 1 <= snaplen <= max_capture_bytes:
        raise CaptureError("Invalid PCAP header.")
    if linktype not in (1, 101, 228, 229):
        raise CaptureError("Unsupported link type. Use Ethernet or raw IPv4/IPv6 PCAP.")
    offset = 24
    packet_count = 0
    while offset < len(data):
        if len(data) - offset < 16:
            raise CaptureError("Truncated PCAP packet header.")
        seconds, fraction, captured_length, original_length = struct.unpack_from(order + "IIII", data, offset)
        offset += 16
        if (fraction >= scale or captured_length > snaplen or captured_length > original_length
                or captured_length > len(data) - offset):
            raise CaptureError("Invalid or truncated PCAP packet.")
        packet_count += 1
        if packet_count > max_packets:
            raise CaptureError(f"Capture exceeds the {max_packets:,d}-packet analysis limit.")
        packet = data[offset:offset + captured_length]
        offset += captured_length
        yield seconds + fraction / scale, packet, linktype


def _packet_metadata(packet: bytes, linktype: int):
    if linktype == 1:
        network = dpkt.ethernet.Ethernet(packet).data
    elif packet and packet[0] >> 4 == 4:
        network = dpkt.ip.IP(packet)
    elif packet and packet[0] >> 4 == 6:
        network = dpkt.ip6.IP6(packet)
    else:
        return None
    if not isinstance(network, (dpkt.ip.IP, dpkt.ip6.IP6)):
        return None
    if isinstance(network, dpkt.ip.IP) and (network.offset or network.mf):
        return None  # no reassembly; avoid invented transport features
    transport = network.data
    if isinstance(transport, dpkt.tcp.TCP):
        protocol, flags = "TCP", transport.flags
    elif isinstance(transport, dpkt.udp.UDP):
        protocol, flags = "UDP", 0
    else:
        return None
    return (str(ipaddress.ip_address(network.src)), transport.sport), (str(ipaddress.ip_address(network.dst)), transport.dport), protocol, len(network), flags


class FlowAccumulator:
    """The single aggregation implementation shared by offline and local capture."""
    def __init__(self, max_flows=MAX_FLOWS, *, include_timestamps=False):
        self.active: dict[tuple, Flow] = {}
        self.completed = []
        self.total = self.skipped = self.supported = 0
        self.max_flows = max_flows
        self.include_timestamps = include_timestamps

    def observe(self, timestamp, packet, linktype):
        self.total += 1
        try:
            meta = _packet_metadata(packet, linktype)
        except (dpkt.UnpackError, ValueError, IndexError, struct.error):
            meta = None
        if meta is None:
            self.skipped += 1
            return
        source, dest, protocol, length, flags = meta
        self.supported += 1
        key = (protocol, *sorted((source, dest)))
        flow = self.active.get(key)
        if flow and timestamp - flow.last_seen > IDLE_SECONDS:
            self.completed.append(flow)
            del self.active[key]
            flow = None
        if not flow:
            if len(self.active) + len(self.completed) >= self.max_flows:
                raise CaptureError(f"Capture exceeds the {self.max_flows:,d}-flow analysis limit.")
            flow = Flow(source[0], source[1], dest[0], dest[1], protocol, timestamp, timestamp,
                        packet_timestamps=[] if self.include_timestamps else None)
            self.active[key] = flow
        flow.record(timestamp, length, source, flags)

    def result(self):
        flows = [f.result() for f in self.completed + list(self.active.values())]
        flows.sort(key=lambda f: (f["first_seen"], f["source_ip"], f["source_port"]))
        return {"schema": SCHEMA_VERSION, "packets_observed": self.total,
                "packets_supported": self.supported, "packets_skipped": self.skipped,
                "flow_count": len(flows), "flows": flows,
                "classification_available": False, "limitations": [
            "Only captured TCP/UDP Ethernet or raw-IP traffic is counted; unsupported or fragmented packets may be skipped.",
            "Flow direction is the first observed endpoint, not proof of initiator identity.",
            "No compatible validated production flow model yet; these are measurements, not security verdicts."]}


def analyze_pcap(data: bytes, *, max_capture_bytes=MAX_CAPTURE_BYTES, max_packets=MAX_PACKETS,
                 max_flows=MAX_FLOWS, include_timestamps=False, research_prefix_packets=None) -> dict:
    """Return metadata only. No payload bytes, files, or external requests."""
    accumulator = FlowAccumulator(max_flows, include_timestamps=include_timestamps)
    records = _pcap_records(data, max_capture_bytes, max_packets)
    if research_prefix_packets is not None:
        from itertools import islice
        records = islice(records, research_prefix_packets)
    for timestamp, packet, linktype in records:
        accumulator.observe(timestamp, packet, linktype)
    output = accumulator.result()
    if research_prefix_packets is not None:
        output["research_prefix_packets"] = research_prefix_packets
    return output

def sample_capture() -> bytes:
    """Deterministic synthetic, offline documentation-address traffic; never transmitted."""
    import io
    from socket import inet_aton
    stream = io.BytesIO()
    writer = dpkt.pcap.Writer(stream, linktype=1)
    for i, (src, dst, sport, dport, flags) in enumerate([
        ("192.0.2.10", "198.51.100.20", 42000, 443, dpkt.tcp.TH_SYN),
        ("198.51.100.20", "192.0.2.10", 443, 42000, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK),
        ("192.0.2.10", "198.51.100.20", 42000, 443, dpkt.tcp.TH_ACK),
        ("192.0.2.10", "198.51.100.20", 42000, 443, dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK),
        ("192.0.2.10", "203.0.113.30", 43000, 8080, dpkt.tcp.TH_SYN),
    ]):
        tcp = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags)
        ip = dpkt.ip.IP(src=inet_aton(src), dst=inet_aton(dst), p=dpkt.ip.IP_PROTO_TCP, ttl=64, data=tcp)
        ip.len = len(ip)
        eth = dpkt.ethernet.Ethernet(src=b"\x02\x00\x00\x00\x00\x01",
                                    dst=b"\x02\x00\x00\x00\x00\x02", type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
        writer.writepkt(bytes(eth), ts=1_700_000_000 + i * 0.5)
    return stream.getvalue()