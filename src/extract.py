"""Read IPv4 headers from a capture file or from live traffic."""
from __future__ import annotations

import os
import tempfile

import pandas as pd
from scapy.all import IP, rdpcap, sniff

PROTOCOLS = {
    1: "ICMP", 2: "IGMP", 4: "IP-in-IP", 6: "TCP", 17: "UDP", 41: "IPv6-in-IP",
    47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP",
}

COLUMNS = [
    "packet_no", "time", "src_ip", "dst_ip", "version", "header_len", "tos",
    "total_len", "ip_id", "flag_reserved", "flag_df", "flag_mf", "flags",
    "frag_offset", "ttl", "protocol_num", "protocol", "checksum", "checksum_ok",
    "options_len", "option_names",
]


def checksum_is_valid(header: bytes) -> bool:
    """A valid IPv4 header adds up to 0xFFFF, so the final result is 0."""
    if len(header) % 2:
        header += b"\x00"
    total = sum((header[i] << 8) + header[i + 1] for i in range(0, len(header), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total & 0xFFFF) == 0


def _option_names(ip) -> str:
    names = []
    for opt in ip.options or []:
        name = type(opt).__name__.replace("IPOption_", "")
        names.append("Option" if name == "IPOption" else name)
    return ",".join(names)


def headers_from_packets(packets) -> pd.DataFrame:
    """Turn a list of Scapy packets into a table with one row per IPv4 packet."""
    rows = []
    for number, pkt in enumerate(packets, start=1):
        if IP not in pkt:
            continue  # ARP, IPv6 and other non-IPv4 packets are skipped
        ip = pkt[IP]
        header_len = int(ip.ihl or 0) * 4
        raw = bytes(ip)
        flags = int(ip.flags)
        flag_names = [n for bit, n in ((0x4, "RES"), (0x2, "DF"), (0x1, "MF")) if flags & bit]
        rows.append({
            "packet_no": number,
            "time": float(pkt.time),
            "src_ip": ip.src,
            "dst_ip": ip.dst,
            "version": int(ip.version),
            "header_len": header_len,
            "tos": int(ip.tos),
            "total_len": int(ip.len if ip.len is not None else len(raw)),
            "ip_id": int(ip.id),
            "flag_reserved": bool(flags & 0x4),
            "flag_df": bool(flags & 0x2),
            "flag_mf": bool(flags & 0x1),
            "flags": ",".join(flag_names) or "none",
            "frag_offset": int(ip.frag),
            "ttl": int(ip.ttl),
            "protocol_num": int(ip.proto),
            "protocol": PROTOCOLS.get(int(ip.proto), f"Proto {int(ip.proto)}"),
            "checksum": int(ip.chksum or 0),
            "checksum_ok": checksum_is_valid(raw[: max(header_len, 20)]),
            "options_len": max(header_len - 20, 0),
            "option_names": _option_names(ip) if header_len > 20 else "",
        })
    return pd.DataFrame(rows, columns=COLUMNS)


def load_pcap_bytes(data: bytes) -> pd.DataFrame:
    """Read an uploaded .pcap or .pcapng file."""
    path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
            tmp.write(data)
            path = tmp.name
        packets = rdpcap(path)
    except Exception as exc:  # scapy raises many different errors for bad files
        raise ValueError(f"This file could not be read as a packet capture ({exc}).") from exc
    finally:
        if path and os.path.exists(path):
            os.remove(path)
    return headers_from_packets(packets)


def capture_live(count: int = 100, timeout: int = 30, iface: str | None = None) -> pd.DataFrame:
    """Capture live packets. This usually needs administrator or root rights."""
    try:
        packets = sniff(count=count, timeout=timeout, iface=iface or None)
    except Exception as exc:
        raise RuntimeError(
            f"Live capture failed ({exc}). Run the app with administrator or root rights "
            "and check the interface name."
        ) from exc
    return headers_from_packets(packets)
