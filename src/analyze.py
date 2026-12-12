"""Rule checks for IPv4 headers. Each rule returns a Finding."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

import pandas as pd

from .knowledge import RULES, RULE_FIELDS

SEVERITIES = ["none", "info", "low", "medium", "high", "critical"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
WEIGHT = {"none": 0, "info": 0, "low": 5, "medium": 20, "high": 45, "critical": 70}


@dataclass
class Finding:
    rule: str
    severity: str
    detail: str

    @property
    def field(self) -> str:
        return RULE_FIELDS.get(self.rule, "")


def _ip(text):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def check_packet(r) -> list[Finding]:
    """Check one packet (a row of the header table)."""
    out: list[Finding] = []

    def add(rule, severity, detail):
        out.append(Finding(rule, severity, detail))

    src, dst = _ip(r.src_ip), _ip(r.dst_ip)
    payload = r.total_len - r.header_len

    if r.version != 4:
        add("BAD_VERSION", "high", f"The version field is {r.version}, not 4.")
    if r.header_len < 20:
        add("SHORT_HEADER", "critical", f"The header length is {r.header_len} bytes. The minimum is 20.")
    if r.total_len < max(r.header_len, 20):
        add("BAD_LENGTH", "high", f"Total length is {r.total_len} bytes, smaller than the {r.header_len}-byte header.")

    # TTL. Multicast and link-local traffic uses TTL 1 on purpose, so it is skipped.
    local_scope = dst is not None and (dst.is_multicast or dst.is_link_local or str(dst) == "255.255.255.255")
    if r.ttl == 0:
        add("TTL_ZERO", "high", "The TTL is 0. A router should have dropped this packet already.")
    elif r.ttl <= 5 and not local_scope:
        extra = " Traceroute uses this on purpose." if r.ttl == 1 else ""
        add("LOW_TTL", "medium", f"The TTL is only {r.ttl}.{extra}")

    if src is not None:
        if r.src_ip == r.dst_ip and not src.is_loopback:
            add("SRC_EQ_DST", "high", f"Source and destination are both {r.src_ip}.")
        if src.is_multicast or src.is_reserved:
            add("BAD_SOURCE", "high", f"The source address {r.src_ip} cannot be a normal sender.")
        elif src.is_unspecified and str(dst) != "255.255.255.255":
            add("BAD_SOURCE", "medium", "The source address is 0.0.0.0, and the packet is not a DHCP broadcast.")
        if src.is_loopback and dst is not None and not dst.is_loopback:
            add("LOOPBACK_ON_WIRE", "high", f"The source {r.src_ip} is a loopback address but the destination is {r.dst_ip}.")

    if not r.checksum_ok:
        add("BAD_CHECKSUM", "medium", f"The header checksum 0x{r.checksum:04x} does not match the header.")
    if r.flag_reserved:
        add("RESERVED_FLAG", "medium", "The reserved flag bit is set. It must be 0.")
    if r.flag_df and r.flag_mf:
        add("DF_AND_MF", "high", "Both Don't Fragment and More Fragments are set.")

    if r.flag_mf or r.frag_offset > 0:
        where = "the first piece" if r.frag_offset == 0 else f"offset {r.frag_offset * 8} bytes"
        add("FRAGMENT", "low", f"This is a fragment at {where}.")
        if r.frag_offset == 1:
            add("TINY_FRAGMENT", "high", "The fragment offset is 1, which is the tiny-fragment trick.")
        if r.flag_mf and payload % 8 != 0:
            add("FRAG_LENGTH", "medium", f"A fragment with more to follow carries {payload} bytes, which is not a multiple of 8.")
        if r.frag_offset * 8 + payload > 65535:
            add("OVERSIZE_FRAGMENT", "critical", f"Offset {r.frag_offset * 8} plus {payload} data bytes is above 65,535.")

    if r.options_len > 0:
        names = r.option_names or "unknown"
        if "LSRR" in names or "SSRR" in names:
            add("SOURCE_ROUTE", "high", f"The header carries a source-route option ({names}).")
        else:
            add("IP_OPTIONS", "low", f"The header carries {r.options_len} bytes of options ({names}).")

    if r.protocol_num == 0 or r.protocol_num >= 143:
        add("UNUSUAL_PROTOCOL", "medium", f"Protocol number {r.protocol_num} is unassigned, experimental or reserved.")
    return out


def analyze(df: pd.DataFrame) -> pd.DataFrame:
    """Add findings, severity and a risk score (0 to 100) to every packet."""
    df = df.copy()
    findings = [check_packet(r) for r in df.itertuples(index=False)]

    # Capture-level rule: one source whose TTL swings widely.
    if len(df):
        stats = df.groupby("src_ip")["ttl"].agg(["count", "min", "max"])
        wild = set(stats[(stats["count"] >= 5) & (stats["max"] - stats["min"] >= 30)].index)
        for i, src in enumerate(df["src_ip"]):
            if src in wild:
                s = stats.loc[src]
                findings[i].append(Finding(
                    "TTL_INCONSISTENT", "low",
                    f"{src} sent {int(s['count'])} packets with TTL from {int(s['min'])} to {int(s['max'])}."))

    df["findings"] = findings
    df["rules"] = [frozenset(f.rule for f in fs) for fs in findings]
    df["severity"] = [max((f.severity for f in fs), key=RANK.get, default="none") for fs in findings]
    df["risk"] = [min(100, sum(WEIGHT[f.severity] for f in fs)) for fs in findings]
    df["finding_summary"] = ["; ".join(RULES[f.rule]["title"] for f in fs) or "-" for fs in findings]
    return df
