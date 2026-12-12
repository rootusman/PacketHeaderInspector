"""The NLP layer.

1. Language generation : turns header values and findings into plain sentences.
2. Query parsing       : understands requests like "fragmented UDP packets with ttl below 10"
                         (spaCy tokenizer + Matcher + PhraseMatcher).
3. Retrieval           : answers "what is TTL?" by TF-IDF search over the knowledge base.
"""
from __future__ import annotations

import ipaddress
import operator
import re
from dataclasses import dataclass, field

import pandas as pd
import spacy
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from spacy.matcher import Matcher, PhraseMatcher
from spacy.tokens import Span
from spacy.util import filter_spans

from .analyze import RANK
from .knowledge import CONCEPTS, RULES

# ----------------------------------------------------------------------------
# 1. Language generation
# ----------------------------------------------------------------------------
PROTO_TEXT = {
    "TCP": "TCP, a reliable protocol that works with connections",
    "UDP": "UDP, a fast protocol without connections",
    "ICMP": "ICMP, used for errors and tests such as ping",
    "IGMP": "IGMP, used to manage multicast groups",
    "GRE": "GRE, a tunneling protocol",
    "ESP": "ESP, the encrypted part of IPsec",
    "OSPF": "OSPF, a routing protocol",
    "SCTP": "SCTP, a message-based transport protocol",
}
OS_HINT = {
    32: "older or embedded systems",
    64: "Linux, macOS, Android or iOS",
    128: "Windows",
    255: "network devices or some Unix systems",
}


def address_kind(text: str) -> str:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return "unknown"
    if text == "255.255.255.255":
        return "broadcast"
    if ip.is_loopback:
        return "loopback"
    if ip.is_multicast:
        return "multicast"
    if ip.is_link_local:
        return "link-local"
    if ip.is_private:
        return "private"
    if ip.is_reserved:
        return "reserved"
    return "public" if ip.is_global else "special-use"


def ttl_story(ttl: int) -> str:
    if ttl == 0:
        return "The TTL is 0, so the packet has no hops left."
    if ttl <= 5:
        return (f"The TTL is {ttl}. That is too low to be a normal starting value, "
                "so the sender most likely set it on purpose.")
    start = next((s for s in (32, 64, 128, 255) if ttl <= s), 255)
    hops = start - ttl
    hop_text = "on the same network" if hops == 0 else f"about {hops} router{'s' if hops != 1 else ''} away"
    return (f"The TTL is {ttl}. Senders often start at {start}, which is common for {OS_HINT[start]}, "
            f"so the sender is probably {hop_text}. This is a guess, not proof.")


def describe_packet(r) -> str:
    """Write a short plain-English description of one packet (a row of the table)."""
    proto = PROTO_TEXT.get(r["protocol"], f"{r['protocol']} (protocol number {r['protocol_num']})")
    payload = max(int(r["total_len"] - r["header_len"]), 0)
    parts = [
        f"Packet {r['packet_no']} is an IPv4 packet from {r['src_ip']} ({address_kind(r['src_ip'])}) "
        f"to {r['dst_ip']} ({address_kind(r['dst_ip'])}). The protocol field says {proto}.",
        f"It is {r['total_len']} bytes long: a {r['header_len']}-byte header and {payload} bytes of data.",
    ]
    if r["header_len"] < 20:
        parts.append(f"The header length of {r['header_len']} bytes is below the 20-byte minimum.")
    elif r["options_len"] == 0:
        parts.append("The header has no options, so it is a standard 20-byte IPv4 header.")
    else:
        parts.append(f"The header has {r['options_len']} bytes of options ({r['option_names'] or 'unknown'}).")
    parts.append(ttl_story(int(r["ttl"])))
    if r["flag_mf"] or r["frag_offset"] > 0:
        end = "more fragments follow" if r["flag_mf"] else "this is the last fragment"
        parts.append(f"It is a fragment that starts {r['frag_offset'] * 8} bytes into the original packet, and {end}.")
    elif r["flag_df"]:
        parts.append("The Don't Fragment flag is set, so routers must not split it. This is normal for modern TCP.")
    else:
        parts.append("It is not fragmented.")
    parts.append("The header checksum is valid." if r["checksum_ok"]
                 else "The header checksum does not match the header.")
    findings = r["findings"]
    if findings:
        n = len(findings)
        parts.append(f"{n} problem{'s were' if n != 1 else ' was'} found. " + " ".join(f.detail for f in findings))
    else:
        parts.append("No problems were found in this header.")
    return " ".join(parts)


def explain_findings(findings) -> list[dict]:
    """Attach the knowledge-base text to each finding."""
    out = []
    for f in findings:
        kb = RULES[f.rule]
        out.append(dict(rule=f.rule, severity=f.severity, title=kb["title"], detail=f.detail,
                        summary=kb["summary"], why=kb["why"], action=kb["action"], ref=kb["ref"]))
    return out


def summarize_capture(df: pd.DataFrame) -> str:
    """Write a short plain-English summary of a whole capture."""
    n = len(df)
    if n == 0:
        return "No IPv4 packets were found in this capture."
    srcs, dsts = df["src_ip"].nunique(), df["dst_ip"].nunique()
    top = df["protocol"].value_counts()
    share = ", ".join(f"{p} {c / n:.0%}" for p, c in top.head(3).items())
    text = [f"This capture holds {n:,} IPv4 packets from {srcs:,} sources to {dsts:,} destinations. "
            f"By protocol: {share}."]
    span = df["time"].max() - df["time"].min()
    if span >= 1:
        text.append(f"It covers {span:,.0f} seconds.")
    flagged = df[df["severity"] != "none"]
    if flagged.empty:
        text.append("No header problems were found.")
    else:
        serious = int(df["severity"].map(RANK).ge(RANK["high"]).sum())
        text.append(f"{len(flagged):,} packets ({len(flagged) / n:.0%}) raised at least one finding, "
                    f"and {serious:,} of them are high or critical.")
        counts = {}
        for fs in flagged["findings"]:
            for f in fs:
                counts[f.rule] = counts.get(f.rule, 0) + 1
        rule, c = max(counts.items(), key=lambda kv: kv[1])
        text.append(f"The most common finding is \"{RULES[rule]['title'].lower()}\" ({c:,} packets).")
    busiest = df["src_ip"].value_counts()
    text.append(f"The busiest sender is {busiest.index[0]} with {busiest.iloc[0]:,} packets. "
                f"Most TTL values are between {int(df['ttl'].quantile(.1))} and {int(df['ttl'].quantile(.9))}.")
    return " ".join(text)


# ----------------------------------------------------------------------------
# 2. Query parsing (spaCy)
# ----------------------------------------------------------------------------
COMP = {"<": "<", "below": "<", "under": "<", "less": "<", "lower": "<", "smaller": "<", "fewer": "<",
        "shorter": "<", ">": ">", "above": ">", "over": ">", "greater": ">", "higher": ">", "more": ">",
        "larger": ">", "bigger": ">", "longer": ">", "=": "==", "==": "==", "equals": "==", "equal": "==",
        "exactly": "==", "least": ">=", "most": "<=", "<=": "<=", ">=": ">="}
FILL = ["is", "are", "of", "than", "to", "or", "at", "be", "a", "an"]
MID = list(COMP) + FILL
OPS = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge, "==": operator.eq}
OP_WORDS = {"<": "below", "<=": "at most", ">": "above", ">=": "at least", "==": "equal to"}

PHRASES = {
    "SEV:critical": ["critical"],
    "SEV:high": ["high risk", "high-risk", "high severity", "severe", "serious"],
    "SEV:medium": ["medium risk", "medium severity", "suspicious", "malicious", "dangerous", "attack", "attacks"],
    "SEV:low": ["low risk", "low severity", "anomaly", "anomalies", "anomalous", "unusual", "odd", "problem",
                "problems", "invalid", "malformed", "flagged", "warning", "warnings", "issue", "issues", "findings"],
    "RULE:LOW_TTL": ["low ttl", "small ttl", "short ttl", "expiring"],
    "RULE:TTL_ZERO": ["zero ttl", "ttl zero", "expired"],
    "RULE:BAD_CHECKSUM": ["bad checksum", "invalid checksum", "wrong checksum", "checksum error", "checksum errors",
                          "corrupt", "corrupted"],
    "RULE:FRAGMENT": ["fragment", "fragments", "fragmented", "fragmentation"],
    "RULE:TINY_FRAGMENT": ["tiny fragment", "tiny fragments"],
    "RULE:OVERSIZE_FRAGMENT": ["ping of death", "oversized"],
    "RULE:IP_OPTIONS+SOURCE_ROUTE": ["options", "ip options", "with options"],
    "RULE:SOURCE_ROUTE": ["source routing", "source route", "source-routed"],
    "RULE:SRC_EQ_DST": ["land attack", "same source and destination", "self-addressed"],
    "RULE:BAD_SOURCE+LOOPBACK_ON_WIRE+SRC_EQ_DST+TTL_INCONSISTENT": ["spoofed", "spoofing", "forged", "fake source"],
    "RULE:RESERVED_FLAG": ["reserved flag", "evil bit"],
    "RULE:UNUSUAL_PROTOCOL": ["unusual protocol", "unknown protocol", "odd protocol"],
    "FLAG:DF": ["df", "dont fragment", "don't fragment", "do not fragment"],
    "SIZE:large": ["large", "big", "jumbo", "huge"],
    "SIZE:small": ["small", "tiny", "short"],
    "ALL": ["all packets", "everything", "all"],
}
for _p in ("tcp", "udp", "icmp", "igmp", "gre", "esp", "ospf", "sctp"):
    PHRASES[f"PROTO:{_p.upper()}"] = [_p]

NUMERIC_FIELDS = {"ttl": ("ttl", "TTL"), "size": ("total_len", "packet size"),
                  "length": ("total_len", "packet size"), "len": ("total_len", "packet size")}

_models = None


def _spacy_models():
    global _models
    if _models is None:
        nlp = spacy.blank("en")  # tokenizer only, so no model download is needed
        phrases = PhraseMatcher(nlp.vocab, attr="LOWER")
        for label, items in PHRASES.items():
            phrases.add(label, [nlp.make_doc(i) for i in items])
        matcher = Matcher(nlp.vocab)
        mid = {"LOWER": {"IN": MID}, "OP": "*"}
        num = {"LIKE_NUM": True}
        matcher.add("NUM:ttl", [[{"LOWER": "ttl"}, mid, num]])
        matcher.add("NUM:header_len", [[{"LOWER": "header"}, {"LOWER": {"IN": ["length", "len", "size"]}}, mid, num]])
        matcher.add("NUM:total_len", [[{"LOWER": {"IN": ["size", "length", "len"]}}, mid, num]])
        matcher.add("NUMB", [[{"LOWER": {"IN": list(COMP)}}, {"LOWER": {"IN": FILL}, "OP": "*"}, num,
                              {"LOWER": {"IN": ["bytes", "byte"]}}]])
        _models = (nlp, phrases, matcher)
    return _models


@dataclass
class QueryResult:
    mask: pd.Series
    parts: list = field(default_factory=list)
    understood: bool = True

    @property
    def description(self) -> str:
        return "; ".join(self.parts) if self.parts else "nothing I could recognise"


IP_RE = re.compile(
    r"(?:(?P<ctx>from|source|src|sent by|sender|to|destination|dst|towards|toward|receiving|involving|with|between)\s+"
    r"(?:ip\s+|address\s+|host\s+)?)?(?P<ip>(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?)", re.I)
SRC_WORDS = {"from", "source", "src", "sent by", "sender"}
DST_WORDS = {"to", "destination", "dst", "towards", "toward", "receiving"}


def _in_net(addr, net) -> bool:
    try:
        return ipaddress.ip_address(addr) in net
    except ValueError:
        return False


def _comparison(tokens) -> tuple[str, float]:
    words = [t.lower_ for t in tokens]
    op = next((COMP[w] for w in words if w in COMP), "==")
    if op in ("<", ">") and {"equal", "equals", "="} & set(words):
        op += "="
    value = float(next(t.text for t in tokens if t.like_num).replace(",", ""))
    return op, value


def parse_query(text: str, df: pd.DataFrame) -> QueryResult:
    """Turn a plain-English request into a filter on the packet table."""
    nlp, phrases, matcher = _spacy_models()
    masks, parts = [], []
    spaced = re.sub(r"\s*(<=|>=|==|<|>|=)\s*", r" \1 ", text)

    # Addresses (with optional direction words such as "from" or "to").
    for m in IP_RE.finditer(text):
        try:
            net = ipaddress.ip_network(m.group("ip"), strict=False)
        except ValueError:
            continue
        ctx = (m.group("ctx") or "").lower()
        label = str(net) if "/" in m.group("ip") else m.group("ip")
        if ctx in SRC_WORDS:
            masks.append(df["src_ip"].map(lambda a, n=net: _in_net(a, n)))
            parts.append(f"source is {label}")
        elif ctx in DST_WORDS:
            masks.append(df["dst_ip"].map(lambda a, n=net: _in_net(a, n)))
            parts.append(f"destination is {label}")
        else:
            masks.append(df["src_ip"].map(lambda a, n=net: _in_net(a, n)) |
                         df["dst_ip"].map(lambda a, n=net: _in_net(a, n)))
            parts.append(f"{label} is the source or destination")
    spaced = IP_RE.sub(" ", spaced)

    doc = nlp(spaced)
    spans = [Span(doc, s, e, label=nlp.vocab.strings[i]) for i, s, e in phrases(doc)]
    spans += [Span(doc, s, e, label=nlp.vocab.strings[i]) for i, s, e in matcher(doc)]
    spans = filter_spans(spans)

    protos, rules, sev_min, want_all = [], [], None, False
    for sp in spans:
        label = sp.label_
        kind, _, value = label.partition(":")
        if kind == "PROTO":
            protos.append(value)
        elif kind == "RULE":
            rules.extend(value.split("+"))
        elif kind == "SEV":
            sev_min = value if sev_min is None else min(sev_min, value, key=RANK.get)
        elif kind == "FLAG":
            masks.append(df["flag_df"])
            parts.append("Don't Fragment flag is set")
        elif kind == "SIZE":
            big = value == "large"
            masks.append(df["total_len"] >= 1400 if big else df["total_len"] < 100)
            parts.append("packet size is 1400 bytes or more" if big else "packet size is under 100 bytes")
        elif kind == "ALL":
            want_all = True
        elif kind == "NUM":
            col, name = ("total_len", "packet size") if value == "total_len" else \
                        ("header_len", "header length") if value == "header_len" else ("ttl", "TTL")
            op, num = _comparison(sp)
            masks.append(OPS[op](df[col], num))
            parts.append(f"{name} {OP_WORDS[op]} {num:g}")
        elif kind == "NUMB":
            op, num = _comparison(sp)
            masks.append(OPS[op](df["total_len"], num))
            parts.append(f"packet size {OP_WORDS[op]} {num:g} bytes")

    if protos:
        masks.append(df["protocol"].isin(protos))
        parts.append("protocol is " + " or ".join(protos))
    if rules:
        wanted = set(rules)
        masks.append(df["rules"].map(lambda s: bool(s & wanted)))
        parts.append("flagged for " + ", ".join(sorted({RULES[r]["title"].lower() for r in wanted})))
    if sev_min:
        masks.append(df["severity"].map(RANK) >= RANK[sev_min])
        parts.append(f"severity is {sev_min} or higher")

    if not parts and want_all:
        return QueryResult(pd.Series(True, index=df.index), ["all packets"], understood=True)
    if not parts:
        return QueryResult(pd.Series(False, index=df.index), [], understood=False)
    mask = pd.Series(True, index=df.index)
    for m in masks:
        mask &= m
    return QueryResult(mask, parts, understood=True)


# ----------------------------------------------------------------------------
# 3. Retrieval (TF-IDF)
# ----------------------------------------------------------------------------
STOPWORDS = {"what", "is", "are", "the", "a", "an", "does", "do", "how", "why", "would", "will", "of", "to",
             "in", "and", "or", "for", "it", "its", "this", "that", "can", "be", "with", "on", "by", "as", "at",
             "me", "my", "i", "you", "tell", "explain", "about", "mean", "means", "so", "if", "from"}


def _stem_tokens(text: str) -> list[str]:
    """Lowercase words with a very small suffix stripper (fragments -> fragment)."""
    out = []
    for w in re.findall(r"[a-z0-9]+", text.lower()):
        if w in STOPWORDS:
            continue
        for suf in ("ations", "ation", "ings", "ing", "ed", "es", "s"):
            if w.endswith(suf) and len(w) - len(suf) >= 4:
                w = w[: -len(suf)]
                break
        out.append(w)
    return out


class KnowledgeBase:
    """Search the knowledge base with TF-IDF and cosine similarity."""

    def __init__(self):
        self.entries = [dict(e, key=k, kind="rule") for k, e in RULES.items()] + \
                       [dict(e, key=k, kind="concept") for k, e in CONCEPTS.items()]
        docs = [f"{e['title']} {e['title']} {e['keywords']} {e['summary']} {e.get('why', '')}" for e in self.entries]
        self.vectorizer = TfidfVectorizer(tokenizer=_stem_tokens, token_pattern=None, lowercase=False,
                                          ngram_range=(1, 2), sublinear_tf=True)
        self.matrix = self.vectorizer.fit_transform(docs)

    def ask(self, question: str, k: int = 3, min_score: float = 0.08) -> list[dict]:
        scores = cosine_similarity(self.vectorizer.transform([question]), self.matrix).ravel()
        if re.match(r"\s*(what|explain|define|tell|how)", question, re.I):
            for i, e in enumerate(self.entries):  # definition questions prefer concept entries
                if e["kind"] == "concept":
                    scores[i] *= 1.5
        best = scores.argsort()[::-1][:k]
        return [dict(self.entries[i], score=float(scores[i])) for i in best if scores[i] >= min_score]


# ----------------------------------------------------------------------------
# Report
# ----------------------------------------------------------------------------
def build_report(df: pd.DataFrame, limit: int = 40) -> str:
    """A Markdown report that can be downloaded."""
    lines = ["# IPv4 Header Inspection Report", "", summarize_capture(df), "", "## Findings by severity", "",
             "| Severity | Packets |", "|---|---|"]
    counts = df["severity"].value_counts()
    for sev in ("critical", "high", "medium", "low", "none"):
        lines.append(f"| {sev} | {int(counts.get(sev, 0))} |")
    flagged = df[df["severity"] != "none"].sort_values("risk", ascending=False).head(limit)
    lines += ["", f"## Top flagged packets (up to {limit})", ""]
    for _, r in flagged.iterrows():
        lines.append(f"### Packet {r['packet_no']}: {r['src_ip']} to {r['dst_ip']} ({r['protocol']}, risk {r['risk']})")
        for e in explain_findings(r["findings"]):
            lines += [f"- **{e['title']}** ({e['severity']}). {e['detail']}",
                      f"  - Why it matters: {e['why']}", f"  - What to do: {e['action']}", f"  - Reference: {e['ref']}"]
        lines.append("")
    lines += ["---", "Scope: IPv4 headers only. Payloads were not inspected."]
    return "\n".join(lines)
