# Packet Header Inspector

Intelligent IP Packet Header Inspection and Analysis Using Natural Language Processing (NLP).
A desktop app (PySide6) in black, orange and yellow.

Open a packet capture. The app reads every IPv4 header, checks it against 19 rules,
and explains the result in plain English.

## Set up (Windows)

```
cd D:\project\nlpproject
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Open a file with the button, or start with a file: `python main.py capture.pcap`.
Live capture needs Npcap (npcap.com) and a terminal started as Administrator.

## Folders

| Path | Purpose |
|---|---|
| `main.py` | Start the app |
| `gui/` | PySide6 interface: `theme.py` (colors), `widgets.py` (charts, header drawing, tables), `window.py` (main window) |
| `src/extract.py` | Scapy reads packets. Pandas holds one row per IPv4 header. |
| `src/analyze.py` | 19 rules. Severity and risk score (0 to 100) per packet. |
| `src/nlp.py` | Plain-English descriptions, typed requests (spaCy), question answering (TF-IDF) |
| `src/knowledge.py` | Text for every rule and header field, with RFC references |

## Limits

- Only IPv4 headers are checked. Payloads, ports and IPv6 are not.
- Header rules cannot prove an attack. They show what deserves a closer look.
- A wrong checksum can be a false alarm when the capture was taken on the sending machine.
- TTL and operating system hints are estimates.
