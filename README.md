# Packet Analyzer — Python DPI Engine

> A portfolio-ready Python implementation of a deep packet inspection (DPI) and PCAP traffic analyzer, rebuilt from the architecture of [`perryvegehan/Packet_analyzer`](https://github.com/perryvegehan/Packet_analyzer).

[![CI](https://github.com/aridamansingh05/Packet_analyzer_python/actions/workflows/ci.yml/badge.svg)](https://github.com/aridamansingh05/Packet_analyzer_python/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Overview

**Packet Analyzer** reads packets from a PCAP file, parses common network protocols, tracks flows, extracts application clues such as TLS SNI and HTTP Host names, applies configurable blocking rules, and writes a filtered PCAP together with a human-readable processing report.

The project is intentionally implemented without third-party runtime dependencies. That makes it easy to clone, inspect, test, and run on a laptop.

### Why this project?

This repository demonstrates practical concepts from **computer networking, cybersecurity, packet processing, protocol parsing, concurrency, and software engineering** in one project.

## Key features

- 📦 Classic PCAP reading and writing with endian detection
- 🌐 Ethernet, VLAN, IPv4, TCP and UDP parsing
- 🔗 5-tuple flow tracking
- 🔐 TLS ClientHello / SNI extraction
- 🌍 HTTP Host extraction
- 🧭 DNS query extraction
- ⚡ Simplified QUIC Initial/SNI heuristics
- 🏷️ Application classification for common services
- 🛡️ Blocking by IP, application, domain, wildcard domain, or port
- 💾 Persistent blocking-rule files
- 🧵 Reader → Load Balancer → Fast Path → Output Writer pipeline
- 📊 Packet, byte, forwarded/dropped, thread, and application statistics
- 🔎 Detected-domain/SNI reporting
- 🧪 Built-in test PCAP generator and unit tests
- 🤖 GitHub Actions CI across supported Python versions

## Architecture

![Architecture](docs/architecture.svg)

### Processing pipeline

```text
                    ┌───────────────────┐
                    │     PCAP Reader   │
                    └─────────┬─────────┘
                              │
                    hash(5-tuple / flow)
                              │
                    ┌─────────▼─────────┐
                    │  Load Balancers   │
                    │      0 ... N      │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │  Fast Path Workers│
                    │      0 ... M      │
                    └─────────┬─────────┘
                              │
              ┌───────────────┼────────────────┐
              ▼               ▼                ▼
       Flow Tracking    Protocol Parsing    Rule Manager
                              │                │
                  TLS SNI / HTTP Host / DNS   │
                              └───────┬────────┘
                                      ▼
                              ┌──────────────┐
                              │ Output Writer│
                              └──────┬───────┘
                                     ▼
                              filtered.pcap
```

## Project structure

```text
Packet_analyzer_python/
├── dpi/
│   ├── __init__.py
│   ├── types.py                # Core data types and application mapping
│   ├── packet_parser.py        # Ethernet/IP/TCP/UDP parsing
│   ├── pcap_reader.py          # PCAP input/output helpers
│   ├── sni_extractor.py        # TLS SNI, HTTP Host, DNS extraction
│   ├── connection_tracker.py   # Flow/connection state
│   ├── rule_manager.py         # IP/app/domain/port rules
│   ├── fast_path.py            # Packet inspection worker
│   ├── load_balancer.py        # Flow-aware worker dispatch
│   ├── thread_safe_queue.py    # Pipeline queue abstraction
│   └── dpi_engine.py            # End-to-end orchestration
├── tests/
│   └── test_core.py
├── docs/
│   ├── architecture.svg
│   ├── demo_output.txt
│   └── screenshots/
├── main.py
├── simple.py
├── generate_test_pcap.py
├── test_dpi.pcap
├── requirements.txt
├── pyproject.toml
├── .gitignore
├── LICENSE
└── README.md
```

## Requirements

- Python **3.10 or newer**
- No third-party runtime packages are required
- Windows, Linux, and macOS are suitable for the file-based analyzer

## Installation

### 1. Clone

```bash
git clone https://github.com/aridamansingh05/Packet_analyzer_python.git
cd Packet_analyzer_python
```

### 2. Create a virtual environment

**Windows PowerShell:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux/macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install the project

```bash
python -m pip install -e .
```

## Quick start

Run the included sample capture:

```bash
python main.py test_dpi.pcap output.pcap
```

Block YouTube traffic:

```bash
python main.py test_dpi.pcap output.pcap --block-app YouTube
```

Block a wildcard domain and an IP:

```bash
python main.py test_dpi.pcap output.pcap \
  --block-domain "*.facebook.com" \
  --block-ip 192.168.1.50
```

Use multiple load balancers and fast-path workers:

```bash
python main.py input.pcap output.pcap --lbs 4 --fps 4
```

## CLI reference

```text
python main.py INPUT_PCAP OUTPUT_PCAP [OPTIONS]

--block-ip IP              Block packets matching an IP rule
--block-app APP            Block a classified application
--block-domain DOMAIN      Block a domain; wildcard domains are supported
--block-port PORT          Block a TCP/UDP destination/source port
--rules FILE               Load persistent blocking rules
--lbs N                    Number of load-balancer workers
--fps N                    Fast-path workers per load balancer
--verbose                  Enable additional processing output
```

## Example result

Using the included two-packet sample capture with `--block-app YouTube` produces a report similar to:

```text
PROCESSING REPORT
Total Packets: 2
Total Bytes: 259
TCP Packets: 2
UDP Packets: 0
Forwarded: 1
Dropped: 1

APPLICATION BREAKDOWN
YouTube                1  50.0%
Google                 1  50.0%

[Detected Domains/SNIs]
  - www.google.com -> Google
  - www.youtube.com -> YouTube
```

A copy of this demo output is available in [`docs/demo_output.txt`](docs/demo_output.txt).

### Demo screenshot

![CLI demo](docs/screenshots/cli-demo.png)

The screenshot shows the analyzer detecting Google and YouTube from packet metadata and dropping the YouTube flow under an application blocking rule.

## Testing

Run the unit test suite:

```bash
python -m unittest discover -s tests -v
```

Generate a fresh sample capture:

```bash
python generate_test_pcap.py
```

Then analyze it:

```bash
python main.py test_dpi.pcap output.pcap --block-app YouTube
```

The repository also includes GitHub Actions CI that runs the test suite on Python 3.10–3.13.

## Security and protocol scope

This is a **file-based educational/research DPI analyzer**, not a kernel-level firewall or production network gateway. It analyzes packet bytes available in a PCAP and uses protocol metadata that can be observed without decrypting encrypted application payloads.

TLS inspection is therefore primarily based on metadata such as **ClientHello/SNI**. Encrypted application content is not magically decrypted by this project.

## Performance note

The original project contains a multi-stage worker architecture. This Python port preserves that architecture using queues and threads for functional parity and I/O-oriented concurrency.

Python's Global Interpreter Lock (GIL) means CPU-bound packet parsing will not scale like a native C++ implementation simply by increasing the thread count. For high-throughput production DPI, a native extension, multiprocessing architecture, or a lower-level packet-processing stack would be appropriate.

## Original project and attribution

This repository is a Python reimplementation based on the architecture and behavior of:

- Original project: [`perryvegehan/Packet_analyzer`](https://github.com/perryvegehan/Packet_analyzer)
- Original language: C++
- This implementation: Python 3.10+

The Python version is not a claim that the two implementations are byte-for-byte or performance-equivalent. The goal is to preserve the core learning and functional concepts while providing a readable Python codebase.

## Roadmap

- [ ] Add IPv6 parsing
- [ ] Expand protocol decoders
- [ ] Improve QUIC parsing
- [ ] Add JSON report output
- [ ] Add configurable application signatures
- [ ] Add multiprocessing mode for CPU-bound workloads
- [ ] Add richer PCAP regression tests
- [ ] Add optional live-capture adapter

## Contributing

Pull requests are welcome. Before submitting a change:

1. Add or update tests for behavior you changed.
2. Run `python -m unittest discover -s tests -v`.
3. Keep packet parsing deterministic and documented.
4. Avoid committing generated PCAP files, virtual environments, credentials, or local logs.

## License

Released under the MIT License. See [`LICENSE`](LICENSE).
