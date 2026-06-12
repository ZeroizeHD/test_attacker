# Stress — Multi-Vector Network Stress-Testing Suite

A unified, modular Python toolkit that fuses three network **load / DoS-simulation**
engines — **SYN/UDP flood**, **TLS-handshake flood**, and **CC (HTTP Layer-7) proxy
flood** — behind a single `AttackEngine` interface, with both a **PyQt5 GUI** and an
**argparse CLI** front-end.

It consolidates three previously separate tools (`Syn_Flood`, `TLS_Flood`,
`CC_DDOS_ATTACKER`) into one engine registry, one shared threading/progress model, and
one UI shell that selects an attack vector.

---

> ## ⚠️ Authorized Use Only / 승인된 환경에서만 사용
>
> **EN —** This is a penetration-testing demonstration tool. Run it **only** against
> assets you own or have **explicit written permission** to test, inside an isolated
> lab segment. Unauthorized use against third-party or production systems is illegal.
> The project deliberately contains **no** source-IP spoofing, reflection/amplification,
> botnet recruitment, or attribution-evasion features.
>
> **KR —** 본 도구는 **모의해킹 시연용**입니다. 반드시 **본인 소유**이거나 **서면 동의**를
> 받은 자산을 대상으로, **격리된 실습 네트워크**에서만 사용하세요. 비인가 대상에 대한
> 사용은 불법입니다. 출발지 IP 위조·반사증폭·봇넷·추적회피 기능은 의도적으로 포함하지
> 않습니다.

---

## ✨ Features

| Vector | Layer | Module | Technique |
|--------|-------|--------|-----------|
| **SYN / UDP Flood** | L3–4 | `stress.engines.syn_flood` | TCP full-connect · UDP datagram · **SYN raw half-open** (scapy) flood |
| **TLS Flood** | L4–7 | `stress.engines.tls_flood` | Repeated full TLS handshake + HTTP GET, then close |
| **CC / HTTP Flood** | L7 | `stress.engines.cc_flood` | Proxied HTTP `cc` / `post` / `head` flood via SOCKS4/5/HTTP |

Shared across all vectors:

- **Unified target input** — every vector accepts a **URL _or_ an IP/host**, chosen via
  an in-panel selector ([`stress.net.target.resolve_target`](stress/net/target.py)).
- **Hard safety ceilings** — `MAX_THREADS = 1000`, `MAX_DURATION = 3600 s`, enforced in
  [`AttackConfig`](stress/core/interface.py) and shown in the UI before Start.
- **Quiet by default** — verbose per-connection logging is off (root logger at `WARNING`);
  toggle it from the GUI toolbar or the CLI `-verbose` flag.
- **Cross-thread-safe progress** — worker threads never touch widgets; progress flows
  through a callback bridged to the Qt main thread by `pyqtSignal`.

---

## 🏗️ Architecture

Dependency direction is strictly one-way: **`core` → `engines` → `UI`**, with
`net/*` as shared infrastructure. No engine imports another engine; no UI touches a
socket loop directly.

```mermaid
graph TD
    subgraph UI["UI Layer"]
        GUI["PyQt5 GUI<br/>stress.gui"]
        CLI["argparse CLI<br/>stress.cli"]
    end

    subgraph CORE["stress.core"]
        IFACE["AttackEngine (ABC)<br/>AttackConfig · progress_loop"]
    end

    subgraph ENG["stress.engines"]
        SYN["SynFloodEngine<br/>L3/4"]
        TLS["TlsFloodEngine<br/>L4/7"]
        CC["CcFloodEngine<br/>L7"]
    end

    subgraph NET["stress.net (shared infra)"]
        TGT["target<br/>resolve_target"]
        HTTP["http_request<br/>GenReqHeader · ParseUrl"]
        PROXY["proxy<br/>download · validate"]
        UTIL["utils<br/>UA · randomurl"]
    end

    GUI -->|start / stop / progress| IFACE
    CLI -->|start / stop / progress| IFACE
    IFACE -.->|implemented by| SYN
    IFACE -.->|implemented by| TLS
    IFACE -.->|implemented by| CC

    SYN --> TGT
    TLS --> TGT
    CC --> TGT
    CC --> HTTP
    CC --> PROXY
    HTTP --> UTIL

    SYN ==>|SOCK_STREAM / SOCK_DGRAM| S(["raw sockets"])
    TLS ==>|ssl.wrap_socket| T(["TLS sockets"])
    CC ==>|socks.socksocket| C(["proxy chain"])
```

### Engine class model

```mermaid
classDiagram
    class AttackEngine {
        <<abstract>>
        +start()
        +stop()
        +is_running bool
        #_report(pct)
        -_stop_event Event
        -_on_progress Callable
    }
    class AttackConfig {
        +target_ip str
        +target_port int
        +duration int
        +thread_count int
        +protocol str
        +__post_init__() ceilings
    }
    class SynFloodEngine {
        +protocol TCP_UDP_SYN
    }
    class TlsFloodEngine {
        +verify_ssl bool
    }
    class CcFloodEngine {
        +mode cc_post_head
        +proxy_type socks4_5_http
        +proxies list
    }

    AttackEngine o-- AttackConfig : configured by
    AttackEngine <|-- SynFloodEngine
    AttackEngine <|-- TlsFloodEngine
    AttackEngine <|-- CcFloodEngine
```

---

## 🔄 How an attack runs

Every engine spawns `N` daemon worker threads plus one progress thread. Workers poll a
single `threading.Event` in their loop condition, so stop latency is at most one socket
timeout (3 s). The progress thread drives the bar to 100 %.

```mermaid
sequenceDiagram
    actor User
    participant Page as GUI Page / CLI
    participant Engine
    participant Workers as N Worker Threads
    participant Prog as progress_loop

    User->>Page: enter target, set threads/duration, Start
    Page->>Engine: start()
    Engine->>Workers: spawn N daemon threads
    Engine->>Prog: spawn progress thread

    par Flood loop
        loop until deadline or stop_event
            Workers->>Target: packets / requests
        end
    and Progress
        loop every 100 ms
            Prog-->>Page: on_progress(0..99) via pyqtSignal
        end
    end

    Prog-->>Page: on_progress(100)
    Page-->>User: Complete (UI re-enabled)
```

### Attack lifecycle

```mermaid
stateDiagram-v2
    [*] --> Ready
    Ready --> Running : Start
    Running --> Complete : duration elapsed
    Running --> Stopped : Stop pressed (stop_event set)
    Complete --> Ready
    Stopped --> Ready
```

---

## 🎯 Unified target resolution

`resolve_target()` accepts a URL or a bare `host[:port][/path]` and returns both the
**host** (as typed — for the HTTP `Host` header / proxy) and the **ip** (DNS-resolved —
for direct sockets). Each vector picks the field that matches its connection path.

```mermaid
flowchart TD
    A["Target text"] --> B{"Input Type<br/>selector"}
    B -->|URL| C["ParseUrl()"]
    B -->|IP / Host| D["parse host:port/path"]
    C --> E{"resolve_dns?"}
    D --> E
    E -->|"true: SYN / TLS"| F["gethostbyname()<br/>ip = numeric<br/>(direct socket)"]
    E -->|"false: CC"| G["keep host string<br/>ip = host<br/>(via proxy)"]
    F --> H["ResolvedTarget<br/>host · ip · port · path · scheme"]
    G --> H
```

---

## 📁 Project structure

```
stress/
├── core/
│   ├── interface.py     # AttackEngine ABC, AttackConfig, MAX_THREADS / MAX_DURATION
│   └── worker.py        # progress_loop() — shared 100 ms progress driver
├── engines/
│   ├── syn_flood.py     # SynFloodEngine  (TCP / UDP)
│   ├── tls_flood.py     # TlsFloodEngine  (TLS handshake + GET)
│   └── cc_flood.py      # CcFloodEngine   (cc / post / head via proxy)
├── net/
│   ├── target.py        # resolve_target() — URL <-> IP/host
│   ├── http_request.py  # GenReqHeader, ParseUrl, UA / referer pools
│   ├── proxy.py         # DownloadProxies, check_list, check_socks, save_proxies
│   └── utils.py         # getuseragent, randomurl
├── gui/
│   ├── main_window.py   # QTabWidget shell + Verbose-Logging toggle
│   └── pages/           # syn_page · tls_page · cc_page (per-vector panels)
└── cli/
    └── main.py          # argparse CLI (CC / Layer-7 oriented)
```

---

## ⚙️ Installation

Requires **Python 3.12** (developed under a Conda env). Raw sockets may require elevated
privileges on Linux/macOS.

```bash
conda create -n stress python=3.12 -y
conda activate stress
pip install PyQt5 PySocks requests
```

| Dependency | Purpose |
|------------|---------|
| `PyQt5` | GUI shell (`QtWidgets`, `QThread`, `pyqtSignal`) |
| `PySocks` (imported as `socks`) | SOCKS4/5/HTTP proxy sockets for the CC vector |
| `requests` | Proxy-list download / fetch |
| `scapy` + Npcap *(optional)* | **SYN raw half-open** mode — Windows needs Npcap, Administrator required |
| `pydivert` *(optional)* | RST suppressor (`stress.net.rst_drop`) so half-opens persist on a Windows sender — Administrator required |
| stdlib `socket` · `ssl` · `threading` · `random` | Core networking & concurrency |

---

## 🚀 Usage

### GUI

```bash
python -m stress.gui
```

Pick a tab (SYN/UDP · TLS · CC), choose **Input Type** (IP/Host or URL), set duration &
thread count, then **Start**. Toggle **Verbose Logging** in the toolbar only when you
need per-connection debug output (it costs CPU during a flood).

### CLI (CC / Layer-7 vector)

```bash
# Flood a target through a SOCKS5 proxy list
python -m stress.cli -url http://192.168.1.10 -m cc -v 5 -t 200 -s 60 -f proxy.txt

# Accepts a bare IP/host too (no scheme required)
python -m stress.cli -url 192.168.1.10:8080 -m head -t 100 -s 30 -f proxy.txt

# Proxy management
python -m stress.cli -down  -v 5 -f proxy.txt   # download proxies
python -m stress.cli -check -v 5 -f proxy.txt   # validate proxies
```

| Flag | Meaning | Default |
|------|---------|---------|
| `-url` | Target URL **or** IP/host | — |
| `-m` | Mode: `cc` \| `post` \| `head` | `cc` |
| `-v` | Proxy type: `4` \| `5` \| `http` | `5` |
| `-t` | Thread count (max 1000) | `200` |
| `-s` | Duration seconds (max 3600) | `60` |
| `-f` | Proxy file path | `proxy.txt` |
| `-b` | Brute mode (`TCP_NODELAY`) `0`\|`1` | `0` |
| `-data` | POST body (post mode) | — |
| `-cookies` | Cookie string | — |
| `-down` / `-check` | Download / validate proxies, then exit | — |
| `-verbose` | Enable debug logging (off by default) | — |

---

## 🩸 SYN raw mode (half-open)

The SYN page's `SYN (raw)` protocol option sends crafted TCP **SYN** packets and never
completes the handshake — the classic half-open flood. It uses your host's **real source
IP** (this project does **not** spoof — §9), which has two consequences you must handle.

**1. Setup (Windows sender)**

```bash
pip install scapy
```

- Install **[Npcap](https://npcap.com)** with the *WinPcap API-compatible* option — the
  Windows TCP stack blocks raw TCP sends, so scapy injects packets via Npcap.
- Run the application **as Administrator**.

**2. Suppress your own RST — required for the flood to actually bite**

Because the SYN carries your real IP, the target's SYN-ACK returns to your kernel, which
— having no matching socket — replies **RST** and frees the half-open slot. To keep
connections half-open you must drop your outbound RSTs:

| Sender | Drop outbound RST |
|--------|-------------------|
| **Linux** | `iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP` |
| **Windows** | run the bundled helper as **Administrator**, alongside the flood:<br>`pip install pydivert` then `python -m stress.net.rst_drop --target <ip> --port <port>`<br>It drops outbound `tcp.Rst` scoped to that target via WinDivert. (The Windows Firewall cannot filter by TCP flag.) |

**3. Expect mitigation — a "lukewarm" result is often the finding**

Modern Linux/NAS targets and **OPNsense / pfSense default to SYN-flood protection** (SYN
cookies, state limits, scrubbing). If the target shrugs it off, the defense is doing its
job — for an authorized test that *is* the result you want. Validate the mitigation rather
than assuming the tool is broken. Note also that without RST suppression (step 2) the
half-opens are torn down immediately, so verify step 2 before concluding "no effect".

---

## 🎯 Target ports

This tool **originates** traffic; it does not listen. "Ports" are the target-side ports
you configure per run.

| Vector | Typical target port | Note |
|--------|--------------------|------|
| SYN / UDP | operator-specified | any protected service port |
| TLS | 443 (or custom) | TLS handshake against the service |
| CC / HTTP | 80 / 443 | derived from the target URL |

---

## 🔒 Safety model

- **Recorded authorization required** — intended to be run only against a confirmed,
  written-authorized target list inside a closed lab segment.
- **Configurable hard ceilings** on thread count and duration, surfaced in the UI/CLI.
- **No anonymization / evasion** — the proxy subsystem exists for *legitimate
  distributed-load simulation in-lab*, not to hide attacks against non-consenting hosts.
- **Explicit socket timeouts** (`settimeout(3)`) and bounded `try/except` only at the
  worker-loop boundary; failures are logged at debug level, never silently swallowed.

---

## 📜 License & disclaimer

Provided for **educational and authorized security-testing** purposes only. The authors
assume **no liability** for misuse. By using this software you agree to comply with all
applicable laws and to test only systems you are authorized to assess.
