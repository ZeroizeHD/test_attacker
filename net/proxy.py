"""Proxy subsystem — port of CC_DDOS_ATTACKER/Attack_GUI/proxy.py.

Improvements over the original
--------------------------------
- No global mutable state (`global proxies`, `global nums` removed)
- `check_socks` returns a validated list instead of mutating in-place
- Errors are logged instead of silently swallowed
- `DownloadProxies` returns a deduplicated set; caller handles file I/O
"""

import logging
import socket
import threading
import time
from typing import Iterator

import requests
import socks

log = logging.getLogger(__name__)

# ── public constants ───────────────────────────────────────────────────────
PROXY_VER_SOCKS4 = "4"
PROXY_VER_SOCKS5 = "5"
PROXY_VER_HTTP = "http"

_SOCKS4_APIS = [
    "https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks4",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks4.txt",
    "https://www.proxy-list.download/api/v1/get?type=socks4",
    "https://api.openproxylist.xyz/socks4.txt",
]
_SOCKS5_APIS = [
    "https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=10000&country=all&simplified=true",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt",
    "https://www.proxy-list.download/api/v1/get?type=socks5",
    "https://api.openproxylist.xyz/socks5.txt",
]
_HTTP_APIS = [
    "https://api.proxyscrape.com/?request=displayproxies&proxytype=http",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://www.proxy-list.download/api/v1/get?type=http",
    "https://api.openproxylist.xyz/http.txt",
    "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
]


# ── file helpers ───────────────────────────────────────────────────────────

def check_list(socks_file: str) -> list[str]:
    """Read `socks_file`, deduplicate, validate IPv4 format, rewrite + return."""
    try:
        lines = open(socks_file).readlines()
    except OSError as exc:
        log.error("check_list: cannot read %s: %s", socks_file, exc)
        return []

    seen: set[str] = set()
    valid: list[str] = []
    for line in lines:
        line = line.strip()
        if not line or "#" in line or ":" not in line:
            continue
        if line in seen:
            continue
        host = line.split(":")[0]
        try:
            socket.inet_pton(socket.AF_INET, host)
            seen.add(line)
            valid.append(line + "\n")
        except OSError:
            pass

    with open(socks_file, "wb") as f:
        for p in valid:
            f.write(p.encode())
    log.info("check_list: %d valid proxies in %s", len(valid), socks_file)
    return [v.strip() for v in valid]


def save_proxies(proxies: list[str] | set[str], out_file: str) -> None:
    with open(out_file, "w") as f:
        for p in proxies:
            f.write(p.strip() + "\n")
    log.info("Saved %d proxies → %s", len(proxies), out_file)


# ── validation ─────────────────────────────────────────────────────────────

def _check_one(
    line: str,
    proxy_type: int,
    timeout_s: float,
    lock: threading.RLock,
    bad: list[str],
) -> None:
    parts = line.strip().split(":")
    if len(parts) != 2:
        with lock:
            bad.append(line)
        return
    host, port_str = parts
    try:
        port = int(port_str)
    except ValueError:
        with lock:
            bad.append(line)
        return

    for attempt in range(3):
        try:
            s = socks.socksocket()
            if proxy_type == 4:
                s.set_proxy(socks.SOCKS4, host, port)
            elif proxy_type == 5:
                s.set_proxy(socks.SOCKS5, host, port)
            else:
                s.set_proxy(socks.HTTP, host, port)
            s.settimeout(timeout_s)
            s.connect(("1.1.1.1", 80))
            s.send(b"GET / HTTP/1.1\r\n\r\n")
            s.close()
            return  # proxy is alive
        except OSError as exc:
            log.debug("proxy %s attempt %d failed: %s", line.strip(), attempt + 1, exc)
    with lock:
        bad.append(line)


def check_socks(
    timeout_s: float,
    proxy_ver: str,
    proxies: list[str],
    *,
    on_progress: callable = None,
) -> list[str]:
    """Return list of working proxies from `proxies`.

    on_progress(checked, total) is called after each check completes.
    """
    proxy_type = 5 if proxy_ver == "5" else 4 if proxy_ver == "4" else 0
    lock = threading.RLock()
    bad: list[str] = []
    threads: list[threading.Thread] = []
    total = len(proxies)

    for line in proxies:
        t = threading.Thread(
            target=_check_one,
            args=(line, proxy_type, timeout_s, lock, bad),
            daemon=True,
        )
        t.start()
        threads.append(t)
        time.sleep(0.01)

    for i, t in enumerate(threads, 1):
        t.join()
        if on_progress:
            on_progress(i, total)

    bad_set = set(bad)
    valid = [p for p in proxies if p not in bad_set]
    log.info("check_socks: %d/%d proxies alive", len(valid), total)
    return valid


# ── download ───────────────────────────────────────────────────────────────

def DownloadProxies(proxy_ver: str) -> set[str]:
    """Download proxy list from public APIs and return a deduplicated set."""
    api_map = {
        PROXY_VER_SOCKS4: _SOCKS4_APIS,
        PROXY_VER_SOCKS5: _SOCKS5_APIS,
        PROXY_VER_HTTP:   _HTTP_APIS,
    }
    apis = api_map.get(proxy_ver, _SOCKS5_APIS)
    result: set[str] = set()
    for url in apis:
        try:
            r = requests.get(url, timeout=5)
            for line in r.text.splitlines():
                line = line.strip()
                if ":" in line and "#" not in line:
                    result.add(line)
        except Exception as exc:
            log.debug("DownloadProxies: %s failed: %s", url, exc)
    log.info("DownloadProxies(%s): %d proxies fetched", proxy_ver, len(result))
    return result
