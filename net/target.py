"""Unified target resolver — accept a URL *or* a bare IP / hostname.

Every vector (SYN/UDP, TLS, CC) routes its target field through
:func:`resolve_target`, so the user may type either form and pick which one
via the in-panel selector.

The two connection paths need different fields of the result:

* SYN/UDP and TLS open a **local** socket, so they want a numeric ``ip``
  (resolve the hostname up-front for fail-fast + efficiency).
* CC reaches the target **through a proxy**, so it wants the ``host`` string
  as-typed (the proxy resolves it, and the HTTP ``Host`` header should carry
  the hostname, not an IP).
"""

import ipaddress
import socket
from dataclasses import dataclass

from stress.net.http_request import ParseUrl


@dataclass
class ResolvedTarget:
    host: str       # hostname or IP exactly as intended (Host header / SNI)
    ip: str         # numeric IP (== host when resolve_dns is off or host is a literal)
    port: int
    path: str       # "/" when none given
    scheme: str     # "http" | "https"


def _is_ip_literal(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def resolve_target(
    text: str,
    *,
    mode: str = "auto",          # "url" | "ip" | "auto"
    default_port: int = 80,
    default_scheme: str = "http",
    resolve_dns: bool = True,
) -> ResolvedTarget:
    """Parse *text* (a URL or ``host[:port][/path]``) into a ResolvedTarget.

    ``mode`` reflects the UI selector:
      * ``"url"`` — prepend ``default_scheme`` if the scheme is missing.
      * ``"ip"`` / ``"auto"`` — scheme-bearing input is still parsed as a URL
        (forgiving); otherwise treated as ``host[:port][/path]``.

    Raises ``ValueError`` on empty input, an unparseable host, an out-of-range
    port, or a DNS failure (when ``resolve_dns`` is on).
    """
    raw = (text or "").strip()
    if not raw:
        raise ValueError("target must not be empty")

    has_scheme = raw.startswith("http://") or raw.startswith("https://")
    if mode == "url" and not has_scheme:
        raw = f"{default_scheme}://{raw}"
        has_scheme = True

    if has_scheme:
        host, path, port, scheme = ParseUrl(raw)
    else:
        scheme = default_scheme
        if "/" in raw:
            hostport, tail = raw.split("/", 1)
            path = "/" + tail
        else:
            hostport, path = raw, "/"
        if ":" in hostport:
            host, port_s = hostport.rsplit(":", 1)
            try:
                port = int(port_s)
            except ValueError:
                raise ValueError(f"invalid port in target: {port_s!r}")
        else:
            host, port = hostport, default_port

    if not host:
        raise ValueError(f"could not parse host from {text!r}")
    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range: {port}")

    ip = host
    if resolve_dns and not _is_ip_literal(host):
        try:
            ip = socket.gethostbyname(host)
        except OSError as exc:
            raise ValueError(f"could not resolve host {host!r}: {exc}")

    return ResolvedTarget(host=host, ip=ip, port=port, path=path, scheme=scheme)
