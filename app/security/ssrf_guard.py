import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlparse


BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("fd00:ec2::254/128"),
]

ALLOWED_SCHEMES = {"http", "https"}


class SSRFBlockedError(ValueError):
    """Raised when a URL resolves to a forbidden network or invalid scheme."""


@dataclass(frozen=True)
class ValidatedDestination:
    url: str
    hostname: str
    port: int
    pinned_ip: str


def is_ip_blocked(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return is_ip_blocked(str(ip.ipv4_mapped))
    return any(ip in net for net in BLOCKED_NETWORKS)


def resolve_and_validate(url: str) -> ValidatedDestination:
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"Unsupported scheme: {parsed.scheme!r}")

    hostname = parsed.hostname
    if not hostname:
        raise SSRFBlockedError("URL is missing a valid hostname")

    if hostname.lower() in {"localhost", "metadata.google.internal"}:
        raise SSRFBlockedError(f"Blocked internal hostname: {hostname}")

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

    try:
        literal_ip = ipaddress.ip_address(hostname)
        if is_ip_blocked(str(literal_ip)):
            raise SSRFBlockedError(f"Blocked literal IP address: {literal_ip}")
        return ValidatedDestination(url=url, hostname=hostname, port=port, pinned_ip=str(literal_ip))
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {hostname}: {exc}") from exc

    resolved_ips = {entry[4][0] for entry in addr_info}
    if not resolved_ips:
        raise SSRFBlockedError(f"No IP addresses returned for {hostname}")

    for ip_str in resolved_ips:
        if is_ip_blocked(ip_str):
            raise SSRFBlockedError(f"Hostname {hostname} resolved to blocked IP {ip_str}")

    return ValidatedDestination(url=url, hostname=hostname, port=port, pinned_ip=sorted(resolved_ips)[0])
