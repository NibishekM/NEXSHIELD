"""Target authorization and port selection validators."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Callable

from app.scanner.models import PortValidationResult, TargetValidationResult

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_CHARS_RE = re.compile(r"[\s/\\?#@;&|$`<>'\"!\[\]{}()*~]")


@dataclass(frozen=True)
class TargetPolicy:
    """Configurable policy governing permitted scan targets."""

    allowed_cidrs: tuple[str, ...] = (
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    )
    allowed_hostnames: tuple[str, ...] = ("localhost",)
    allow_private_dns: bool = True

    def compiled_networks(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        return tuple(ipaddress.ip_network(cidr, strict=False) for cidr in self.allowed_cidrs)


def _is_address_permitted(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
    """Validate that an IP address is strictly within permitted private/loopback scope."""
    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:8.8.8.8)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_multicast
        or addr.is_unspecified
        or addr.is_link_local
        or addr.is_global
    ):
        return False

    if isinstance(addr, ipaddress.IPv4Address) and str(addr) == "255.255.255.255":
        return False

    return any(addr.version == net.version and addr in net for net in networks)


def _is_valid_hostname(host: str) -> bool:
    """Check strict RFC hostname syntax (no trailing dot tricks, no underscores/symbols)."""
    if not host or len(host) > 253 or host.endswith("."):
        return False
    labels = host.split(".")
    if all(label.isdigit() for label in labels):
        return False
    return all(_HOSTNAME_LABEL_RE.match(label) is not None for label in labels)


def validate_target(
    raw_target: str,
    policy: TargetPolicy | None = None,
    resolver: Callable[..., list] = socket.getaddrinfo,
) -> TargetValidationResult:
    """Validate and resolve a scan target against the restrictive authorization policy."""
    if not isinstance(raw_target, str):
        return TargetValidationResult(
            valid=False,
            error_code="INVALID_TARGET_TYPE",
            message="Target must be a string.",
        )

    candidate = raw_target.strip().lower()
    if not candidate:
        return TargetValidationResult(
            valid=False,
            error_code="EMPTY_TARGET",
            message="Target cannot be empty.",
        )

    if "://" in candidate or _FORBIDDEN_CHARS_RE.search(candidate):
        return TargetValidationResult(
            valid=False,
            error_code="MALFORMED_TARGET",
            message="Target must be a plain hostname or IP address without URLs, ports, or special characters.",
        )

    active_policy = policy or TargetPolicy()
    networks = active_policy.compiled_networks()

    # 1. Try literal IPv4 or IPv6 address first
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not _is_address_permitted(ip_obj, networks):
            return TargetValidationResult(
                valid=False,
                error_code="TARGET_OUT_OF_SCOPE",
                message="Target IP address is outside permitted loopback and private lab ranges.",
            )
        normalized_ip = str(ip_obj.ipv4_mapped if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped else ip_obj)
        return TargetValidationResult(
            valid=True,
            normalized_target=normalized_ip,
            resolved_addresses=(normalized_ip,),
            message="Target IP address validated.",
        )

    # Reject host:port or malformed IPv6-like strings
    if ":" in candidate:
        return TargetValidationResult(
            valid=False,
            error_code="MALFORMED_TARGET",
            message="Target must not include a port or invalid IPv6 syntax.",
        )

    # 2. Validate hostname syntax & policy
    if not _is_valid_hostname(candidate):
        return TargetValidationResult(
            valid=False,
            error_code="MALFORMED_TARGET",
            message="Target is not a valid hostname or IP address.",
        )

    explicitly_allowed = candidate in {h.lower() for h in active_policy.allowed_hostnames}
    if not explicitly_allowed and not active_policy.allow_private_dns:
        return TargetValidationResult(
            valid=False,
            error_code="TARGET_OUT_OF_SCOPE",
            message="Hostname is not in the permitted target allowlist.",
        )

    # 3. Resolve hostname and validate every returned address
    try:
        addr_info = resolver(candidate, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return TargetValidationResult(
            valid=False,
            error_code="DNS_RESOLUTION_FAILED",
            message="Unable to resolve target hostname.",
        )
    except OSError:
        return TargetValidationResult(
            valid=False,
            error_code="DNS_RESOLUTION_FAILED",
            message="Target hostname resolution failed.",
        )

    resolved: list[str] = []
    seen: set[str] = set()
    for entry in addr_info:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]  # strip IPv6 zone index if present
        try:
            resolved_ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            return TargetValidationResult(
                valid=False,
                error_code="DNS_INVALID_ADDRESS",
                message="Hostname resolution returned an invalid address.",
            )

        if not _is_address_permitted(resolved_ip, networks):
            return TargetValidationResult(
                valid=False,
                error_code="TARGET_OUT_OF_SCOPE",
                message="Hostname resolved to an address outside permitted private/loopback scope.",
            )

        ip_str = str(
            resolved_ip.ipv4_mapped
            if isinstance(resolved_ip, ipaddress.IPv6Address) and resolved_ip.ipv4_mapped
            else resolved_ip
        )
        if ip_str not in seen:
            seen.add(ip_str)
            resolved.append(ip_str)

    if not resolved:
        return TargetValidationResult(
            valid=False,
            error_code="DNS_RESOLUTION_FAILED",
            message="Hostname resolution returned no usable addresses.",
        )

    return TargetValidationResult(
        valid=True,
        normalized_target=candidate,
        resolved_addresses=tuple(resolved),
        message="Target hostname resolved and validated within permitted scope.",
    )


def validate_ports(
    raw_ports: str | list[int] | tuple[int, ...] | None,
    *,
    default_ports: tuple[int, ...],
    max_ports: int = 100,
) -> PortValidationResult:
    """Validate and normalize individual ports, lists, or bounded ranges."""
    if raw_ports is None:
        ports = tuple(sorted(set(default_ports)))
        if len(ports) > max_ports:
            return PortValidationResult(
                valid=False,
                error_code="EXCESSIVE_PORT_COUNT",
                message=f"Port count exceeds maximum limit of {max_ports}.",
            )
        return PortValidationResult(valid=True, ports=ports, message="Using default common ports.")

    collected: set[int] = set()

    if isinstance(raw_ports, (list, tuple)):
        if len(raw_ports) == 0:
            return PortValidationResult(
                valid=False,
                error_code="EMPTY_PORTS",
                message="Port list cannot be empty.",
            )
        for item in raw_ports:
            if isinstance(item, bool) or not isinstance(item, int):
                return PortValidationResult(
                    valid=False,
                    error_code="INVALID_PORT",
                    message="All ports in a list must be integers between 1 and 65535.",
                )
            if not (1 <= item <= 65535):
                return PortValidationResult(
                    valid=False,
                    error_code="PORT_OUT_OF_RANGE",
                    message="Port numbers must be between 1 and 65535.",
                )
            collected.add(item)
            if len(collected) > max_ports:
                return PortValidationResult(
                    valid=False,
                    error_code="EXCESSIVE_PORT_COUNT",
                    message=f"Requested port count exceeds maximum limit of {max_ports}.",
                )
        return PortValidationResult(
            valid=True,
            ports=tuple(sorted(collected)),
            message="Port list validated.",
        )

    if not isinstance(raw_ports, str):
        return PortValidationResult(
            valid=False,
            error_code="INVALID_PORT_SPEC",
            message="Ports must be a comma-separated string or list of integers.",
        )

    spec = raw_ports.strip()
    if not spec:
        return PortValidationResult(
            valid=False,
            error_code="EMPTY_PORTS",
            message="Port specification cannot be empty.",
        )

    tokens = [part.strip() for part in spec.split(",")]
    if any(not token for token in tokens):
        return PortValidationResult(
            valid=False,
            error_code="MALFORMED_PORT_SPEC",
            message="Port specification contains empty segments.",
        )

    for token in tokens:
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                return PortValidationResult(
                    valid=False,
                    error_code="MALFORMED_PORT_RANGE",
                    message=f"Malformed port range: {token!r}.",
                )
            start_p, end_p = int(parts[0]), int(parts[1])
            if start_p < 1 or end_p > 65535 or start_p > end_p:
                return PortValidationResult(
                    valid=False,
                    error_code="INVALID_PORT_RANGE",
                    message=f"Invalid port range bounds: {token!r}.",
                )
            if (end_p - start_p + 1) > max_ports or (len(collected) + (end_p - start_p + 1)) > max_ports:
                return PortValidationResult(
                    valid=False,
                    error_code="EXCESSIVE_PORT_COUNT",
                    message=f"Requested port count exceeds maximum limit of {max_ports}.",
                )
            collected.update(range(start_p, end_p + 1))
        else:
            if not token.isdigit():
                return PortValidationResult(
                    valid=False,
                    error_code="INVALID_PORT",
                    message=f"Invalid port value: {token!r}.",
                )
            port_num = int(token)
            if not (1 <= port_num <= 65535):
                return PortValidationResult(
                    valid=False,
                    error_code="PORT_OUT_OF_RANGE",
                    message="Port numbers must be between 1 and 65535.",
                )
            collected.add(port_num)
            if len(collected) > max_ports:
                return PortValidationResult(
                    valid=False,
                    error_code="EXCESSIVE_PORT_COUNT",
                    message=f"Requested port count exceeds maximum limit of {max_ports}.",
                )

    return PortValidationResult(
        valid=True,
        ports=tuple(sorted(collected)),
        message="Port specification validated.",
    )
