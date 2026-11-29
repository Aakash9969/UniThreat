"""Automatic local-network detection for roaming deployments.

The sensor's direction filter fails closed: if ``trusted_cidrs`` still points at
the network the laptop was on this morning, every packet on a new network (home,
cafe, hotel) is silently dropped and the dashboard looks dead. This module
finds the machine's *current* IPv4 address and netmask from the OS and merges
that subnet into the effective configuration, at launch and while running.
"""
from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
from dataclasses import dataclass
from typing import Optional

from src.config import Config

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass(frozen=True)
class LocalNetwork:
    ip: str
    prefixlen: int
    cidr: str

    def describe(self) -> str:
        return f"{self.cidr} · this device {self.ip}"


def primary_local_ip() -> Optional[str]:
    """Best-effort primary outbound IPv4 (UDP connect - no packets sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            s.connect(("192.0.2.1", 1))
            return s.getsockname()[0]
    except OSError:
        return None


def _prefix_from_mask(mask: str) -> Optional[int]:
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except (ValueError, ipaddress.NetmaskValueError):
        return None


def _make(ip: str, prefixlen: int) -> Optional[LocalNetwork]:
    try:
        network = ipaddress.ip_network(f"{ip}/{prefixlen}", strict=False)
    except ValueError:
        return None
    return LocalNetwork(ip=ip, prefixlen=prefixlen, cidr=str(network))


def parse_ipconfig(text: str, ip: str) -> Optional[LocalNetwork]:
    """Parse Windows ``ipconfig`` output for the adapter owning ``ip``.

    No localized labels are used: within the adapter block we look for another
    dotted address that is a valid contiguous netmask.
    """
    blocks = re.split(r"\n\s*\n", text)
    for block in blocks:
        if ip not in block:
            continue
        addresses = _IPV4.findall(block)
        for candidate in addresses:
            if candidate == ip:
                continue
            prefix = _prefix_from_mask(candidate)
            if prefix is not None and prefix < 32:
                return _make(ip, prefix)
    return None


def parse_ip_addr(text: str, ip: str) -> Optional[LocalNetwork]:
    """Parse Linux/macOS ``ip -4 -o addr`` or ``ifconfig`` output."""
    for line in text.splitlines():
        if ip not in line:
            continue
        match = re.search(re.escape(ip) + r"/(\d{1,2})\b", line)
        if match:
            return _make(ip, int(match.group(1)))
        match = re.search(r"netmask\s+(?:0x)?([0-9a-fA-F.]+)", line)
        if match:
            mask = match.group(1)
            if mask.startswith("0x") or re.fullmatch(r"[0-9a-fA-F]{8}", mask):
                try:
                    value = int(mask, 16)
                    dotted = str(ipaddress.IPv4Address(value))
                except ValueError:
                    dotted = ""
                prefix = _prefix_from_mask(dotted)
            else:
                prefix = _prefix_from_mask(mask)
            if prefix is not None:
                return _make(ip, prefix)
    return None


def _run(cmd: list[str]) -> Optional[str]:
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=3, errors="replace",
                                creationflags=flags)
        return result.stdout
    except (OSError, subprocess.SubprocessError):
        return None


def detect_local_network() -> Optional[LocalNetwork]:
    """Detect the current subnet. Returns None only when there is no IPv4."""
    ip = primary_local_ip()
    if not ip:
        return None
    system = platform.system()
    if system == "Windows":
        text = _run(["ipconfig"])
        parsed = parse_ipconfig(text, ip) if text else None
    else:
        text = _run(["ip", "-4", "-o", "addr"])
        parsed = parse_ip_addr(text, ip) if text else None
        if parsed is None:
            text = _run(["ifconfig", "-a"])
            parsed = parse_ip_addr(text, ip) if text else None
    if parsed is not None:
        return parsed
    # last resort: at least trust this single host instead of nothing
    return _make(ip, 32)


def resolve_auto_network(config: Config, net: LocalNetwork) -> Config:
    """Return a config whose direction filter also accepts ``net``.

    The configured CIDRs/hosts are kept, so a site-specific setup keeps working
    alongside whatever network the device happens to be on right now.
    """
    from dataclasses import replace

    cap = config.capture
    if not getattr(cap, "auto_network", True):
        return config
    cidrs = list(cap.trusted_cidrs)
    if net.cidr not in cidrs:
        cidrs.append(net.cidr)
    hosts = list(cap.monitored_hosts)
    if net.ip not in hosts:
        hosts.append(net.ip)
    return replace(config, capture=replace(
        cap, trusted_cidrs=cidrs, monitored_hosts=hosts))
