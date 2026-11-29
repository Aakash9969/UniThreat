"""Roaming: detect the current subnet and keep the direction filter in sync."""
from __future__ import annotations

from src.capture.direction import DirectionFilter
from src.config import CaptureConfig, Config
from src.network import (
    LocalNetwork, parse_ip_addr, parse_ipconfig, resolve_auto_network,
)
from src.server import state as state_module
from src.server.state import AppState

from conftest import make_pkt

WINDOWS = """
Wireless LAN adapter Wi-Fi:

   IPv4 Address. . . . . . . . . . . : 192.168.43.17
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.43.1

Ethernet adapter Ethernet:

   IPv4 Address. . . . . . . . . . . : 10.202.65.193
   Subnet Mask . . . . . . . . . . . : 255.255.240.0
   Default Gateway . . . . . . . . . : 10.202.64.1
"""

LINUX = """2: wlan0    inet 192.168.43.17/24 brd 192.168.43.255 scope global wlan0
3: eth0     inet 10.202.65.193/20 brd 10.202.79.255 scope global eth0
"""

IFCONFIG = "eth0: inet 172.16.5.4 netmask 0xffffff00 broadcast 172.16.5.255"


def test_parse_ipconfig_picks_matching_adapter():
    wifi = parse_ipconfig(WINDOWS, "192.168.43.17")
    assert wifi is not None and wifi.cidr == "192.168.43.0/24"
    eth = parse_ipconfig(WINDOWS, "10.202.65.193")
    assert eth is not None and eth.cidr == "10.202.64.0/20"
    assert parse_ipconfig(WINDOWS, "8.8.8.8") is None


def test_parse_ip_addr_prefix_and_mac_style_mask():
    assert parse_ip_addr(LINUX, "192.168.43.17").cidr == "192.168.43.0/24"
    assert parse_ip_addr(IFCONFIG, "172.16.5.4").cidr == "172.16.5.0/24"


def test_resolve_auto_network_merges_and_is_idempotent():
    cfg = Config()
    cfg.capture = CaptureConfig(direction="outbound",
                                trusted_cidrs=["20.101.16.0/20"])
    cafe = LocalNetwork("192.168.43.17", 24, "192.168.43.0/24")

    out = resolve_auto_network(cfg, cafe)
    assert out.capture.trusted_cidrs == ["20.101.16.0/20", "192.168.43.0/24"]
    assert out.capture.monitored_hosts == ["192.168.43.17"]
    assert cfg.capture.trusted_cidrs == ["20.101.16.0/20"]  # input untouched
    again = resolve_auto_network(out, cafe)
    assert again.capture.trusted_cidrs == out.capture.trusted_cidrs


def test_auto_network_can_be_disabled():
    cfg = Config()
    cfg.capture = CaptureConfig(trusted_cidrs=["20.101.16.0/20"],
                                auto_network=False)
    out = resolve_auto_network(cfg, LocalNetwork("1.2.3.4", 24, "1.2.3.0/24"))
    assert out.capture.trusted_cidrs == ["20.101.16.0/20"]


def test_direction_filter_can_be_reconfigured_live():
    filt = DirectionFilter("outbound", ["10.0.0.0/8"])
    assert filt.allows(make_pkt(0, src="10.0.0.1"))
    filt.configure(["192.168.43.0/24"])
    assert not filt.allows(make_pkt(0, src="10.0.0.1"))
    assert filt.allows(make_pkt(0, src="192.168.43.17"))
    assert "192.168.43.0/24" in filt.build_bpf()


def test_refresh_network_drops_stale_subnet(monkeypatch, tmp_path):
    campus = LocalNetwork("10.202.65.193", 20, "10.202.64.0/20")
    cafe = LocalNetwork("192.168.43.17", 24, "192.168.43.0/24")
    monkeypatch.setattr(state_module, "detect_local_network", lambda: campus)
    monkeypatch.setattr(state_module, "primary_local_ip", lambda: campus.ip)

    cfg = Config()
    cfg.capture = CaptureConfig(direction="outbound",
                                trusted_cidrs=["20.101.16.0/20"],
                                auto_network=True)
    cfg.detection.model_path = str(tmp_path / "missing.joblib")
    cfg.alerts.persistence.enabled = False
    state = AppState(cfg)
    assert "10.202.64.0/20" in cfg.capture.trusted_cidrs

    monkeypatch.setattr(state_module, "detect_local_network", lambda: cafe)
    monkeypatch.setattr(state_module, "primary_local_ip", lambda: cafe.ip)
    report = state.refresh_network()

    assert report["changed"] is True
    assert "10.202.64.0/20" not in cfg.capture.trusted_cidrs
    assert "192.168.43.0/24" in cfg.capture.trusted_cidrs
    assert report["warnings"] == []
    status = state.status()
    assert status["network"]["cidr"] == "192.168.43.0/24"
    state.shutdown()
