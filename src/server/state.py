"""Application state: wires config, detector, alerts, pipeline and events."""
from __future__ import annotations

import ipaddress
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Optional

from src import __version__
from src.alerts.manager import AlertManager
from src.app_runtime import local_base_url
from src.alerts.store import SqliteAlertStore
from src.capture.direction import DirectionFilter
from src.capture.pipeline import CapturePipeline
from src.capture.source import build_source_from_config
from src.config import Config
from src.ml.detector import safe_load
from src.network import (
    LocalNetwork, detect_local_network, primary_local_ip,
)


def direction_mismatch_warnings(cfg, local_ip: Optional[str]) -> list[str]:
    """Warn when the one-way filter excludes this machine's own traffic.

    Roaming laptops change networks (new DHCP lease, different Wi-Fi) and a
    stale trusted_cidrs then silently drops every local packet - the dashboard
    shows nothing and gives no clue why. This turns that failure into an
    actionable on-screen warning.
    """
    warnings = []
    cap = cfg.capture
    if cap.direction != "outbound" or not cap.trusted_cidrs or not local_ip:
        return warnings
    try:
        addr = ipaddress.ip_address(local_ip)
    except ValueError:
        return warnings
    inside = any(addr in ipaddress.ip_network(c, strict=False)
                 for c in cap.trusted_cidrs)
    if not inside:
        warnings.append(
            f"this machine's IP {local_ip} is NOT inside "
            f"capture.trusted_cidrs {cap.trusted_cidrs} — all local outbound "
            "traffic is being filtered out, so the dashboard will look dead. "
            "Update trusted_cidrs in config.yaml to your current subnet "
            "(ipconfig shows your IP + mask), or run with --direction any."
        )
    return warnings


class AppState:
    def __init__(self, config: Config):
        self.config = config
        self.started_at = time.time()

        self.detector, self.model_error = safe_load(
            config.detection.model_path,
            min_confidence=config.detection.min_confidence,
        )

        store: Optional[SqliteAlertStore] = None
        if config.alerts.persistence.enabled:
            try:
                store = SqliteAlertStore(config.alerts.persistence.path)
            except Exception as exc:
                self.persistence_error = str(exc)
            else:
                self.persistence_error = None
        else:
            self.persistence_error = None

        self.alerts = AlertManager(
            dedup_window_s=config.alerts.dedup_window_s,
            max_recent=config.alerts.max_recent,
            store=store,
        )

        from src.server.event_hub import EventHub
        self.hub = EventHub()

        self._pipeline: Optional[CapturePipeline] = None
        self._pipeline_lock = threading.Lock()
        self._pipeline_error: Optional[str] = None

        self._base_trusted_cidrs = list(config.capture.trusted_cidrs)
        self._base_monitored_hosts = list(config.capture.monitored_hosts)
        self.local_network: Optional[LocalNetwork] = detect_local_network()
        if config.capture.auto_network and self.local_network is not None:
            self._apply_network(self.local_network)
        self._capture_warnings: list[str] = self._direction_warnings()

    def _apply_network(self, net: LocalNetwork) -> None:
        cap = self.config.capture
        cap.trusted_cidrs = list(self._base_trusted_cidrs)
        cap.monitored_hosts = list(self._base_monitored_hosts)
        if net.cidr not in cap.trusted_cidrs:
            cap.trusted_cidrs.append(net.cidr)
        if net.ip not in cap.monitored_hosts:
            cap.monitored_hosts.append(net.ip)

    def refresh_network(self) -> Optional[dict]:
        """Re-detect the local subnet and reconfigure a running sensor.

        Safe to call from a watcher thread. Returns a small report, or None if
        the machine currently has no usable IPv4 address.
        """
        net = detect_local_network()
        if net is None:
            return None
        previous = self.local_network
        cap = self.config.capture
        changed = cap.auto_network and (
            previous is None or previous.cidr != net.cidr or
            net.cidr not in cap.trusted_cidrs)
        if changed:
            self._apply_network(net)
        self.local_network = net

        restarted = False
        if changed:
            pipeline = self.pipeline
            if pipeline is not None and pipeline.is_running and \
                    pipeline.direction_filter.mode != "any":
                self.stop_capture()
                try:
                    self.start_capture()
                    restarted = True
                except Exception as exc:
                    self._pipeline_error = str(exc)
        self._capture_warnings = self._direction_warnings()

        report = {
            "changed": changed,
            "network": net.describe(),
            "ip": net.ip,
            "cidr": net.cidr,
            "trusted_cidrs": list(cap.trusted_cidrs),
            "monitored_hosts": list(cap.monitored_hosts),
            "capture_restarted": restarted,
            "warnings": list(self._capture_warnings),
        }
        self.hub.publish({"type": "network_changed", **report})
        return report

    def mode_status(self) -> dict:
        """What the browser start page needs to render the current setup."""
        cap = self.config.capture
        pipeline = self.pipeline
        return {
            "app": "unithreat",
            "port": self.config.server.port,
            "url": local_base_url(
                self.config.server.host, self.config.server.port),
            "mode": cap.backend,
            "running": bool(pipeline and pipeline.is_running),
            "interface": cap.interface,
            "direction": cap.direction,
            "pcap": cap.replay.pcap_path if cap.backend == "replay" else None,
            "auto_network": cap.auto_network,
            "network": self.local_network.describe() if self.local_network
                       else None,
            "warnings": list(self._capture_warnings),
            "error": self._pipeline_error,
        }

    def apply_mode(self, mode: str, *, pcap: Optional[str] = None,
                   interface: Optional[str] = None,
                   direction: Optional[str] = None) -> dict:
        """Switch the sensor mode from the browser and (re)start capture."""
        if mode not in ("replay", "live"):
            raise ValueError("mode must be 'replay' or 'live'")
        cap = self.config.capture
        if mode == "replay":
            if not pcap:
                raise ValueError("a pcap file is required for demo mode")
            path = Path(pcap)
            if not path.is_file():
                raise ValueError(f"pcap file not found: {pcap}")
            cap.backend = "replay"
            cap.direction = "any"
            cap.replay = replace(cap.replay, pcap_path=str(path))
        else:
            if direction is not None and direction not in (
                    "outbound", "inbound", "any"):
                raise ValueError("unknown direction: " + str(direction))
            cap.backend = "live"
            cap.interface = (interface or "").strip() or None
            if direction is not None:
                cap.direction = direction

        pipeline = self.pipeline
        if pipeline is not None and pipeline.is_running:
            self.stop_capture()
        self._pipeline_error = None
        self.start_capture()
        self._capture_warnings = self._direction_warnings()
        report = self.mode_status()
        self.hub.publish({"type": "mode_changed", **report})
        return report

    def _on_pipeline_event(self, event: dict) -> None:
        """Pipeline thread events -> status bookkeeping + dashboard fan-out."""
        if event.get("type") == "capture_error":
            self._pipeline_error = str(event.get("error", "capture failed"))
        self.hub.publish(event)

    # -- pipeline lifecycle ------------------------------------------------------

    def _direction_warnings(self) -> list[str]:
        """Fail-closed direction filters are silent packet eaters; warn loudly."""
        cap = self.config.capture
        warnings = []
        if cap.direction == "outbound" and not cap.trusted_cidrs:
            warnings.append(
                "capture.direction=outbound but trusted_cidrs is empty — every "
                "packet will be filtered out. Set capture.trusted_cidrs (e.g. "
                "your enclave's subnet) or use direction: any."
            )
        if cap.direction == "inbound" and not cap.monitored_hosts:
            warnings.append(
                "capture.direction=inbound but monitored_hosts is empty — every "
                "packet will be filtered out. Set capture.monitored_hosts or "
                "use direction: any."
            )
        warnings.extend(direction_mismatch_warnings(
            self.config, primary_local_ip()))
        return warnings

    def build_pipeline(self) -> CapturePipeline:
        cfg = self.config
        source = build_source_from_config(cfg.capture)
        direction = DirectionFilter(
            mode=cfg.capture.direction,
            trusted_cidrs=cfg.capture.trusted_cidrs,
            monitored_hosts=cfg.capture.monitored_hosts,
        )
        return CapturePipeline(
            source=source,
            flow_cfg=cfg.flow,
            direction_filter=direction,
            detector=self.detector,
            alert_manager=self.alerts,
            on_event=self._on_pipeline_event,
            history_seconds=cfg.dashboard.history_points,
        )

    def start_capture(self) -> None:
        with self._pipeline_lock:
            if self._pipeline is not None and self._pipeline.is_running:
                return
            pipeline = self.build_pipeline()
            try:
                pipeline.start()
            except Exception as exc:
                self._pipeline_error = str(exc)
                raise
            self._pipeline = pipeline
            self._pipeline_error = None
            self._capture_warnings = self._direction_warnings()
            for warning in self._capture_warnings:
                print(f"[unithreat] WARNING: {warning}")

    def stop_capture(self) -> None:
        with self._pipeline_lock:
            pipeline = self._pipeline
        if pipeline is not None:
            pipeline.stop()
        with self._pipeline_lock:
            if self._pipeline is pipeline:
                self._pipeline = None

    @property
    def pipeline(self) -> Optional[CapturePipeline]:
        with self._pipeline_lock:
            return self._pipeline

    # -- introspection ---------------------------------------------------------------

    def status(self) -> dict:
        pipeline = self.pipeline
        running = bool(pipeline and pipeline.is_running)
        return {
            "app": "unithreat",
            "version": __version__,
            "uptime_s": round(time.time() - self.started_at, 1),
            "capture": {
                "running": running,
                "error": self._pipeline_error,
                "warnings": self._capture_warnings,
                "backend": self.config.capture.backend,
                "direction": pipeline.direction_filter.describe() if pipeline else None,
                "source": pipeline.source.name if pipeline else None,
            },
            "model": {
                "loaded": self.detector is not None,
                "error": self.model_error,
                **(self.detector.info() if self.detector else {}),
            },
            "alerts": self.alerts.summary(),
            "network": {
                "ip": self.local_network.ip if self.local_network else None,
                "cidr": self.local_network.cidr if self.local_network else None,
                "auto": self.config.capture.auto_network,
            },
            "persistence_error": self.persistence_error,
            "ws_clients": self.hub.n_clients,
        }

    def pipeline_stats(self) -> dict:
        pipeline = self.pipeline
        if pipeline is None:
            return {
                "running": False, "source": None, "direction": None,
                "started_at": None, "stopped_at": None,
                "packets_total": 0, "bytes_total": 0, "flows_total": 0,
                "flows_active": 0, "threats_total": 0, "completions_dropped": 0,
                "timeline": [], "flows_by_label": {},
            }
        return pipeline.snapshot_stats()

    def shutdown(self) -> None:
        try:
            self.stop_capture()
        finally:
            self.alerts.close()
