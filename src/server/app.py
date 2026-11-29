"""FastAPI application: REST + WebSocket API and the live dashboard."""
from __future__ import annotations

import asyncio
import csv
import io
import os
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

import src.updater as updater

from src import __version__
from src.config import Config, load_config
from src.server.state import AppState
from src.updater import (
    UpdateInfo, check_for_update, download_update, is_frozen,
    launch_replacement, prepare_replacement,
)

_STATIC_DIR = Path(__file__).resolve().parent / "static"


class StartRequest(BaseModel):
    mode: str
    pcap: Optional[str] = None
    interface: Optional[str] = None
    direction: Optional[str] = None


def create_app(config: Optional[Config] = None, shutdown=None) -> FastAPI:
    config = config or load_config("config.yaml")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        state: AppState = app.state.state
        import asyncio
        state.hub.attach_loop(asyncio.get_running_loop())
        if config.capture.autostart:
            try:
                state.start_capture()
            except Exception:
                pass  # surfaced through /api/status capture.error
        try:
            yield
        finally:
            state.shutdown()

    app = FastAPI(
        title="UniThreat",
        description="AI-based detection of cyber threats in unidirectional IP traffic",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.state = AppState(config)
    app.state.shutdown = shutdown
    app.state.update_info = None

    # ------------------------------------------------------------------ helpers

    def state() -> AppState:
        return app.state.state  # type: ignore[return-value]

    # ------------------------------------------------------------------ pages

    @app.get("/", include_in_schema=False)
    async def index():
        return FileResponse(_STATIC_DIR / "index.html")

    @app.get("/control", include_in_schema=False)
    async def control_page():
        return FileResponse(_STATIC_DIR / "control.html")

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon():
        path = _STATIC_DIR / "favicon.svg"
        if path.exists():
            return FileResponse(path, media_type="image/svg+xml")
        raise HTTPException(404)

    if _STATIC_DIR.exists():
        from fastapi.staticfiles import StaticFiles
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    # ------------------------------------------------------------------ REST API

    @app.get("/api/status")
    async def api_status():
        return state().status()

    @app.get("/health", include_in_schema=False)
    async def health():
        """Liveness probe for load balancers / Docker / systemd watchdogs."""
        s = state()
        running = bool(s.pipeline is not None and s.pipeline.is_running)
        return {
            "status": "ok",
            "capture_running": running,
            "model_loaded": s.detector is not None,
            "uptime_s": round(time.time() - s.started_at, 1),
        }

    @app.get("/api/stats")
    async def api_stats():
        return state().pipeline_stats()

    @app.get("/api/flows")
    async def api_flows(limit: int = Query(50, ge=1, le=500),
                       offset: int = Query(0, ge=0),
                       threats_only: bool = False):
        pipeline = state().pipeline
        flows = pipeline.recent_flows(limit=limit, offset=offset,
                                      only_threats=threats_only) if pipeline else []
        return {"flows": flows, "count": len(flows)}

    @app.get("/api/alerts")
    async def api_alerts(limit: int = Query(50, ge=1, le=500),
                         offset: int = Query(0, ge=0),
                         severity: Optional[str] = None,
                         label: Optional[str] = None,
                         scope: str = Query("session")):
        """scope=session: alerts raised by THIS server run (default).
        scope=history: the full persisted SQLite alert log."""
        mgr = state().alerts
        if scope == "history" and mgr.store is not None:
            alerts = mgr.store.query(severity=severity, label=label,
                                     limit=limit, offset=offset)
            source = "sqlite"
        else:
            alerts = mgr.list_recent(limit=limit, offset=offset,
                                     severity=severity)
            source = "session"
        return {
            "alerts": alerts,
            "count": len(alerts),
            "source": source,
            "scope": scope,
            "summary": mgr.summary(),
        }

    @app.get("/api/alerts/export.csv")
    async def api_alerts_export():
        mgr = state().alerts
        store = mgr.store
        alerts = (store.query(limit=100_000) if store is not None
                  else mgr.list_recent(limit=100_000))
        buf = io.StringIO()
        if alerts:
            writer = csv.DictWriter(buf, fieldnames=list(alerts[0].keys()))
            writer.writeheader()
            writer.writerows(alerts)
        return StreamingResponse(
            iter([buf.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=alerts.csv"},
        )

    @app.get("/api/model")
    async def api_model():
        s = state()
        if s.detector is not None:
            return s.detector.info()
        return {"loaded": False, "error": s.model_error}

    @app.post("/api/capture/start")
    async def api_capture_start():
        s = state()
        if s.pipeline is not None and s.pipeline.is_running:
            raise HTTPException(409, "capture already running")
        try:
            s.start_capture()
        except Exception as exc:
            raise HTTPException(500, f"failed to start capture: {exc}")
        return {"ok": True, "status": s.status()}

    @app.post("/api/capture/stop")
    async def api_capture_stop():
        state().stop_capture()
        return {"ok": True}

    @app.get("/api/config")
    async def api_config():
        c = config
        return {
            "capture": {
                "backend": c.capture.backend,
                "interface": c.capture.interface,
                "direction": c.capture.direction,
                "trusted_cidrs": c.capture.trusted_cidrs,
                "monitored_hosts": c.capture.monitored_hosts,
                "bpf_filter": c.capture.bpf_filter,
                "replay": {
                    "pcap_path": c.capture.replay.pcap_path,
                    "speed": c.capture.replay.speed,
                    "loop": c.capture.replay.loop,
                },
            },
            "flow": {
                "idle_timeout_s": c.flow.idle_timeout_s,
                "active_timeout_s": c.flow.active_timeout_s,
                "active_idle_threshold_s": c.flow.active_idle_threshold_s,
                "max_concurrent_flows": c.flow.max_concurrent_flows,
            },
            "detection": {
                "model_path": c.detection.model_path,
                "min_confidence": c.detection.min_confidence,
            },
            "alerts": {
                "dedup_window_s": c.alerts.dedup_window_s,
                "persistence": {
                    "enabled": c.alerts.persistence.enabled,
                    "path": c.alerts.persistence.path,
                },
            },
        }

    @app.get("/api/network")
    async def api_network():
        s = state()
        c = s.config
        return {
            "auto": c.capture.auto_network,
            "detected": (s.local_network.describe() if s.local_network else None),
            "ip": s.local_network.ip if s.local_network else None,
            "cidr": s.local_network.cidr if s.local_network else None,
            "trusted_cidrs": list(c.capture.trusted_cidrs),
            "monitored_hosts": list(c.capture.monitored_hosts),
        }

    @app.post("/api/network/refresh")
    async def api_network_refresh():
        report = state().refresh_network()
        if report is None:
            raise HTTPException(503, "no local IPv4 address detected")
        return report

    # ------------------------------------------------------------------ app control

    @app.get("/api/app/status")
    async def api_app_status():
        return state().mode_status()

    @app.post("/api/app/start")
    async def api_app_start(request: StartRequest):
        if request.mode not in ("replay", "live"):
            raise HTTPException(400, "mode must be 'replay' or 'live'")
        try:
            return state().apply_mode(
                request.mode, pcap=request.pcap,
                interface=request.interface, direction=request.direction)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        except Exception as exc:
            raise HTTPException(500, f"could not start capture: {exc}")

    @app.post("/api/app/shutdown")
    async def api_app_shutdown():
        callback = app.state.shutdown
        if callback is None:
            raise HTTPException(
                409, "Shut down from the browser is available when launched "
                     "with the UniThreat shortcut; stop this server with Ctrl+C.")
        state().hub.broadcast_shutdown()
        callback()
        return {"ok": True}

    @app.get("/api/app/update")
    async def api_app_update():
        return {
            "current": __version__,
            "frozen": is_frozen(),
            "update": app.state.update_info,
            "error": updater.LAST_ERROR,
        }

    @app.post("/api/app/update/check")
    async def api_app_update_check():
        info = check_for_update()
        app.state.update_info = info.as_dict() if info else None
        return {
            "current": __version__,
            "frozen": is_frozen(),
            "update": app.state.update_info,
            "error": updater.LAST_ERROR,
        }

    @app.post("/api/app/update/install")
    async def api_app_update_install():
        if not is_frozen():
            raise HTTPException(
                409, "Self-updates are available in the Windows app only.")
        info = check_for_update()
        if info is None and app.state.update_info:
            info = UpdateInfo(**app.state.update_info)
        if info is None:
            raise HTTPException(404, "No newer release is available.")
        try:
            new_exe = download_update(info)
            script = prepare_replacement(new_exe, Path(sys.executable),
                                         os.getpid())
            launch_replacement(script)
        except Exception as exc:
            raise HTTPException(500, f"update failed: {exc}")
        if app.state.shutdown is not None:
            state().hub.broadcast_shutdown()
            app.state.shutdown()
        return {"ok": True, "version": info.version, "restarting": True}

    # ------------------------------------------------------------------ WebSocket

    @app.websocket("/ws")
    async def ws_endpoint(websocket: WebSocket):
        await websocket.accept()
        s = state()
        queue = s.hub.subscribe()
        try:
            snapshot = {
                "type": "snapshot",
                "status": s.status(),
                "stats": s.pipeline_stats(),
                "alerts": s.alerts.list_recent(limit=50),
                "flows": (s.pipeline.recent_flows(limit=50) if s.pipeline else []),
            }
            await websocket.send_json(snapshot)
            while True:
                event = await queue.get()
                if event.get("type") == "server_shutdown":
                    await websocket.send_json(event)
                    await websocket.close()
                    break
                await websocket.send_json(event)
        except WebSocketDisconnect:
            pass
        except asyncio.CancelledError:
            pass
        except Exception:
            pass
        finally:
            s.hub.unsubscribe(queue)

    return app
