"""Hub Mode client for pushing local scan snapshots securely to central Hub."""

from __future__ import annotations

import socket
from typing import Any, Optional

import httpx

from patchmon import __version__
from patchmon.config import PatchmonConfig
from patchmon.db import DatabaseManager, PatchmonRepository
from patchmon.reports.exporter import build_agent_snapshot, build_raw_inventory_snapshot


def _record_push_status(
    db: DatabaseManager,
    agent_id: str,
    ok: bool,
    error: Optional[str],
) -> None:
    with db.connect() as conn:
        conn.execute(
            "UPDATE hub_agents SET last_push_status = ?, last_push_error = ? WHERE agent_id = ?",
            ("ok" if ok else "error", None if ok else (error or "push gagal")[:500], agent_id),
        )


async def push_snapshot_to_hub(
    config: PatchmonConfig,
    db: DatabaseManager,
    scan_id: int,
) -> tuple[bool, Optional[str]]:
    """Push a completed scan snapshot to the configured central Hub server."""
    hub_url = config.hub_mode.hub_url.strip().rstrip("/")
    token = config.secrets.hub_api_token.strip()
    if not hub_url or not token:
        err = "hub_mode.hub_url atau PATCHMON_HUB_API_TOKEN belum dikonfigurasi."
        agent_id = config.hub_mode.agent_id.strip()
        if agent_id:
            _record_push_status(db, agent_id, False, err)
        return False, err

    with db.connect() as conn:
        repo = PatchmonRepository(conn)
        if config.hub_mode.send_raw_inventory:
            payload = build_raw_inventory_snapshot(repo, scan_id)
        else:
            payload = build_agent_snapshot(repo, scan_id)

    if not payload:
        return False, f"Scan #{scan_id} tidak ditemukan."

    agent_id = config.hub_mode.agent_id.strip() or (payload.get("host") or {}).get("hostname") or socket.gethostname()
    endpoint = f"{hub_url}/api/v1/hub/ingest"

    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(max(float(config.feeds.http_timeout_seconds), 180.0), connect=15.0),
        "verify": config.hub_mode.verify_tls,
    }
    if config.feeds.proxy_url:
        client_kwargs["proxies"] = config.feeds.proxy_url

    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.post(
                endpoint,
                json=payload,
                headers={
                    "X-Agent-Id": agent_id,
                    "Authorization": f"Bearer {token}",
                },
            )
            resp.raise_for_status()
        _record_push_status(db, agent_id, True, None)
        return True, None
    except Exception as exc:
        err = str(exc) or type(exc).__name__
        _record_push_status(db, agent_id, False, err)
        return False, err


async def send_hub_heartbeat(
    config: PatchmonConfig,
    agent_version: Optional[str] = None,
) -> tuple[bool, dict[str, Any]]:
    """Send lightweight heartbeat to Hub and receive queued pending_action / target_version."""
    hub_url = config.hub_mode.hub_url.strip().rstrip("/")
    token = config.secrets.hub_api_token.strip()
    if not hub_url or not token:
        return False, {"error": "hub_url atau token belum dikonfigurasi"}

    agent_id = config.hub_mode.agent_id.strip() or socket.gethostname()
    endpoint = f"{hub_url}/api/v1/hub/heartbeat"
    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(min(config.feeds.http_timeout_seconds, 15)),
        "verify": config.hub_mode.verify_tls,
    }
    if config.feeds.proxy_url:
        client_kwargs["proxies"] = config.feeds.proxy_url

    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.post(
                endpoint,
                json={"agent_id": agent_id, "hostname": socket.gethostname(), "agent_version": agent_version or __version__},
                headers={"X-Agent-Id": agent_id, "Authorization": f"Bearer {token}"},
            )
            resp.raise_for_status()
            data = resp.json()
            return True, data if isinstance(data, dict) else {}
    except Exception as exc:
        return False, {"error": str(exc)}
