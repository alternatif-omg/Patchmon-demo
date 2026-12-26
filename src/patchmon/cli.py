"""CLI entrypoint for patchmon."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

import uvicorn

from patchmon import __version__
from patchmon.alerts.evaluator import AlertEvaluator
from patchmon.config import PatchmonConfig, hydrate_secrets_from_db, load_config
from patchmon.db import DatabaseManager, PatchmonRepository
from patchmon.engine.orchestrator import run_scan_sync
from patchmon.hub_client import push_snapshot_to_hub, send_hub_heartbeat
from patchmon.reports.exporter import ReportExporter
from patchmon.security import generate_token, hash_password, sha256_hex
from patchmon.tui import is_port_free, pick_free_port, run_interactive_ui
from patchmon.web.app import create_app, create_ingest_app


def _get_db(cfg: PatchmonConfig) -> DatabaseManager:
    db = DatabaseManager(cfg.database.path)
    db.init_db()
    hydrate_secrets_from_db(cfg, db)
    return db


def _run_docker_launcher(
    mode: str,
    image: str,
    port: Optional[int] = None,
    ingest_port: Optional[int] = None,
    hub_url: str = "",
    agent_id: str = "",
    token: str = "",
) -> int:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        print("[ERROR] Docker belum terpasang. Pasang Docker terlebih dahulu atau gunakan --native.", file=sys.stderr)
        return 1

    name = "patchmon-agent" if mode == "agent" else "patchmon"
    print(f"==> Menarik image {image}...")
    if subprocess.run([docker_bin, "pull", image], check=False).returncode != 0:
        return 1

    subprocess.run([docker_bin, "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

    chosen_port = port if port is not None else pick_free_port((28080, 18080, 8080, 8089))
    chosen_ingest = ingest_port if ingest_port is not None else next(
        (p for p in (28443, 8443, 18443) if is_port_free(p, "0.0.0.0") and is_port_free(p, "127.0.0.1")),
        pick_free_port((28443, 18443, 28444)),
    )
    sock_mount = ["-v", "/var/run/docker.sock:/var/run/docker.sock:ro"] if Path("/var/run/docker.sock").exists() else []
    cmd = [docker_bin, "run", "-d", "--name", name, "--restart", "unless-stopped"]
    if mode == "agent":
        cmd.extend([
            "-v", "/:/host:ro",
            *sock_mount,
            "-v", "patchmon_agent_data:/data",
            "-e", f"HUB={hub_url}",
            "-e", f"TOKEN={token}",
        ])
        if agent_id:
            cmd.extend(["-e", f"ID={agent_id}"])
    elif mode == "standalone":
        cmd.extend([
            "-p", f"127.0.0.1:{chosen_port}:8080",
            "-v", "/:/host:ro",
            *sock_mount,
            "-v", "patchmon_data:/data",
            "-e", "PATCHMON_MODE=standalone",
        ])
    else:
        cmd.extend([
            "-p", f"127.0.0.1:{chosen_port}:8080",
            "-p", f"{chosen_ingest}:8443",
            "-v", "/:/host:ro",
            *sock_mount,
            "-v", "patchmon_data:/data",
        ])
    cmd.append(image)

    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        print(res.stderr or res.stdout, file=sys.stderr)
        return res.returncode

    if mode == "agent":
        print(f"==> patchmon-agent ({agent_id or 'auto-detect hostname'}) aktif! Cek log: docker logs -f patchmon-agent")
        return 0

    time.sleep(2)
    logs = subprocess.run([docker_bin, "logs", name], capture_output=True, text=True, check=False)
    for line in (logs.stdout + "\n" + logs.stderr).splitlines():
        if "Login awal" in line or "patchmon (" in line:
            print(line)
    print(f"\nDashboard privat aktif di 127.0.0.1:{chosen_port}")
    print(f"Akses via SSH tunnel: ssh -N -L 8089:127.0.0.1:{chosen_port} <user>@<ip-server>")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="patchmon", description="Server Patch & CVE Monitor")
    parser.add_argument("--version", "-V", action="version", version=f"patchmon {__version__}")
    parser.add_argument("--config", "-c", help="Path ke file config.yaml", default=None)

    sub = parser.add_subparsers(dest="command", required=False)

    p_ui = sub.add_parser("ui", help="Buka menu interaktif ala 9router (Web UI auto-tunnel & Terminal UI)")
    p_ui.add_argument("target", nargs="?", default=None, help="Target SSH Hub (misal ubuntu@203.0.113.10) atau 'local'")

    p_db = sub.add_parser("db-init", help="Inisialisasi dan migrasi database SQLite")

    p_cu = sub.add_parser("create-user", help="Buat user dashboard baru")
    p_cu.add_argument("--username", required=True)
    p_cu.add_argument("--password", required=True)
    p_cu.add_argument("--role", default="admin", choices=["admin", "viewer"])

    p_sp = sub.add_parser("set-password", help="Ganti password user")
    p_sp.add_argument("--username", required=True)
    p_sp.add_argument("--password", required=True)

    p_ue = sub.add_parser("user-exists", help="Cek apakah user sudah terdaftar (exit 0 jika ada)")
    p_ue.add_argument("--username", required=True)

    p_scan = sub.add_parser("scan", help="Jalankan scan inventaris & CVE")
    p_scan.add_argument("--trigger", default="cli", choices=["cli", "scheduled", "manual"])
    p_scan.add_argument("--offline", action="store_true", help="Jalankan tanpa koneksi internet (inventaris saja)")
    p_scan.add_argument("--sync-feeds", action="store_true", help="Paksa refresh seluruh feed resmi")

    p_srv = sub.add_parser("serve", help="Jalankan web dashboard privat (127.0.0.1)")
    p_srv.add_argument("--host", default=None)
    p_srv.add_argument("--port", type=int, default=None)

    p_rep = sub.add_parser("report", help="Ekspor laporan scan terakhir")
    p_rep.add_argument("--format", default="html", choices=["html", "pdf", "csv", "json"])
    p_rep.add_argument("--scan-id", type=int, default=None)
    p_rep.add_argument("--output", "-o", default=None)

    p_rw = sub.add_parser("report-weekly", help="Kirim laporan mingguan via SMTP")
    p_fa = sub.add_parser("flush-alerts", help="Kirim antrean alert yang telah melewati quiet hours")
    p_st = sub.add_parser("status", help="Tampilkan ringkasan status scan terakhir")

    p_hreg = sub.add_parser("hub-register-agent", help="Daftarkan server agent baru ke Hub")
    p_hreg.add_argument("--agent-id", required=True)
    p_hreg.add_argument("--display-name", default=None)
    p_hreg.add_argument("--env", default="production")

    p_henr = sub.add_parser("hub-create-enrollment", help="Buat token sekali pakai (auto-detect hostname target)")
    p_henr.add_argument("--display-name", default="")
    p_henr.add_argument("--env", default="production")

    p_hlist = sub.add_parser("hub-list-agents", help="Daftar server agent yang terdaftar di Hub")

    p_hpush = sub.add_parser("hub-push", help="Kirim manual snapshot terakhir ke Hub")
    p_hpush.add_argument("--scan-id", type=int, default=None)

    p_aloop = sub.add_parser("agent-loop", help="Jalankan loop agent dengan heartbeat dua-arah ke Hub")
    p_aloop.add_argument("--interval-hours", type=int, default=None)
    p_aloop.add_argument("--poll-seconds", type=int, default=60)

    default_img = f"ghcr.io/alternatif-omg/patchmon-demo:{__version__}"
    p_hub = sub.add_parser("hub", help="Jalankan Server Hub (Docker 1-perintah, otomatis scan server utama)")
    p_hub.add_argument("--image", default=default_img, help=f"Docker image (default: {default_img})")
    p_hub.add_argument("--port", type=int, default=None, help="Port lokal dashboard (otomatis pilih port kosong jika tidak diisi)")
    p_hub.add_argument("--ingest-port", type=int, default=None, help="Port ingest agent Hub (otomatis pilih port kosong jika tidak diisi)")

    p_join = sub.add_parser("join", help="Hubungkan server ini ke Hub sebagai Agent (Docker)")
    p_join.add_argument("hub_url", help="URL Hub, misal https://10.8.0.1:8443")
    p_join.add_argument("target", nargs="+", help="<TOKEN> (auto-detect hostname) atau <AGENT_ID> <TOKEN>")
    p_join.add_argument("--image", default=default_img, help=f"Docker image (default: {default_img})")

    p_solo = sub.add_parser("standalone", help="Jalankan mode 1 server saja (Docker)")
    p_solo.add_argument("--image", default=default_img, help=f"Docker image (default: {default_img})")
    p_solo.add_argument("--port", type=int, default=None)

    # Propagate --config regardless of placement before or after subcommand
    for p in (p_db, p_cu, p_sp, p_ue, p_scan, p_srv, p_rep, p_rw, p_fa, p_st, p_hreg, p_henr, p_hlist, p_hpush, p_aloop):
        p.add_argument("--config", "-c", dest="sub_config", default=None, help=argparse.SUPPRESS)

    args = parser.parse_args(argv)
    if args.command is None:
        return run_interactive_ui()
    if args.command == "ui":
        return run_interactive_ui(args.target)
    if args.command == "hub":
        return _run_docker_launcher("hub", args.image, port=args.port, ingest_port=args.ingest_port)
    if args.command == "join":
        if len(args.target) == 1:
            aid, tok = "", args.target[0]
        elif len(args.target) == 2:
            aid, tok = args.target[0], args.target[1]
        else:
            print("Penggunaan: patchmon join <HUB_URL> [<AGENT_ID>] <TOKEN>", file=sys.stderr)
            return 2
        return _run_docker_launcher("agent", args.image, hub_url=args.hub_url, agent_id=aid, token=tok)
    if args.command == "standalone":
        return _run_docker_launcher("standalone", args.image, port=args.port)

    cfg_path = getattr(args, "sub_config", None) or args.config
    cfg = load_config(cfg_path)

    if args.command == "db-init":
        db = DatabaseManager(cfg.database.path)
        applied = db.init_db()
        print(f"Database siap di {cfg.database.path} (migrasi baru: {applied})")
        return 0

    db = _get_db(cfg)

    if args.command == "user-exists":
        with db.connect() as conn:
            exists = PatchmonRepository(conn).user_exists(args.username)
        return 0 if exists else 1

    if args.command == "create-user":
        with db.connect() as conn:
            repo = PatchmonRepository(conn)
            if repo.user_exists(args.username):
                print(f"User '{args.username}' sudah ada.", file=sys.stderr)
                return 1
            repo.create_user(args.username, hash_password(args.password), role=args.role)
        print(f"User '{args.username}' berhasil dibuat.")
        return 0

    if args.command == "set-password":
        with db.connect() as conn:
            repo = PatchmonRepository(conn)
            user = repo.get_user_by_username(args.username)
            if not user:
                print(f"User '{args.username}' tidak ditemukan.", file=sys.stderr)
                return 1
            repo.update_user_password(int(user["id"]), hash_password(args.password))
        print(f"Password untuk '{args.username}' berhasil diperbarui.")
        return 0

    if args.command == "scan":
        scan_id, counts, diff = run_scan_sync(
            config=cfg,
            db=db,
            trigger_type=args.trigger,
            offline=args.offline,
            force_sync_feeds=args.sync_feeds,
        )
        print(json.dumps({"scan_id": scan_id, "counts": counts, "new_findings": len(diff.new_findings)}, indent=2))
        return 0

    if args.command == "serve":
        host = args.host or cfg.server.host
        port = args.port or cfg.server.port
        app = create_app(cfg, db)
        if cfg.hub_mode.role == "hub" and cfg.hub_mode.ingest_host:
            ingest_app = create_ingest_app(cfg, db)

            async def _serve_both() -> None:
                ui_srv = uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="info"))
                ing_kwargs = {
                    "host": cfg.hub_mode.ingest_host,
                    "port": cfg.hub_mode.ingest_port,
                    "log_level": "info",
                }
                if cfg.hub_mode.ingest_tls_cert and cfg.hub_mode.ingest_tls_key:
                    ing_kwargs["ssl_certfile"] = cfg.hub_mode.ingest_tls_cert
                    ing_kwargs["ssl_keyfile"] = cfg.hub_mode.ingest_tls_key
                ing_srv = uvicorn.Server(uvicorn.Config(ingest_app, **ing_kwargs))
                await asyncio.gather(ui_srv.serve(), ing_srv.serve())

            asyncio.run(_serve_both())
        else:
            uvicorn.run(app, host=host, port=port, log_level="info")
        return 0

    if args.command == "report":
        exp = ReportExporter(db)
        if args.format == "json":
            data, default_name = exp.render_json(args.scan_id)
            raw_bytes = data.encode("utf-8")
        elif args.format == "csv":
            data, default_name = exp.render_csv(args.scan_id)
            raw_bytes = data.encode("utf-8")
        elif args.format == "pdf":
            raw_bytes, default_name = exp.render_pdf(args.scan_id)
        else:
            data, default_name = exp.render_html(args.scan_id)
            raw_bytes = data.encode("utf-8")

        out_path = Path(args.output or default_name)
        out_path.write_bytes(raw_bytes)
        print(f"Laporan disimpan ke {out_path}")
        return 0

    if args.command == "report-weekly":
        if not cfg.reports.weekly_email_enabled:
            print("Laporan mingguan email tidak aktif di konfigurasi.")
            return 0
        ok, err = asyncio.run(ReportExporter(db).send_weekly_email(cfg))
        if not ok:
            print(f"Gagal mengirim laporan mingguan: {err}", file=sys.stderr)
            return 1
        print("Laporan mingguan terkirim.")
        return 0

    if args.command == "flush-alerts":
        res = asyncio.run(AlertEvaluator(cfg, db).flush_due_queue())
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "status":
        with db.connect() as conn:
            repo = PatchmonRepository(conn)
            scan = repo.get_latest_completed_scan()
            if not scan:
                print("Belum ada scan selesai.")
                return 0
            host = repo.get_host_snapshot(int(scan["id"]))
        print(json.dumps({"scan": scan, "host": host}, indent=2))
        return 0

    if args.command == "hub-register-agent":
        raw_token = generate_token(32)
        with db.connect() as conn:
            PatchmonRepository(conn).register_hub_agent(
                agent_id=args.agent_id,
                display_name=args.display_name or args.agent_id,
                token_hash=sha256_hex(raw_token),
                environment=args.env,
            )
        print(
            json.dumps(
                {
                    "agent_id": args.agent_id,
                    "display_name": args.display_name or args.agent_id,
                    "environment": args.env,
                    "token": raw_token,
                },
                indent=2,
            )
        )
        return 0

    if args.command == "hub-create-enrollment":
        raw_token = generate_token(32)
        with db.connect() as conn:
            PatchmonRepository(conn).create_hub_enrollment(
                token_hash=sha256_hex(raw_token),
                environment=args.env,
                display_name=args.display_name,
            )
        print(
            json.dumps(
                {
                    "display_name": args.display_name,
                    "environment": args.env,
                    "token": raw_token,
                },
                indent=2,
            )
        )
        return 0

    if args.command == "hub-list-agents":
        with db.connect() as conn:
            agents = PatchmonRepository(conn).list_hub_fleet_overview()
        print(json.dumps({"agents": agents}, indent=2))
        return 0

    if args.command == "hub-push":
        scan_id = args.scan_id
        if scan_id is None:
            with db.connect() as conn:
                latest = PatchmonRepository(conn).get_latest_completed_scan()
            if not latest:
                print("Belum ada scan selesai untuk dikirim.", file=sys.stderr)
                return 1
            scan_id = int(latest["id"])
        ok, err = asyncio.run(push_snapshot_to_hub(cfg, db, scan_id))
        if not ok:
            print(f"Gagal mengirim ke Hub: {err}", file=sys.stderr)
            return 1
        print(f"Snapshot scan #{scan_id} berhasil dikirim ke Hub.")
        return 0

    if args.command == "agent-loop":
        interval_hours = max(1, args.interval_hours or int(os.environ.get("PATCHMON_SCAN_INTERVAL_HOURS", "24") or "24"))
        poll_secs = max(15, int(args.poll_seconds or 60))
        interval_secs = interval_hours * 3600
        auto_up = os.environ.get("PATCHMON_AUTO_UPGRADE", "").lower() in {"1", "true", "yes"}

        def _try_agent_scan() -> None:
            try:
                sid, counts, _ = run_scan_sync(config=cfg, db=db, trigger_type="scheduled")
                print(json.dumps({"scan_id": sid, "counts": counts}), flush=True)
            except Exception as exc:
                print(f"[WARN] Scan agent gagal: {exc}", file=sys.stderr, flush=True)

        _try_agent_scan()
        next_scan_at = time.monotonic() + interval_secs
        while True:
            time.sleep(poll_secs)
            ok_hb, hb_data = asyncio.run(send_hub_heartbeat(cfg, agent_version=__version__))
            action = str(hb_data.get("pending_action") or "").strip().lower() if ok_hb else ""
            target_ver = str(hb_data.get("target_version") or "").strip() if ok_hb else ""
            if action == "upgrade" or (auto_up and target_ver and target_ver != __version__):
                print(
                    f"[INFO] Hub berada pada v{target_ver or __version__} (agent v{__version__}). "
                    "Upgrade container Docker via Watchtower (--label-enable) atau re-pull image terbaru.",
                    flush=True,
                )
            if action == "scan" or time.monotonic() >= next_scan_at:
                _try_agent_scan()
                next_scan_at = time.monotonic() + interval_secs

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
