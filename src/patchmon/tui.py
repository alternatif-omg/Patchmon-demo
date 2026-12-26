"""9router-style interactive CLI menu, Terminal UI, and automatic SSH tunnel manager."""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from typing import Any, Optional

from patchmon import __version__


CLIENT_CONFIG_PATH = Path.home() / ".patchmon" / "client.json"

if os.name == "nt":
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass


_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_CYAN = "\033[36m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_RED = "\033[31m"
_ORANGE = "\033[38;5;37m"
_BG_SEL = "\033[48;5;23m\033[97m"


def _supports_color() -> bool:
    return sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"{code}{text}{_RESET}" if _supports_color() else text


def _clear_screen() -> None:
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def is_port_free(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def pick_free_port(preferred: tuple[int, ...] = (8089, 18089, 28089)) -> int:
    for p in preferred:
        if is_port_free(p):
            return p
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def is_port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.5) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((host, port)) == 0


def load_client_config() -> dict[str, Any]:
    if CLIENT_CONFIG_PATH.exists():
        try:
            data = json.loads(CLIENT_CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def save_client_config(data: dict[str, Any]) -> None:
    CLIENT_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CLIENT_CONFIG_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _parse_docker_port_output(raw: str) -> Optional[int]:
    for line in raw.splitlines():
        line = line.strip()
        if ":" in line:
            tail = line.rsplit(":", 1)[-1].strip()
            if tail.isdigit():
                return int(tail)
    return None


def detect_local_hub_port() -> Optional[int]:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return None
    res = subprocess.run(
        [docker_bin, "port", "patchmon", "8080/tcp"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0:
        return _parse_docker_port_output(res.stdout)
    return None


def _run_remote_cmd(target: str, remote_cmd: str, timeout: int = 12) -> subprocess.CompletedProcess[str]:
    ssh_bin = shutil.which("ssh") or "ssh"
    return subprocess.run(
        [
            ssh_bin,
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=8",
            target,
            remote_cmd,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def detect_remote_hub_port(target: str) -> Optional[int]:
    try:
        res = _run_remote_cmd(target, "docker port patchmon 8080/tcp 2>/dev/null || true")
        if res.returncode == 0:
            port = _parse_docker_port_output(res.stdout)
            if port:
                return port
    except Exception:
        pass
    return None


def _read_key() -> str:
    """Read a single keypress ('UP', 'DOWN', 'ENTER', 'ESC', or char)."""
    if os.name == "nt":
        import msvcrt

        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):
            ext = msvcrt.getwch()
            return {"H": "UP", "P": "DOWN", "K": "LEFT", "M": "RIGHT"}.get(ext, "")
        if ch in ("\r", "\n"):
            return "ENTER"
        if ch == "\x1b":
            return "ESC"
        if ch == "\x03":
            raise KeyboardInterrupt
        return ch

    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
        if ch == "\x1b":
            nxt = sys.stdin.read(1)
            if nxt == "[":
                code = sys.stdin.read(1)
                return {"A": "UP", "B": "DOWN", "C": "RIGHT", "D": "LEFT"}.get(code, "ESC")
            return "ESC"
        if ch in ("\r", "\n"):
            return "ENTER"
        if ch == "\x03":
            raise KeyboardInterrupt
        return ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def select_menu(
    title_lines: list[str],
    options: list[tuple[str, str]],
    default_idx: int = 0,
) -> Optional[str]:
    """Render an interactive 9router-style arrow-key menu and return chosen key."""
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("\n".join(title_lines))
        for i, (_, label) in enumerate(options, start=1):
            print(f"  {i}. {label}")
        try:
            raw = input("Pilih nomor: ").strip()
        except EOFError:
            return None
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1][0]
        return None

    idx = max(0, min(default_idx, len(options) - 1))
    while True:
        _clear_screen()
        for line in title_lines:
            print(line)
        print()
        for i, (_, label) in enumerate(options):
            if i == idx:
                print(_c(_BG_SEL, f" > {label} "))
            else:
                print(f"   {label}")
        print()
        print(_c(_DIM, "  Gunakan panah Atas/Bawah + Enter (atau ketik angka 1-" + str(len(options)) + ")"))

        key = _read_key()
        if key == "UP":
            idx = (idx - 1) % len(options)
        elif key == "DOWN":
            idx = (idx + 1) % len(options)
        elif key == "ENTER":
            return options[idx][0]
        elif key in ("ESC", "q", "Q"):
            return options[-1][0]
        elif key.isdigit() and 1 <= int(key) <= len(options):
            return options[int(key) - 1][0]


class TunnelSession:
    """Manages an optional SSH local port-forward tunnel to a remote Hub."""

    def __init__(self, target: str, remote_port: int, local_port: int) -> None:
        self.target = target
        self.remote_port = remote_port
        self.local_port = local_port
        self.proc: Optional[subprocess.Popen[bytes]] = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.local_port}"

    def is_running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None and is_port_open(self.local_port)

    def ensure_started(self, detached: bool = False) -> tuple[bool, str]:
        if is_port_open(self.local_port) and self.is_running():
            return True, self.url

        if not is_port_free(self.local_port):
            self.local_port = pick_free_port()

        ssh_bin = shutil.which("ssh") or "ssh"
        args = [
            ssh_bin,
            "-N",
            "-o",
            "BatchMode=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ServerAliveInterval=30",
            "-L",
            f"{self.local_port}:127.0.0.1:{self.remote_port}",
            self.target,
        ]
        kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.PIPE,
        }
        if detached:
            if os.name == "nt":
                kwargs["creationflags"] = (
                    getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
                    | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
                )
            else:
                kwargs["start_new_session"] = True

        proc = subprocess.Popen(args, **kwargs)
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err = (proc.stderr.read() if proc.stderr else b"").decode("utf-8", errors="replace").strip()
                return False, err or f"SSH tunnel keluar dengan kode {proc.returncode}"
            if is_port_open(self.local_port):
                if detached:
                    # Drop handle so child survives parent exit
                    self.proc = None
                else:
                    self.proc = proc
                return True, self.url
            time.sleep(0.2)

        proc.terminate()
        return False, "Timeout menunggu SSH tunnel siap."

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except Exception:
                self.proc.kill()
        self.proc = None


def _fetch_fleet_via_exec(target: Optional[str]) -> tuple[list[dict[str, Any]], Optional[str]]:
    """Fetch registered servers & Hub overview via local/remote docker exec patchmon."""
    cmd = "docker exec patchmon patchmon hub-list-agents --config /etc/patchmon/config.yaml 2>&1"
    try:
        if target:
            res = _run_remote_cmd(target, cmd, timeout=15)
        else:
            res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, timeout=15, check=False)
        if res.returncode != 0:
            return [], (res.stderr or res.stdout or "Gagal mengambil data Hub.").strip()
        data = json.loads(res.stdout)
        return list(data.get("agents") or []), None
    except Exception as exc:
        return [], str(exc)


def _fetch_topology_via_exec(target: Optional[str]) -> Optional[dict[str, Any]]:
    code = (
        "import json\n"
        "from patchmon.config import load_config\n"
        "from patchmon.db import DatabaseManager, PatchmonRepository\n"
        "cfg = load_config('/etc/patchmon/config.yaml')\n"
        "db = DatabaseManager(cfg.database.path)\n"
        "with db.connect() as c:\n"
        "    r = PatchmonRepository(c)\n"
        "    s = r.get_latest_completed_scan()\n"
        "    print(json.dumps(r.get_scan_topology(int(s['id'])) if s else None))\n"
    )
    b64 = base64.b64encode(code.encode("utf-8")).decode("ascii")
    remote = f"docker exec patchmon python3 -c 'import base64; exec(base64.b64decode(\"{b64}\"))'"
    try:
        if target:
            res = _run_remote_cmd(target, remote, timeout=15)
        else:
            res = subprocess.run(["sh", "-c", remote], capture_output=True, text=True, timeout=15, check=False)
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout)
    except Exception:
        pass
    return None


def _fetch_server_findings_via_exec(target: Optional[str], limit: int = 12) -> list[dict[str, Any]]:
    code = (
        "import json\n"
        "from patchmon.config import load_config\n"
        "from patchmon.db import DatabaseManager, PatchmonRepository\n"
        "cfg = load_config('/etc/patchmon/config.yaml')\n"
        "db = DatabaseManager(cfg.database.path)\n"
        "with db.connect() as c:\n"
        "    r = PatchmonRepository(c)\n"
        f"    print(json.dumps(r.search_hub_findings(limit={int(limit)})))\n"
    )
    b64 = base64.b64encode(code.encode("utf-8")).decode("ascii")
    remote = f"docker exec patchmon python3 -c 'import base64; exec(base64.b64decode(\"{b64}\"))'"
    try:
        if target:
            res = _run_remote_cmd(target, remote, timeout=15)
        else:
            res = subprocess.run(["sh", "-c", remote], capture_output=True, text=True, timeout=15, check=False)
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout)
    except Exception:
        pass
    return []


def _trigger_hub_scan_via_exec(target: Optional[str]) -> tuple[bool, str]:
    cmd = "docker exec patchmon patchmon scan --trigger manual --config /etc/patchmon/config.yaml"
    try:
        if target:
            res = _run_remote_cmd(target, cmd, timeout=180)
        else:
            res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, timeout=180, check=False)
        if res.returncode == 0:
            return True, res.stdout.strip()
        return False, (res.stderr or res.stdout).strip()
    except Exception as exc:
        return False, str(exc)


def _create_enrollment_via_exec(target: Optional[str], label: str, env: str) -> tuple[Optional[dict[str, Any]], str]:
    cmd = (
        "docker exec patchmon patchmon hub-create-enrollment --config /etc/patchmon/config.yaml "
        f"--env {json.dumps(env)} "
        + (f"--display-name {json.dumps(label)}" if label else "")
    )
    try:
        if target:
            res = _run_remote_cmd(target, cmd, timeout=15)
        else:
            res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, timeout=15, check=False)
        if res.returncode == 0:
            return json.loads(res.stdout), ""
        return None, (res.stderr or res.stdout).strip()
    except Exception as exc:
        return None, str(exc)


def _run_terminal_ui(
    target: Optional[str],
    remote_port: int,
    tunnel: Optional[TunnelSession],
    open_web_fn: Any,
) -> None:
    while True:
        _clear_screen()
        bar = _c(_ORANGE, "=" * 72)
        print(bar)
        mode_lbl = f"Hub: {target} (:{remote_port})" if target else f"Hub Lokal (127.0.0.1:{remote_port})"
        print(_c(_BOLD + _ORANGE, f"  patchmon Terminal UI (v{__version__})"))
        print(_c(_DIM, f"  {mode_lbl}"))
        print(bar)

        agents, err = _fetch_fleet_via_exec(target)
        if err:
            print(_c(_RED, f"\n  [!] Gagal terhubung ke container Hub: {err}\n"))
        elif not agents:
            print(_c(_YELLOW, "\n  Belum ada data scan. Tekan [S] untuk scan server utama sekarang.\n"))
        else:
            print(
                f"\n  {'SERVER':<28} {'OS':<16} {'CRIT/HIGH':<10} {'UNPATCH':<8} {'UPG':<5} {'REBOOT':<8} {'STATUS'}"
            )
            print("  " + "-" * 86)
            for a in agents:
                name = str(a.get("display_name") or a.get("agent_id") or "-")[:27]
                os_s = f"{a.get('os_name') or '-'} {a.get('os_version') or ''}".strip()[:15]
                if a.get("snapshot_id"):
                    ch = f"{a.get('cnt_critical', 0)}/{a.get('cnt_high', 0)}"
                    unp = str(a.get("cnt_unpatched", 0))
                    upg = str(a.get("upgradable_packages", 0))
                    reb = f"Ya({a.get('reboot_days_pending', 0)}h)" if a.get("reboot_required") else "Tidak"
                    st = "Online"
                else:
                    ch, unp, upg, reb, st = "-", "-", "-", "-", "Menunggu"
                print(f"  {name:<28} {os_s:<16} {ch:<10} {unp:<8} {upg:<5} {reb:<8} {st}")

            topo = _fetch_topology_via_exec(target)
            if topo and topo.get("apps"):
                print(_c(_BOLD, "\n  Aplikasi, Project & Domain Terdeteksi:"))
                for app in topo["apps"][:10]:
                    doms = f" [{', '.join(app['domains'])}]" if app.get("domains") else ""
                    cnt = app.get("counts") or {}
                    status_str = f"{cnt.get('unpatched', 0)} unpatched, {cnt.get('patched_avail', 0)} perlu patch"
                    print(
                        f"   * {app['name']} ({app.get('status', '')} / {app.get('environment', '')}){doms}"
                        f" -> {len(app.get('components') or [])} komponen | {status_str}"
                    )

            findings = _fetch_server_findings_via_exec(target, limit=8)
            if findings:
                print(_c(_BOLD, "\n  Temuan CVE Prioritas Teratas:"))
                for f in findings:
                    app_tag = f"[{f.get('app_name')}] " if f.get("app_name") else ""
                    fix = f"fix: {f.get('fixed_version')}" if f.get("fixed_version") else "belum ada patch"
                    print(
                        f"   - [{f.get('severity')}] {f.get('vuln_id')} | "
                        f"{app_tag}{f.get('agent_display_name')} | {f.get('package_name')} ({fix})"
                    )

        print("\n" + bar)
        print("  [R] Refresh   [S] Scan Server Utama   [T] Tambah Server Lain   [W] Web UI   [B] Kembali")
        try:
            choice = input("  Pilihan: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return

        if choice in ("b", "k", "q", ""):
            return
        if choice == "r":
            continue
        if choice == "s":
            print(_c(_CYAN, "\n  Menjalankan scan inventaris & CVE pada server utama (tunggu ~15-45 detik)..."))
            ok, out = _trigger_hub_scan_via_exec(target)
            if ok:
                print(_c(_GREEN, "  Scan selesai!\n") + out)
            else:
                print(_c(_RED, f"  Scan gagal: {out}"))
            input("\n  Tekan Enter untuk lanjut...")
        elif choice == "t":
            label = input("  Label opsional (Enter untuk auto-detect hostname): ").strip()
            env = input("  Environment [production]: ").strip() or "production"
            res_data, enr_err = _create_enrollment_via_exec(target, label, env)
            if enr_err or not res_data:
                print(_c(_RED, f"  Gagal membuat token: {enr_err}"))
            else:
                host_ip = target.split("@")[-1] if target else "<IP_HUB>"
                tok = res_data["token"]
                print(_c(_GREEN, "\n  Token siap! Jalankan salah satu perintah ini di server target:\n"))
                print(f"    patchmon join https://{host_ip}:8443 {tok}\n")
                print(
                    "    docker run -d --name patchmon-agent --restart unless-stopped "
                    "-v /:/host:ro -v patchmon_agent_data:/data "
                    f"-e HUB=https://{host_ip}:8443 -e TOKEN={tok} "
                    f"ghcr.io/alternatif-omg/patchmon-demo:{__version__}"
                )
            input("\n  Tekan Enter untuk lanjut...")
        elif choice == "w":
            open_web_fn()


def _prompt_target_setup(existing_target: str = "") -> tuple[Optional[str], int]:
    print(_c(_ORANGE, "\n=== Setup Koneksi patchmon ==="))
    print("Masukkan alamat SSH Server Hub Anda (contoh: ubuntu@203.0.113.10)")
    print("Atau kosongkan & Enter jika Server Hub berada di mesin ini sendiri.\n")
    default_hint = f" [{existing_target}]" if existing_target else ""
    raw = input(f"Target SSH Server Hub{default_hint}: ").strip()
    if not raw and existing_target:
        raw = existing_target
    if not raw or raw.lower() in ("local", "localhost"):
        port = detect_local_hub_port() or 8080
        save_client_config({"mode": "local", "target": "", "remote_port": port, "local_port": port})
        return None, port

    print(_c(_CYAN, f"Mendeteksi port dashboard patchmon di {raw}..."))
    rport = detect_remote_hub_port(raw)
    if not rport:
        port_in = input("Port dashboard di VPS tidak terdeteksi otomatis. Masukkan port [28080]: ").strip()
        rport = int(port_in) if port_in.isdigit() else 28080
    lport = pick_free_port()
    save_client_config({"mode": "remote", "target": raw, "remote_port": rport, "local_port": lport})
    return raw, rport


def run_interactive_ui(target_arg: Optional[str] = None) -> int:
    """Launch 9router-style interactive launcher (Web UI auto-tunnel + Terminal UI)."""
    cfg = load_client_config()
    target: Optional[str] = None
    remote_port = 8080

    if target_arg:
        if target_arg.lower() in ("local", "localhost"):
            target = None
            remote_port = detect_local_hub_port() or 8080
        else:
            target = target_arg
            remote_port = detect_remote_hub_port(target) or int(cfg.get("remote_port") or 28080)
            save_client_config(
                {
                    "mode": "remote",
                    "target": target,
                    "remote_port": remote_port,
                    "local_port": int(cfg.get("local_port") or pick_free_port()),
                }
            )
    else:
        local_port = detect_local_hub_port()
        if cfg.get("mode") == "remote" and cfg.get("target"):
            target = str(cfg["target"])
            remote_port = detect_remote_hub_port(target) or int(cfg.get("remote_port") or 28080)
        elif local_port:
            target = None
            remote_port = local_port
        else:
            target, remote_port = _prompt_target_setup()

    local_port = remote_port if target is None else int(cfg.get("local_port") or pick_free_port())
    if target is not None and not is_port_free(local_port) and not is_port_open(local_port):
        local_port = pick_free_port()

    tunnel = TunnelSession(target, remote_port, local_port) if target else None

    def _open_web_ui() -> None:
        if tunnel:
            print(_c(_CYAN, f"\n  Membuka SSH tunnel otomatis ke {target} (127.0.0.1:{tunnel.local_port} -> :{remote_port})..."))
            ok, info = tunnel.ensure_started(detached=False)
            if not ok:
                print(_c(_RED, f"  [!] Gagal membuka SSH tunnel: {info}"))
                input("  Tekan Enter untuk kembali ke menu...")
                return
            url = info
        else:
            url = f"http://127.0.0.1:{remote_port}"

        print(_c(_GREEN, f"  Dashboard aktif di: {url}"))
        try:
            webbrowser.open(url)
        except Exception:
            pass
        print(_c(_DIM, "  Browser telah dibuka. Biarkan terminal ini terbuka selama memakai dashboard."))
        input("  Tekan Enter untuk kembali ke menu (tunnel tetap aktif sampai Anda pilih Exit)...")

    try:
        while True:
            display_url = tunnel.url if tunnel else f"http://127.0.0.1:{remote_port}"
            target_desc = f"{target} (:{remote_port})" if target else f"Lokal 127.0.0.1:{remote_port}"
            top_border = _c(_CYAN, "+----------------------------------------------+")
            title = [
                top_border,
                _c(_CYAN, "| ") + _c(_BOLD + _GREEN, f"patchmon v{__version__}") + _c(_DIM, " · Dashboard Keamanan Privat"),
                _c(_CYAN, "| ") + f"URL    : {_c(_GREEN, display_url)}",
                _c(_CYAN, "| ") + f"Target : {_c(_DIM, target_desc)}",
                top_border,
            ]
            opts = [
                ("web", "Buka Web UI (Browser)"),
            ]
            if tunnel:
                opts.append(("bg", "Hide / Background (Tunnel tetap aktif)"))
            opts.append(("exit", "Keluar"))
            choice = select_menu(title, opts)
            if choice is None or choice == "exit":
                if tunnel:
                    tunnel.stop()
                print(_c(_DIM, "\nSelesai."))
                return 0
            if choice == "web":
                _open_web_ui()
            elif choice == "bg" and tunnel:
                tunnel.stop()
                ok, info = tunnel.ensure_started(detached=True)
                if ok:
                    print(_c(_GREEN, f"\n  Tunnel berjalan di background: {info}"))
                    try:
                        webbrowser.open(info)
                    except Exception:
                        pass
                else:
                    print(_c(_RED, f"\n  Gagal menjalankan tunnel background: {info}"))
                return 0
    except KeyboardInterrupt:
        if tunnel:
            tunnel.stop()
        return 0
