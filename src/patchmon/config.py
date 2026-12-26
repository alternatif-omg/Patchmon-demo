"""Configuration loader and validator for patchmon."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, Field, field_validator


class ServerConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8080
    session_ttl_hours: int = 12
    login_rate_limit_per_min: int = 5

    @field_validator("host")
    @classmethod
    def validate_loopback_host(cls, value: str) -> str:
        allow_non_loopback = os.environ.get("PATCHMON_ALLOW_NON_LOOPBACK", "").lower() in {"1", "true", "yes"}
        if allow_non_loopback:
            return value
        if value in {"localhost", "127.0.0.1", "::1"}:
            return value
        try:
            addr = ipaddress.ip_address(value)
            if addr.is_loopback:
                return value
        except ValueError:
            pass
        raise ValueError(
            f"server.host must be a loopback address (e.g., 127.0.0.1 or ::1) for private SSH-tunnel access, got '{value}'."
        )


class DatabaseConfig(BaseModel):
    path: str = "/var/lib/patchmon/patchmon.db"
    retention_days: int = 180


class ScannerConfig(BaseModel):
    schedule_enabled: bool = True
    schedule_frequency: str = "daily"  # daily | every_6h | every_12h | weekly
    schedule_cron_hint: str = "08:00"
    schedule_days: list[str] = Field(default_factory=lambda: ["Sen", "Rab", "Jum"])
    host_root: str = ""
    enable_os_packages: bool = True
    enable_kernel_reboot: bool = True
    enable_runtimes: bool = True
    enable_docker: bool = True
    project_scan_paths: list[str] = Field(default_factory=lambda: ["/srv", "/var/www", "/opt/apps"])
    max_scan_depth: int = 3
    exclude_dirs: list[str] = Field(default_factory=lambda: ["node_modules", ".git", "__pycache__", "vendor"])


class FeedSourcesConfig(BaseModel):
    debian_tracker_url: str = "https://security-tracker.debian.org/tracker/data/json"
    ubuntu_oval_base_url: str = "https://security-metadata.canonical.com/oval"
    ubuntu_api_base_url: str = "https://ubuntu.com/security"
    redhat_csaf_base_url: str = "https://access.redhat.com/security/data/csaf/v2/vex"
    osv_api_base_url: str = "https://api.osv.dev/v1"
    nvd_api_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    cisa_kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    endoflife_api_base_url: str = "https://endoflife.date/api/v1"


class FeedsConfig(BaseModel):
    cache_dir: str = "/var/cache/patchmon"
    http_timeout_seconds: int = 30
    proxy_url: Optional[str] = None
    refresh_interval_hours: int = 6
    sources: FeedSourcesConfig = Field(default_factory=FeedSourcesConfig)
    enable_nvd_enrichment: bool = False
    enable_kev_enrichment: bool = True
    enable_epss_enrichment: bool = True


class QuietHoursConfig(BaseModel):
    enabled: bool = True
    start: str = "22:00"
    end: str = "07:00"
    bypass_for_critical: bool = True


class AlertScheduleConfig(BaseModel):
    timezone: str = "Asia/Jakarta"
    delivery_mode: str = "daily_window"  # digest_per_scan | daily_window | weekly_only
    daily_send_time: str = "08:00"
    weekdays_only: bool = False
    quiet_hours: QuietHoursConfig = Field(default_factory=QuietHoursConfig)


class AlertAntiSpamConfig(BaseModel):
    consolidate_single_digest: bool = True
    max_items_per_message: int = 5
    max_alerts_per_day_per_channel: int = 3
    ignore_manual_scan_alerts: bool = True
    reboot_remind_interval_days: int = 7
    eol_milestone_days: list[int] = Field(default_factory=lambda: [90, 30, 7, 0])
    muted_until: Optional[str] = None


class AlertRulesConfig(BaseModel):
    min_severity: str = "HIGH"
    min_cvss: float = 7.0
    alert_on_new_findings_only: bool = True
    alert_on_unpatched_high: bool = True
    alert_on_patch_newly_released: bool = True
    reboot_overdue_days: int = 7


class TelegramAlertConfig(BaseModel):
    enabled: bool = False
    chat_id: str = ""
    thread_id: str = ""
    html_template: str = ""


class EmailAlertConfig(BaseModel):
    enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    use_starttls: bool = True
    use_ssl: bool = False
    username: str = ""
    from_address: str = ""
    to_addresses: list[str] = Field(default_factory=list)
    html_template: str = ""


class AlertsConfig(BaseModel):
    enabled: bool = False
    schedule: AlertScheduleConfig = Field(default_factory=AlertScheduleConfig)
    anti_spam: AlertAntiSpamConfig = Field(default_factory=AlertAntiSpamConfig)
    rules: AlertRulesConfig = Field(default_factory=AlertRulesConfig)
    telegram: TelegramAlertConfig = Field(default_factory=TelegramAlertConfig)
    email: EmailAlertConfig = Field(default_factory=EmailAlertConfig)


class ReportsConfig(BaseModel):
    weekly_email_enabled: bool = False
    weekly_day: str = "Mon"
    weekly_time: str = "07:00"
    weekly_attachment_format: str = "pdf"


class HubModeConfig(BaseModel):
    enabled: bool = False
    role: str = "standalone"  # standalone | hub | agent
    hub_url: str = ""
    public_url: str = ""      # Saved reachable Hub URL shown in copy-paste agent commands
    agent_id: str = ""
    verify_tls: bool = True
    ingest_host: str = ""     # Private VPN/LAN IP for agent ingest listener (only when role == 'hub')
    ingest_port: int = 8443
    ingest_tls_cert: str = ""
    ingest_tls_key: str = ""
    stale_hours: int = 36
    send_raw_inventory: bool = False  # Set True when central Hub is >=0.5.2 (schema v3 matching)
    lb_groups: dict[str, list[str]] = Field(default_factory=dict)  # Explicit LB app -> server IDs


class SecretsConfig(BaseModel):
    session_secret: str = ""
    telegram_bot_token: str = ""
    smtp_password: str = ""
    nvd_api_key: str = ""
    hub_api_token: str = ""


class PatchmonConfig(BaseModel):
    version: int = 1
    config_path: Optional[str] = None
    server: ServerConfig = Field(default_factory=ServerConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    feeds: FeedsConfig = Field(default_factory=FeedsConfig)
    alerts: AlertsConfig = Field(default_factory=AlertsConfig)
    reports: ReportsConfig = Field(default_factory=ReportsConfig)
    hub_mode: HubModeConfig = Field(default_factory=HubModeConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)


def load_secrets_from_env() -> SecretsConfig:
    return SecretsConfig(
        session_secret=os.environ.get("PATCHMON_SESSION_SECRET", ""),
        telegram_bot_token=os.environ.get("PATCHMON_TELEGRAM_BOT_TOKEN", ""),
        smtp_password=os.environ.get("PATCHMON_SMTP_PASSWORD", ""),
        nvd_api_key=os.environ.get("PATCHMON_NVD_API_KEY", ""),
        hub_api_token=os.environ.get("PATCHMON_HUB_API_TOKEN", ""),
    )


def load_config(config_path: str | Path | None = None) -> PatchmonConfig:
    """Load YAML config and merge with environment secrets."""
    resolved_path: Path | None = None
    if config_path:
        resolved_path = Path(config_path)
    elif os.environ.get("PATCHMON_CONFIG"):
        resolved_path = Path(os.environ["PATCHMON_CONFIG"])
    else:
        for candidate in (Path("/etc/patchmon/config.yaml"), Path("config.yaml"), Path("config.example.yaml")):
            if candidate.exists():
                resolved_path = candidate
                break

    raw_data: dict[str, Any] = {}
    if resolved_path and resolved_path.exists():
        with resolved_path.open("r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh)
            if isinstance(loaded, dict):
                raw_data = loaded

    if os.environ.get("PATCHMON_DB_PATH"):
        raw_data.setdefault("database", {})["path"] = os.environ["PATCHMON_DB_PATH"]
    if os.environ.get("PATCHMON_CACHE_DIR"):
        raw_data.setdefault("feeds", {})["cache_dir"] = os.environ["PATCHMON_CACHE_DIR"]
    if os.environ.get("PATCHMON_HOST_ROOT"):
        raw_data.setdefault("scanner", {})["host_root"] = os.environ["PATCHMON_HOST_ROOT"]

    raw_data["config_path"] = str(resolved_path) if resolved_path else None
    raw_data["secrets"] = load_secrets_from_env().model_dump()
    return PatchmonConfig(**raw_data)


def save_runtime_config_yaml(config: PatchmonConfig, target_path: str | Path | None = None) -> Path | None:
    """Persist non-secret configuration fields back to config YAML if writable."""
    path_str = str(target_path or config.config_path or "")
    if not path_str:
        return None
    dest = Path(path_str)
    data = config.model_dump(exclude={"secrets", "config_path"})
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("w", encoding="utf-8") as fh:
        yaml.safe_dump(data, fh, sort_keys=False, allow_unicode=True)
    return dest


def hydrate_secrets_from_db(config: PatchmonConfig, db: Any) -> None:
    """Populate alert secrets saved from WebUI into runtime config (UI overrides empty/old env)."""
    from patchmon.db import PatchmonRepository

    with db.connect() as conn:
        repo = PatchmonRepository(conn)
        smtp_pw = str(repo.get_setting("secret_smtp_password", "") or "")
        tg_tok = str(repo.get_setting("secret_telegram_bot_token", "") or "")
    if smtp_pw:
        config.secrets.smtp_password = smtp_pw
    if tg_tok:
        config.secrets.telegram_bot_token = tg_tok
