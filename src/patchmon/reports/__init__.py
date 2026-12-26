"""Report generation (HTML, PDF, CSV, JSON) and optional weekly email."""

from patchmon.reports.exporter import ReportExporter, build_agent_snapshot

__all__ = ["ReportExporter", "build_agent_snapshot"]
