"""HTML page routes (interface only; all data flows through the API/socket)."""

from __future__ import annotations

from flask import Blueprint, render_template

from config.constants import __version__
from protocols.http.helpers import get_context

pages_bp = Blueprint("pages", __name__)


def _page_context() -> dict:
    context = get_context()
    settings = context.settings
    return {
        "app_name": settings.app_name,
        "app_version": __version__,
        "max_file_size_mb": settings.max_file_size_mb,
        "max_message_length": settings.max_message_length,
        "max_username_length": settings.max_username_length,
        "max_recipients": settings.max_recipients_per_message,
        "session_ttl_seconds": settings.session_ttl_seconds,
        "file_retention_seconds": settings.file_retention_seconds,
        "environment": settings.environment,
    }


@pages_bp.get("/")
def login_page():
    return render_template("login.html", **_page_context())


@pages_bp.get("/messenger")
def messenger_page():
    return render_template("messenger.html", **_page_context())


@pages_bp.get("/metrics")
def metrics_page():
    return render_template("metrics.html", **_page_context())
