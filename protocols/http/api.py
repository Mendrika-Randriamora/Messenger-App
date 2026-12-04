"""HTTP JSON API.

The browser never sees the raw session token (HttpOnly cookie).  SDK clients
using ``X-PM-Client: sdk`` receive it explicitly so they can authenticate the
Socket.IO handshake.
"""

from __future__ import annotations

import logging
import os
import time
from urllib.parse import quote

from flask import Blueprint, Response, current_app, jsonify, request, stream_with_context

from config.constants import (
    CLIENT_HEADER,
    SESSION_COOKIE_NAME,
    FileValidationError,
    NotFoundError,
    RateLimitError,
    ValidationError,
)
from models.user import NetworkCapability, normalize_username
from models.transfer import TransferState
from protocols.http.helpers import (
    content_disposition,
    current_session,
    get_context,
    optional_session,
    request_ip,
    require_session,
)

logger = logging.getLogger(__name__)

api_bp = Blueprint("api", __name__, url_prefix="/api")

_ALLOWED_CLIENT_HEADERS = {"web", "sdk"}


# ---------------------------------------------------------------------------
# Cross-site request protections
# ---------------------------------------------------------------------------
@api_bp.before_request
def _protect_unsafe_requests():
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None
    context = get_context()
    origin = request.headers.get("Origin")
    if origin and not context.origin_policy.is_allowed(origin, request.host):
        return jsonify({"error": {"code": "origin_not_allowed", "message": "Origine non autorisée."}}), 403
    marker = request.headers.get(CLIENT_HEADER, "")
    if marker not in _ALLOWED_CLIENT_HEADERS:
        # A cross-site HTML form cannot set this custom header without a CORS
        # preflight, which the server never approves.
        return (
            jsonify(
                {
                    "error": {
                        "code": "missing_client_header",
                        "message": "En-tête client manquant.",
                    }
                }
            ),
            403,
        )
    return None


@api_bp.after_request
def _no_store(response):
    if request.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


# ---------------------------------------------------------------------------
# Health & server information
# ---------------------------------------------------------------------------
@api_bp.get("/healthz")
def health():
    context = get_context()
    return jsonify(
        {
            "status": "ok",
            "version": context.server_info()["version"],
            "uptime_seconds": int(time.time() - context.started_at.timestamp()),
        }
    )


@api_bp.get("/server/info")
def server_info():
    context = get_context()
    return jsonify(context.server_info())


@api_bp.get("/protocols")
def protocols():
    context = get_context()
    return jsonify(
        {
            "protocols": context.protocols.describe(),
            "capabilities": context.protocols.server_capabilities(),
            "discovery": context.protocols.select_discovery().model_dump(mode="json"),
            "web": context.protocols.select_web().model_dump(mode="json"),
            "messaging": context.protocols.select_messaging().model_dump(mode="json"),
        }
    )


# ---------------------------------------------------------------------------
# Session lifecycle
# ---------------------------------------------------------------------------
@api_bp.post("/session")
def create_session():
    context = get_context()
    ip = request_ip()
    if not context.login_limiter.allow(
        f"login:{ip}",
        limit=context.settings.rate_limit_logins_per_minute,
        window_seconds=60.0,
    ):
        raise RateLimitError("Trop de tentatives de connexion. Réessayez dans une minute.")

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}
    try:
        username = normalize_username(str(payload.get("username", "")))
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc

    max_len = context.settings.max_username_length
    if len(username) > max_len:
        raise ValidationError(f"Le pseudonyme ne peut pas dépasser {max_len} caractères.")

    capabilities: list[NetworkCapability] = []
    raw_caps = payload.get("capabilities")
    if isinstance(raw_caps, list):
        capabilities = context.user_capabilities([str(item) for item in raw_caps][:10])

    local_ip = str(payload.get("local_ip") or "").strip() or None
    if local_ip and len(local_ip) > 64:
        local_ip = None
    tcp_endpoint = str(payload.get("tcp_endpoint") or "").strip() or None
    if tcp_endpoint and not _valid_endpoint(tcp_endpoint):
        tcp_endpoint = None

    identity_token = payload.get("identity_token")
    if identity_token is not None and not isinstance(identity_token, str):
        raise ValidationError("Jeton d'identité invalide.")

    creation = context.sessions.create_session(
        username=username,
        ip_address=ip,
        local_ip=local_ip,
        capabilities=capabilities,
        identity_token=identity_token,
        tcp_endpoint=tcp_endpoint,
    )
    record = creation.record
    identity = context.sessions.get_identity(record.identity_id)
    plan = context.transfers.plan(capabilities, direct_endpoint=tcp_endpoint)

    body = {
        "user": {
            "id": record.identity_id,
            "session_id": record.session_id,
            "username": record.username,
            "display_name": username,
            "ip_address": record.ip_address,
            "local_ip": record.local_ip,
            "capabilities": [cap.value for cap in record.capabilities],
            "connected_at": record.created_at.isoformat(),
        },
        "identity_token": creation.identity_token,
        "identity_created": creation.identity_created,
        "identity_reset": creation.identity_reset,
        "server": context.server_info(),
        "protocol_plan": plan.model_dump(mode="json"),
        "pending_count": context.pending.user_stats(record.identity_id)["messages"],
    }
    if identity is not None:
        body["user"]["has_pending"] = context.pending.has_messages(identity.id)

    response = jsonify(body)
    if request.headers.get(CLIENT_HEADER) == "sdk":
        body["session_token"] = creation.token
        response = jsonify(body)
    response.set_cookie(
        SESSION_COOKIE_NAME,
        creation.token,
        max_age=context.settings.session_ttl_seconds,
        httponly=True,
        samesite="Strict",
        secure=context.settings.cookie_secure,
        path="/",
    )
    return response, 201


@api_bp.get("/session/current")
def session_current():
    record = optional_session()
    context = get_context()
    if record is None:
        return jsonify({"authenticated": False, "server": context.server_info()})
    user = context.users.get(record.identity_id)
    return jsonify(
        {
            "authenticated": True,
            "user": (
                user.to_public().model_dump(mode="json")
                if user
                else {
                    "id": record.identity_id,
                    "session_id": record.session_id,
                    "username": record.username,
                    "display_name": record.username,
                    "ip_address": record.ip_address,
                    "local_ip": record.local_ip,
                    "capabilities": [cap.value for cap in record.capabilities],
                }
            ),
            "online": user is not None,
            "server": context.server_info(),
            "users": [u.model_dump(mode="json") for u in context.users.public_users()],
            "pending_count": context.pending.user_stats(record.identity_id)["messages"],
            "protocol_plan": context.transfers.plan(
                record.capabilities, direct_endpoint=record.tcp_endpoint
            ).model_dump(mode="json"),
        }
    )


@api_bp.delete("/session")
def logout():
    record = require_session()
    context = get_context()
    socket_id = context.connections.socket_for(record.identity_id)
    if socket_id:
        context.connections.disconnect_socket(socket_id, "logout")
    context.sessions.revoke(record.session_id)
    response = jsonify({"ok": True})
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return response


# ---------------------------------------------------------------------------
# Users & plans
# ---------------------------------------------------------------------------
@api_bp.get("/users")
def list_users():
    require_session()
    context = get_context()
    return jsonify({"users": [u.model_dump(mode="json") for u in context.users.public_users()]})


@api_bp.get("/transfers/plan")
def transfer_plan():
    record = require_session()
    context = get_context()
    plan = context.transfers.plan(record.capabilities, direct_endpoint=record.tcp_endpoint)
    return jsonify(plan.model_dump(mode="json"))


# ---------------------------------------------------------------------------
# File upload / download
# ---------------------------------------------------------------------------
@api_bp.post("/files/upload")
def upload_file():
    record = require_session()
    context = get_context()
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        raise ValidationError("Aucun fichier reçu.")

    size = _stream_size(upload.stream)
    if size <= 0:
        raise FileValidationError("Le fichier est vide.")
    if size > context.settings.max_file_size_bytes:
        raise FileValidationError(
            f"Fichier trop volumineux (maximum {context.settings.max_file_size_mb} Mo)."
        )

    transfer = context.transfers.begin(
        user_id=record.identity_id,
        filename=upload.filename,
        size=size,
    )
    try:
        stored = context.files.save_upload(
            upload.stream,
            upload.filename,
            record.identity_id,
            declared_mime=upload.mimetype,
        )
        context.transfers.progress(transfer.transfer_id, stored.size)
        context.transfers.finish(transfer.transfer_id)
    except Exception as exc:
        context.transfers.finish(transfer.transfer_id, state=TransferState.FAILED, error=str(exc))
        raise

    plan = context.transfers.plan(record.capabilities, direct_endpoint=record.tcp_endpoint)
    return (
        jsonify(
            {
                "attachment": {
                    "attachment_id": stored.attachment_id,
                    "filename": stored.filename,
                    "size": stored.size,
                    "mime_type": stored.mime_type,
                    "kind": stored.kind.value,
                    "sha256": stored.sha256,
                    "expires_at": stored.expires_at.isoformat(),
                },
                "transfer_plan": plan.model_dump(mode="json"),
            }
        ),
        201,
    )


@api_bp.get("/files/<attachment_id>/download")
def download_file(attachment_id: str):
    record = require_session()
    context = get_context()
    token = request.args.get("token", "")
    if not token:
        raise NotFoundError("Lien de téléchargement invalide.")
    stored = context.files.authorize_download(attachment_id, record.identity_id, token)
    inline_requested = request.args.get("inline") in {"1", "true", "yes"}
    inline = inline_requested and _is_inline_safe(stored.mime_type, stored.kind.value)
    path = stored.path
    try:
        total = os.path.getsize(path)
    except OSError as exc:
        raise NotFoundError("Fichier introuvable.") from exc

    context.files.begin_download(stored)
    chunk_size = 64 * 1024

    def generate():
        completed = False
        try:
            with open(path, "rb") as handle:
                while True:
                    chunk = handle.read(chunk_size)
                    if not chunk:
                        completed = True
                        break
                    yield chunk
        except (BrokenPipeError, ConnectionResetError):
            logger.info("Download interrupted for %s", attachment_id)
        finally:
            context.files.end_download(stored, record.identity_id, completed=completed)

    headers = {
        "Content-Disposition": content_disposition(stored.filename, inline=inline),
        "Content-Length": str(total),
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
    }
    response = Response(
        stream_with_context(generate()),
        mimetype=stored.mime_type if inline else "application/octet-stream",
        headers=headers,
        direct_passthrough=True,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------------------
# LAN discovery
# ---------------------------------------------------------------------------
@api_bp.get("/discovery/servers")
def discover_servers():
    context = get_context()
    ip = request_ip()
    if not context.login_limiter.allow(f"discovery:{ip}", limit=12, window_seconds=60.0):
        raise RateLimitError("Trop de recherches de serveurs. Patientez un instant.")
    discovery = getattr(context, "discovery_client", None)
    if discovery is None:
        return jsonify(
            {
                "available": False,
                "servers": [],
                "message": "La découverte UDP n'est pas démarrée sur ce serveur.",
            }
        )
    try:
        servers = discovery.scan()
    except Exception:
        logger.exception("UDP discovery failed")
        return (
            jsonify(
                {
                    "available": False,
                    "servers": [],
                    "message": "La découverte UDP a échoué (réseau ou pare-feu).",
                }
            ),
            200,
        )
    return jsonify({"available": True, "servers": servers})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _stream_size(stream) -> int:
    try:
        position = stream.tell()
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(position)
        return size
    except (OSError, AttributeError):
        return 0


def _valid_endpoint(value: str) -> bool:
    if len(value) > 255 or ":" not in value:
        return False
    host, _, port = value.rpartition(":")
    if not host or not port.isdigit():
        return False
    return 1 <= int(port) <= 65535


def _failed_state():
    return TransferState.FAILED


def _is_inline_safe(mime: str, kind: str) -> bool:
    from models.attachment import AttachmentKind
    from security.file_validator import is_inline_safe

    try:
        return is_inline_safe(mime, AttachmentKind(kind))
    except ValueError:
        return False
