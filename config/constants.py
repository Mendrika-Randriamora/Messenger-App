"""Shared application constants and error types."""

from __future__ import annotations

__version__ = "1.0.0"

PUBLIC_CONVERSATION_ID = "public"
PUBLIC_ROOM = "room:public"
USER_ROOM_PREFIX = "user:"
SESSION_COOKIE_NAME = "pm_session"
CLIENT_HEADER = "X-PM-Client"

MAX_FILENAME_LENGTH = 180
MAX_EXCERPT_LENGTH = 200
MAX_REPLY_ID_LENGTH = 128


class MessengerError(Exception):
    """Base class for predictable, user-facing application errors."""

    code = "internal_error"
    http_status = 400

    def __init__(self, message: str | None = None, *, code: str | None = None) -> None:
        super().__init__(message or self.default_message())
        if code:
            self.code = code

    def default_message(self) -> str:
        return "Une erreur est survenue."

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": str(self)}


class ValidationError(MessengerError):
    code = "validation_error"
    http_status = 422

    def default_message(self) -> str:
        return "Les données envoyées sont invalides."


class AuthenticationError(MessengerError):
    code = "authentication_required"
    http_status = 401

    def default_message(self) -> str:
        return "Session invalide ou expirée."


class AuthorizationError(MessengerError):
    code = "forbidden"
    http_status = 403

    def default_message(self) -> str:
        return "Action non autorisée."


class NotFoundError(MessengerError):
    code = "not_found"
    http_status = 404

    def default_message(self) -> str:
        return "Ressource introuvable."


class RateLimitError(MessengerError):
    code = "rate_limited"
    http_status = 429

    def default_message(self) -> str:
        return "Trop de requêtes. Réessayez dans quelques instants."


class ServiceError(MessengerError):
    """External dependency (Firebase Realtime Database) unavailable or failing."""

    code = "service_error"
    http_status = 503

    def default_message(self) -> str:
        return "Le service de données est actuellement indisponible."


class FileValidationError(ValidationError):
    code = "file_rejected"

    def default_message(self) -> str:
        return "Fichier refusé par la validation de sécurité."
