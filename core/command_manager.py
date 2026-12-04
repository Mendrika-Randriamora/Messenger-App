"""System command handling for the ESP32 device (``/set-led``, ``/check-status``).

Commands are chat messages starting with ``/``.  They are dispatched by the
WebSocket adapter before the regular message pipeline and answered with a system
message published back into the public conversation.

Command table : ``command name -> handler``.  Adding a new command only requires
a new entry here plus its handler method.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable
from zoneinfo import ZoneInfo

from config.constants import MessengerError, RateLimitError, ServiceError
from config.settings import Settings
from core.delivery_manager import DeliveryManager
from core.firebase_client import FirebaseDeviceClient
from models.conversation import ConversationIdFactory
from models.message import MessageEnvelope, MessageScope
from models.user import User
from security.rate_limiter import SlidingWindowRateLimiter

logger = logging.getLogger(__name__)

SYSTEM_USER_ID = "system"
SYSTEM_USER_NAME = "Système"
LOCAL_TIMEZONE = ZoneInfo("Indian/Antananarivo")
STALE_THRESHOLD = timedelta(seconds=10)
LED_REACTION_HINT = "La LED physique peut mettre environ 1 seconde à réagir."


@dataclass
class CommandResponse:
    """System message body to publish back into the chat."""

    body: str


class CommandManager:
    def __init__(
        self,
        *,
        firebase: FirebaseDeviceClient,
        delivery: DeliveryManager,
        rate_limiter: SlidingWindowRateLimiter,
        settings: Settings,
    ) -> None:
        self._firebase = firebase
        self._delivery = delivery
        self._limiter = rate_limiter
        self._settings = settings
        self._commands: dict[str, Callable[..., str]] = {
            "set-led": self._handle_set_led,
            "check-status": self._handle_check_status,
        }

    # ------------------------------------------------------------------
    def dispatch(self, user: User, body: str) -> CommandResponse | None:
        """Handle a chat body starting with ``/``.

        Returns ``None`` when the body is a regular message (no command).  Known
        commands publish a system response through the delivery manager, unknown
        commands answer with the help text.  Failures raise a ``MessengerError``.
        """
        command_name, params = self._parse(body)
        if command_name is None:
            return None

        response: CommandResponse
        if command_name in self._commands:
            self._enforce_rate_limit(user)
            try:
                response_body = self._commands[command_name](user=user, params=params)
            except MessengerError:
                raise
            except Exception:
                logger.exception("Command %s failed for user %s", command_name, user.id)
                raise ServiceError("La commande n'a pas pu être exécutée.") from None
            response = CommandResponse(body=response_body)
        else:
            response = CommandResponse(body=self._help_body())

        self._publish_system_response(user, response)
        return response

    # ------------------------------------------------------------------
    @staticmethod
    def _parse(body: str) -> tuple[str | None, dict[str, str]]:
        cleaned = (body or "").strip()
        if not cleaned.startswith("/"):
            return None, {}
        parts = cleaned.split(None, 1)
        name = parts[0][1:].strip().lower()
        if not name:
            return None, {}
        param_text = parts[1].strip() if len(parts) > 1 else ""
        params = {"arg": param_text} if param_text else {}
        return name, params

    def _enforce_rate_limit(self, user: User) -> None:
        allowed = self._limiter.allow(
            f"command:{user.id}",
            limit=self._settings.rate_limit_commands_per_window,
            window_seconds=self._settings.rate_limit_commands_window_seconds,
        )
        if not allowed:
            raise RateLimitError("Commande trop fréquente. Patientez quelques secondes.")

    # ------------------------------------------------------------------
    def _handle_set_led(self, *, user: User, params: dict[str, str]) -> str:
        new_state = self._firebase.toggle_led()
        state = "allumée" if new_state else "éteinte"
        return f"LED {state} par {user.display_name}. {LED_REACTION_HINT}"

    def _handle_check_status(self, *, user: User, params: dict[str, str]) -> str:
        data = self._firebase.get_potentiometre()
        led_on = self._firebase.get_led()
        if data is None:
            return "Aucune donnée de mesure disponible pour le moment (ESP32 injoignable ?)."
        tension = float(data.get("tension") or 0.0)
        pourcent = int(data.get("pourcent") or 0)
        ts = int(data.get("ts") or 0)
        measured_at = datetime.fromtimestamp(ts / 1000.0, tz=LOCAL_TIMEZONE)
        led_state = "allumée" if led_on else "éteinte"
        response = (
            f"Mesure ESP32 : tension {tension:.2f} V, {pourcent} %, LED {led_state}, "
            f"dernière mesure à {measured_at.strftime('%d/%m/%Y %H:%M:%S')}."
        )
        last_seen = datetime.fromtimestamp(ts / 1000.0, tz=timezone.utc)
        if datetime.now(timezone.utc) - last_seen > STALE_THRESHOLD:
            response += " Attention : l'ESP32 ne répond plus (peut-être hors ligne)."
        return response

    @staticmethod
    def _help_body() -> str:
        return (
            "Commandes disponibles :\n"
            "/set-led — inverse l'état de la LED.\n"
            "/check-status — affiche tension, pourcentage et état de la LED."
        )

    # ------------------------------------------------------------------
    def _publish_system_response(self, user: User, response: CommandResponse) -> None:
        envelope = MessageEnvelope(
            message_id=f"msg_{uuid.uuid4().hex}",
            conversation_id=ConversationIdFactory.public(),
            scope=MessageScope.PUBLIC,
            sender_id=SYSTEM_USER_ID,
            sender_name=SYSTEM_USER_NAME,
            recipient_ids=[],
            body=response.body,
            created_at=datetime.now(timezone.utc),
        )
        self._delivery.publish_public(envelope)
