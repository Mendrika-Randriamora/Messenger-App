"""Firebase Realtime Database access for the ESP32 device state.

The service account path and the database URL come from the
``FIREBASE_KEY_PATH`` and ``FIREBASE_DATABASE_URL`` settings.  Only the path of
the key file is used; its content is never read, logged or exposed.
"""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from config.constants import ServiceError
from config.settings import Settings

logger = logging.getLogger(__name__)

LED_PATH = "led"
POTENTIOMETER_PATH = "potentiometre"
DEFAULT_TIMEOUT_SECONDS = 5.0


class FirebaseDeviceClient:
    """Read and atomically flip the LED state of the ESP32 in Firebase RTDB."""

    def __init__(self, *, settings: Settings, timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS) -> None:
        self._settings = settings
        self._timeout_seconds = timeout_seconds
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="firebase-")
        self._app = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    def get_led(self) -> bool:
        """Return the current LED state. Missing or invalid data means ``False``."""
        return self._as_bool(self._run(self._read_led))

    def toggle_led(self) -> bool:
        """Atomically flip ``led`` (missing/invalid treated as ``False``) and return the new state."""

        def _flip(current: Any) -> bool:
            return current is not True

        new_value = self._run(lambda: self._get_reference().child(LED_PATH).transaction(_flip))
        return new_value is True

    def get_potentiometre(self) -> dict[str, Any] | None:
        """Return the last potentiometer measurement, or ``None`` when absent."""
        return self._run(self._read_potentiometre)

    def close(self) -> None:
        self._executor.shutdown(wait=False)

    # ------------------------------------------------------------------
    def _get_reference(self):
        from firebase_admin import credentials, db as firebase_database
        from firebase_admin import initialize_app

        with self._lock:
            if self._app is None:
                if not self._settings.firebase_key_path or not self._settings.firebase_database_url:
                    raise ServiceError("Le service Firebase n'est pas configuré.")
                credential = credentials.Certificate(self._settings.firebase_key_path)
                self._app = initialize_app(credential, {"databaseURL": self._settings.firebase_database_url})
            return firebase_database.reference(app=self._app)

    def _run(self, operation: Callable[[], Any]) -> Any:
        future = self._executor.submit(operation)
        try:
            return future.result(timeout=self._timeout_seconds)
        except Exception:
            logger.exception("Firebase Realtime Database operation failed or timed out.")
            raise ServiceError("Le service de données est actuellement indisponible.") from None

    def _read_led(self) -> Any:
        return self._get_reference().child(LED_PATH).get()

    def _read_potentiometre(self) -> Any:
        return self._get_reference().child(POTENTIOMETER_PATH).get()

    @staticmethod
    def _as_bool(value: Any) -> bool:
        return value is True
