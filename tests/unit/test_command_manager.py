"""Unit tests for the ESP32 system command manager (/set-led, /check-status)."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

import pytest

from config.constants import RateLimitError, ServiceError
from config.settings import Settings
from core.command_manager import SYSTEM_USER_ID, SYSTEM_USER_NAME, CommandManager
from core.delivery_manager import DeliveryManager
from core.firebase_client import FirebaseDeviceClient
from models.user import User
from security.rate_limiter import SlidingWindowRateLimiter


class FakeDelivery:
    def __init__(self) -> None:
        self.published: list[Any] = []

    def publish_public(self, envelope: Any) -> int:
        self.published.append(envelope)
        return 1


class FakeFirebase:
    def __init__(self) -> None:
        self.led = True
        self.potentiometre: dict[str, Any] | None = {
            "raw": 1024,
            "tension": 3.05,
            "pourcent": 61,
            "ts": int(time.time() * 1000),
        }

    def toggle_led(self) -> bool:
        self.led = not self.led
        return self.led

    def get_led(self) -> bool:
        return self.led

    def get_potentiometre(self) -> dict[str, Any] | None:
        return self.potentiometre


@pytest.fixture
def settings() -> Settings:
    return Settings().finalize()


@pytest.fixture
def delivery() -> FakeDelivery:
    return FakeDelivery()


@pytest.fixture
def firebase() -> FakeFirebase:
    return FakeFirebase()


@pytest.fixture
def manager(delivery: FakeDelivery, firebase: FakeFirebase, settings: Settings) -> CommandManager:
    return CommandManager(
        firebase=firebase,  # type: ignore[arg-type]
        delivery=delivery,  # type: ignore[arg-type]
        rate_limiter=SlidingWindowRateLimiter(),
        settings=settings,
    )


@pytest.fixture
def user() -> User:
    return User(id="usr_test", session_id="ses_test", username="alice", display_name="Alice", ip_address="127.0.0.1")


class TestDispatch:
    def test_regular_message_is_not_a_command(self, manager: CommandManager, user: User) -> None:
        assert manager.dispatch(user, "Salut tout le monde") is None

    def test_unknown_command_returns_help(self, manager: CommandManager, user: User, delivery: FakeDelivery) -> None:
        response = manager.dispatch(user, "/inconnu")
        assert response is not None
        assert "/set-led" in response.body
        assert "/check-status" in response.body
        assert delivery.published[-1].sender_id == SYSTEM_USER_ID
        assert delivery.published[-1].sender_name == SYSTEM_USER_NAME

    def test_set_led_toggles_and_publishes(self, manager: CommandManager, user: User, firebase: FakeFirebase, delivery: FakeDelivery) -> None:
        response = manager.dispatch(user, "/set-led")
        assert firebase.led is False
        assert f"LED éteinte par {user.display_name}" in response.body
        assert "1 seconde" in response.body
        assert delivery.published[-1].body == response.body

    def test_check_status_formats_status(self, manager: CommandManager, user: User, firebase: FakeFirebase) -> None:
        firebase.potentiometre = {"raw": 1024, "tension": 3.05, "pourcent": 61, "ts": int(time.time() * 1000)}
        response = manager.dispatch(user, "/check-status")
        assert "tension 3.05 V" in response.body
        assert "61 %" in response.body
        assert "LED allumée" in response.body
        assert "dernière mesure" in response.body

    def test_check_status_stale_adds_warning(self, manager: CommandManager, user: User, firebase: FakeFirebase) -> None:
        firebase.potentiometre = {"raw": 1024, "tension": 3.0, "pourcent": 50, "ts": int((time.time() - 30) * 1000)}
        response = manager.dispatch(user, "/check-status")
        assert "hors ligne" in response.body

    def test_check_status_without_data(self, manager: CommandManager, user: User, firebase: FakeFirebase) -> None:
        firebase.potentiometre = None
        response = manager.dispatch(user, "/check-status")
        assert "Aucune donnée" in response.body

    def test_command_rate_limit(self, manager: CommandManager, user: User) -> None:
        manager.dispatch(user, "/check-status")
        with pytest.raises(RateLimitError):
            manager.dispatch(user, "/check-status")


class TestFirebaseErrorPropagation:
    def test_firebase_failure_raises_service_error(self, manager: CommandManager, user: User, firebase: FakeFirebase) -> None:
        def _boom() -> dict[str, Any]:
            raise RuntimeError("network down")

        firebase.get_potentiometre = _boom  # type: ignore[method-assign]
        with pytest.raises(ServiceError):
            manager.dispatch(user, "/check-status")
