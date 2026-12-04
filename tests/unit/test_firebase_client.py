"""Unit tests for the Firebase Realtime Database device client."""

from __future__ import annotations

import pytest

from config.constants import ServiceError
from config.settings import Settings
from core.firebase_client import FirebaseDeviceClient


class FakeReference:
    def __init__(self, value: object) -> None:
        self.value = value
        self.transaction_calls: list[object] = []

    def child(self, _path: str) -> "FakeReference":
        return self

    def transaction(self, transaction_update):
        self.transaction_calls.append(transaction_update)
        new_value = transaction_update(self.value)
        self.value = new_value
        return new_value


class TestFirebaseDeviceClient:
    def test_unconfigured_client_raises_service_error(self) -> None:
        client = FirebaseDeviceClient(settings=Settings(firebase_key_path="", firebase_database_url="").finalize())
        with pytest.raises(ServiceError):
            client.get_led()

    def test_as_bool_treats_invalid_data_as_false(self) -> None:
        client = FirebaseDeviceClient(settings=Settings().finalize(), timeout_seconds=0.5)
        assert client._as_bool(True) is True
        assert client._as_bool(None) is False
        assert client._as_bool("true") is False
        assert client._as_bool(1) is False

    def test_toggle_led_flips_the_led_node(self, monkeypatch) -> None:
        client = FirebaseDeviceClient(settings=Settings().finalize(), timeout_seconds=0.5)
        reference = FakeReference(True)
        monkeypatch.setattr(client, "_get_reference", lambda: reference)
        assert client.toggle_led() is False
        assert reference.value is False
        assert reference.transaction_calls
