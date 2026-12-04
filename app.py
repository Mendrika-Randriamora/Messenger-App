"""Entry point: ``python app.py`` or ``python -m app``.

Configuration comes from environment variables and an optional ``.env`` file.
See ``.env.example`` and ``docs/installation.md``.
"""

from __future__ import annotations

import sys

from config.settings import get_settings
from server.application import create_application


def main() -> int:
    settings = get_settings()
    try:
        application = create_application(settings)
    except Exception as exc:  # pragma: no cover - startup diagnostics
        print(f"Impossible de démarrer {settings.app_name}: {exc}", file=sys.stderr)
        return 1
    application.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
