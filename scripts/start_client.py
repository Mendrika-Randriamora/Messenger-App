#!/usr/bin/env python3
"""Interactive Python client.

Examples
--------
    python scripts/start_client.py --server http://192.168.1.20:8080 --username Alice
    python scripts/start_client.py --discover --username Bob
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from client.client_manager import ClientManager  # noqa: E402
from client.connection_client import ClientConfig  # noqa: E402
from client.server_discovery import ServerDiscovery  # noqa: E402
from config.logging_config import configure_logging  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Client Python pour Python Messenger")
    parser.add_argument("--server", help="URL du serveur, ex. http://192.168.1.20:8080")
    parser.add_argument("--discover", action="store_true", help="Découvrir le serveur sur le LAN (UDP)")
    parser.add_argument("--username", required=True, help="Pseudonyme affiché")
    parser.add_argument("--downloads", default="downloads", help="Dossier de réception des fichiers")
    parser.add_argument("--identity-file", default=".messenger-identity.json", help="Fichier local du jeton d'identité (0600)")
    parser.add_argument("--no-tcp", action="store_true", help="Désactiver l'écoute TCP directe")
    parser.add_argument("--no-verify-tls", action="store_true", help="Accepter les certificats TLS auto-signés")
    parser.add_argument("--port", type=int, default=0, help="Port d'écoute TCP direct (0 = automatique)")
    parser.add_argument("--log-level", default="WARNING", help="Niveau de journalisation")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    configure_logging(args.log_level, None)
    server_url = args.server
    if args.discover and not server_url:
        found = ServerDiscovery(timeout=3).scan()
        if not found:
            print("Aucun serveur découvert sur le LAN.", file=sys.stderr)
            return 1
        for item in found:
            print(f"Serveur trouvé : {item['name']} {item['url']}")
        server_url = found[0]["url"]
    if not server_url:
        print("Indiquez --server ou --discover.", file=sys.stderr)
        return 2

    identity_path = Path(args.identity_file).expanduser() if args.identity_file else None
    config = ClientConfig(
        server_url=server_url,
        username=args.username,
        receive_dir=Path(args.downloads),
        identity_file=identity_path,
        tcp_enabled=not args.no_tcp,
        tcp_port=args.port,
        verify_tls=not args.no_verify_tls,
    )
    manager = ClientManager(config)
    try:
        manager.run()
    except KeyboardInterrupt:
        manager.client.disconnect()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
