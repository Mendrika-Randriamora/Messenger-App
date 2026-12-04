#!/usr/bin/env python3
"""Non-interactive file transfer CLI (HTTP upload + optional direct TCP).

Examples
--------
    python scripts/transfer_cli.py --server http://127.0.0.1:8080 \
        --username Alice --file ./rapport.pdf --to Bob
    python scripts/transfer_cli.py ... --public
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from client.connection_client import ClientConfig, ClientError, MessengerClient  # noqa: E402
from config.logging_config import configure_logging  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Envoi de fichier via Python Messenger")
    parser.add_argument("--server", required=True, help="URL du serveur")
    parser.add_argument("--username", required=True, help="Pseudonyme")
    parser.add_argument("--file", required=True, dest="file_path", help="Fichier à envoyer")
    parser.add_argument("--to", action="append", default=[], help="Destinataire (nom ou id), répétable")
    parser.add_argument("--public", action="store_true", help="Partager publiquement")
    parser.add_argument("--caption", default="", help="Message d'accompagnement")
    parser.add_argument("--no-direct", action="store_true", help="Ne pas tenter le TCP direct")
    parser.add_argument("--no-tcp", action="store_true", help="Ne pas écouter en TCP")
    parser.add_argument("--no-verify-tls", action="store_true", help="Accepter un certificat TLS auto-signé")
    parser.add_argument("--identity-file", default=".messenger-identity.json")
    parser.add_argument("--log-level", default="WARNING")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    configure_logging(args.log_level, None)
    if not args.public and not args.to:
        print("Indiquez --to <destinataire> ou --public.", file=sys.stderr)
        return 2
    config = ClientConfig(
        server_url=args.server,
        username=args.username,
        receive_dir=Path("downloads"),
        identity_file=Path(args.identity_file).expanduser() if args.identity_file else None,
        tcp_enabled=not args.no_tcp,
        verify_tls=not args.no_verify_tls,
    )
    client = MessengerClient(config)
    try:
        client.connect()
        print(f"Connecté en tant que {(client.user or {}).get('display_name')}.")

        def _progress(done: int, total: int) -> None:
            if total > 0 and done in {total} or (total > 0 and done % (1024 * 1024) < 65_536):
                print(f"  {done * 100 // total}% ({done}/{total} octets)")

        result = client.send_file(
            args.file_path,
            recipients=args.to,
            public=args.public,
            caption=args.caption,
            prefer_direct=not args.no_direct,
            progress=_progress,
        )
        attachment = result["attachment"]
        print(f"Fichier partagé : {attachment['filename']} ({attachment['size']} octets), sha256={attachment['sha256']}")
        print(f"Relais HTTP disponible : oui (lien signé)")
        if result.get("direct"):
            for user_id, outcome in result["direct"].items():
                name = (client.find_user(user_id) or {}).get("display_name", user_id)
                print(
                    f"TCP direct vers {name} : "
                    + ("OK" if outcome.get("ok") else f"indisponible ({outcome.get('error')})")
                )
        else:
            print("Aucun transfert direct tenté.")
        return 0
    except ClientError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    finally:
        client.disconnect()


if __name__ == "__main__":
    raise SystemExit(main())
