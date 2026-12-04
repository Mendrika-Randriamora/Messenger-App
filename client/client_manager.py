"""Interactive command manager for the Python client."""

from __future__ import annotations

import logging
import shlex
from pathlib import Path

from client.connection_client import ClientConfig, ClientError, MessengerClient
from protocols.tcp.file_transfer import TransferResult

logger = logging.getLogger(__name__)

HELP_TEXT = """Commandes disponibles :
  /users                          lister les utilisateurs connectés
  /public <texte>                 message public
  /msg <noms|ids> <texte>         message privé (destinataires séparés par des virgules)
  /reply <message_id> <texte>     répondre à un message
  /file <chemin> <noms|ids|all>   envoyer un fichier (privé ou public avec all)
  /download <attachment_id>       télécharger une pièce jointe reçue
  /messages                       afficher les derniers messages
  /status                         afficher les derniers accusés de réception
  /help                           afficher cette aide
  /quit                           quitter
"""


class ClientManager:
    def __init__(self, config: ClientConfig) -> None:
        self.config = config
        self.client = MessengerClient(
            config,
            on_message=self._print_message,
            on_status=self._print_status,
            on_error=self._print_error,
            on_users=self._print_users_update,
            on_file_received=self._print_file_received,
        )
        self._running = True

    # ------------------------------------------------------------------
    def run(self) -> None:
        server = self.client.connect()
        user = self.client.user or {}
        print(f"Connecté à {self.client.base_url} en tant que {user.get('display_name')} ({user.get('id')}).")
        services = (server.get("services") or {})
        print(
            "Services : HTTP {http}, TCP {tcp}, FTPS {ftps}, SFTP {sftp}".format(
                http=services.get("http_port"),
                tcp=services.get("tcp_port"),
                ftps=services.get("ftp_port"),
                sftp=services.get("sftp_port"),
            )
        )
        print(HELP_TEXT)
        try:
            while self._running:
                try:
                    line = input("> ").strip()
                except EOFError:
                    break
                if not line:
                    continue
                try:
                    self.dispatch(line)
                except ClientError as exc:
                    print(f"Erreur : {exc}")
                except Exception as exc:  # pragma: no cover - interactive diagnostics
                    logger.exception("Command failed")
                    print(f"Erreur inattendue : {exc}")
        finally:
            self.client.disconnect()
            print("Déconnecté.")

    # ------------------------------------------------------------------
    def dispatch(self, line: str) -> None:
        if not line.startswith("/"):
            print("Les commandes commencent par /. Tapez /help.")
            return
        command, _, rest = line.partition(" ")
        command = command.lower()
        rest = rest.strip()

        if command in {"/quit", "/exit"}:
            self._running = False
        elif command in {"/help", "/h"}:
            print(HELP_TEXT)
        elif command == "/users":
            self._print_users(self.client.users())
        elif command in {"/public", "/pub"}:
            if not rest:
                raise ClientError("Texte manquant.")
            self.client.send_public(rest)
            print("Message public envoyé.")
        elif command in {"/msg", "/private", "/pm"}:
            target, _, text = rest.partition(" ")
            if not target or not text:
                raise ClientError("Usage : /msg <destinataires> <texte>")
            recipients = [item.strip() for item in target.split(",") if item.strip()]
            self.client.send_private(recipients, text)
            print("Message privé envoyé.")
        elif command == "/reply":
            message_id, _, text = rest.partition(" ")
            message = self._find_message(message_id)
            if message is None:
                raise ClientError("Message introuvable.")
            if not text:
                raise ClientError("Usage : /reply <message_id> <texte>")
            self.client.reply(message, text)
            print("Réponse envoyée.")
        elif command == "/file":
            parts = shlex.split(rest)
            if len(parts) < 2:
                raise ClientError("Usage : /file <chemin> <destinataires|all>")
            path = Path(parts[0]).expanduser()
            target = " ".join(parts[1:])
            if target.lower() == "all":
                result = self.client.send_file(path, public=True)
                print(f"Fichier public envoyé : {result['attachment']['filename']} ({_format_size(result['attachment']['size'])}).")
            else:
                recipients = [item.strip() for item in target.split(",") if item.strip()]
                result = self.client.send_file(path, recipients=recipients)
                print(f"Fichier envoyé : {result['attachment']['filename']} ({_format_size(result['attachment']['size'])}).")
                for user_id, outcome in (result.get("direct") or {}).items():
                    name = (self.client.find_user(user_id) or {}).get("display_name", user_id)
                    if outcome.get("ok"):
                        print(f"  TCP direct vers {name} : OK ({_format_size(outcome.get('bytes', 0))}).")
                    else:
                        print(f"  TCP direct vers {name} indisponible, relais serveur disponible ({outcome.get('error')}).")
        elif command == "/download":
            if not rest:
                raise ClientError("Usage : /download <attachment_id>")
            message = self._find_message_by_attachment(rest)
            if message is None or not message.get("attachment"):
                raise ClientError("Pièce jointe introuvable.")
            print("Téléchargement…")
            target = self.client.download_attachment(message["attachment"])
            print(f"Enregistré dans {target}")
        elif command == "/messages":
            for message in self.client.state.messages[-20:]:
                self._print_message(message, False)
        elif command == "/status":
            for status in self.client.state.statuses[-20:]:
                self._print_status(status)
        else:
            raise ClientError("Commande inconnue. Tapez /help.")

    # ------------------------------------------------------------------
    def _show_users(self) -> None:
        self._print_users(self.client.users())

    def _print_users(self, users: list[dict]) -> None:
        if not users:
            print("Aucun utilisateur connecté.")
            return
        print("Utilisateurs connectés :")
        for user in users:
            marker = " (vous)" if user.get("id") == self.client.user_id else ""
            capabilities = ", ".join(user.get("capabilities") or [])
            tcp = user.get("tcp_endpoint") or "—"
            print(
                f"  {user.get('display_name')}{marker} — id={user.get('id')} — "
                f"tcp={tcp} — {capabilities or 'aucune capacité'}"
            )

    def _print_users_update(self, users: list[dict]) -> None:
        logger.debug("User list updated (%d users)", len(users))

    def _print_message(self, message: dict, outgoing: bool) -> None:
        scope = "public" if message.get("scope") == "public" else "privé"
        author = message.get("sender_name", "?")
        prefix = "→" if outgoing else "←"
        print(f"\n{prefix} [{scope}] {author}: {message.get('body', '')}")
        reply = message.get("reply_to")
        if reply:
            print(f"   ↳ en réponse à {reply.get('author_name')}: {reply.get('excerpt')}")
        attachment = message.get("attachment")
        if attachment:
            print(
                "   pièce jointe : {name} ({size}) — /download {aid}".format(
                    name=attachment.get("filename"),
                    size=_format_size(attachment.get("size", 0)),
                    aid=attachment.get("attachment_id"),
                )
            )
        if outgoing:
            targets = message.get("recipient_ids") or []
            if targets:
                names = [
                    (self.client.find_user(uid) or {}).get("display_name", uid) for uid in targets
                ]
                print(f"   destinataires : {', '.join(names)}")

    def _print_status(self, status: dict) -> None:
        label = {
            "sent": "envoyé au serveur",
            "distributed": "reçu par le destinataire",
            "failed": "échec",
        }.get(str(status.get("status")), str(status.get("status")))
        target = status.get("recipient_id") or "public"
        if target != "public":
            target = (self.client.find_user(target) or {}).get("display_name", target)
        extra = f" — {status.get('error')}" if status.get("error") else ""
        print(f"\n[accusé] {target} : {label}{extra}")

    def _print_error(self, error: dict) -> None:
        print(f"\n[erreur] {error.get('message') or error}")

    def _print_file_received(self, result: TransferResult) -> None:
        if result.ok:
            attachment_id = (result.metadata or {}).get("attachment_id")
            suffix = f" — attachment_id={attachment_id}" if attachment_id else ""
            print(f"\n[TCP direct] fichier reçu : {result.saved_path} ({_format_size(result.bytes_transferred)}){suffix}")
        else:
            print(f"\n[TCP direct] échec : {result.error}")

    def _find_message(self, message_id: str) -> dict | None:
        for message in reversed(self.client.state.messages):
            if str(message.get("message_id", "")).startswith(message_id):
                return message
        return None

    def _find_message_by_attachment(self, attachment_id: str) -> dict | None:
        for message in reversed(self.client.state.messages):
            attachment = message.get("attachment") or {}
            if str(attachment.get("attachment_id", "")).startswith(attachment_id):
                return message
        return None


def _format_size(size: int) -> str:
    value = float(size or 0)
    for unit in ("o", "Ko", "Mo", "Go"):
        if value < 1024 or unit == "Go":
            return f"{value:.0f} {unit}" if unit == "o" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} Go"
