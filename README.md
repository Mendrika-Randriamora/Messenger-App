# Python Messenger

Messagerie temps réel (WebSocket Socket.IO + API HTTP JSON) avec tableau de bord web,
destiné à piloter un microcontrôleur ESP32 via **Firebase Realtime Database**.

Le serveur expose un chat (public / privé), le transport de fichiers
(HTTP, TCP, FTPS, SFTP, UDP), et accepte des **commandes système** (`/set-led`,
`/check-status`) qui interagissent avec l'état matériel (LED + potentiomètre)
écrit par l'ESP32 côté Firebase.

## Fonctionnalités

- 💬 Messagerie en temps réel : conversation publique + conversations privées
- 📡 Transport temps réel via Socket.IO (fallback polling), API HTTP JSON en complément
- 📎 Partage de fichiers : HTTP, TCP direct, FTPS, SFTP, découverte UDP
- 🔌 Commandes système chat (`/set-led`, `/check-status`) pilotant la LED via Firebase
- 🚦 Rate limiting, protection CSRF / origine, sessions, files d'attente hors-ligne

## Architecture

Le projet suit une architecture en couches (Flask) :

```
config/      # Paramètres (pydantic-settings), constantes, erreurs
models/      # Modèles Pydantic (messages, utilisateurs, transferts…)
core/        # Logique métier (messages, livraison, commandes, Firebase, files…)
server/      # Composition, connexions, sessions, application Flask/Socket.IO
protocols/   # Adaptateurs (websocket, http, tcp, ftp, sftp, udp)
security/    # Rate limiters, sessions, TLS, réseau
storage/     # Stockage local des fichiers
web/         # Pages Jinja + JS ES modules (vanilla, sans build)
tests/       # Unitaires / intégration / network
```

### Flux d'un message

```
Client Web (Socket.IO) / Client SDK (HTTP)
    → Socket event "message:send"
    → WebSocketServer._handle_message_send
    → CommandManager          (si le body commence par "/" → commande système)
    → MessageManager.send_message → MessageEnvelope
    → DeliveryManager (public ou privé)
    → ConnectionManager (Socket.IO emit "message:new")
    → Client UI (state.js + ui.js) → rendu chat
```

### Commandes système

| Commande | Description |
|---|---|
| `/set-led` | Inverse atomiquement l'état `led` dans Firebase RTDB, réponse publiée en message système |
| `/check-status` | Lit `potentiometre` + `led`, répond avec tension, pourcentage, LED, heure locale, avertissement si stale |

Tout message commençant par `/` est routé vers le `CommandManager`. Les commandes
inconnues reçoivent une réponse d'aide. Les commandes sont sensibles à la casse,
tolèrent les espaces autour, et sont limitées (1 / 2 s par utilisateur).

## Firebase Realtime Database

Structure attendue :

```json
{
  "potentiometre": { "raw": 0, "tension": 0.0, "pourcent": 0, "ts": 0 },
  "led": false
}
```

- L'**ESP32** écrit `potentiometre` (mesure) et lit `led` (commande) toutes les secondes.
- Le serveur (Firebase Admin SDK) expose ces points via les commandes chat.

### Configuration

Variables d'environnement (fichiers `.env` / `.env.example`) :

```
FIREBASE_KEY_PATH=<chemin du fichier JSON de compte de service>
FIREBASE_DATABASE_URL=<https://<projet>.firebaseio.com>
```

## Lancement

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
cp .env.example .env   # puis adapter FIREBASE_* et autres valeurs
python scripts/start_server.py
```

## Tests

```bash
python -m pytest
```

## Sécurité

- Authentification par session (cookie HttpOnly / token Socket.IO)
- Rate limiting (messages, connexions, commandes, login)
- Protection CSRF / politique d'origine (Socket.IO + HTTP)
- En-tête CSP et headers de sécurité sur les réponses
- Erreurs utilisateur sans détails techniques (log côté serveur uniquement)
