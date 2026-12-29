# Mai Hub

Selbst gehosteter Sync-Server für die Mai-Apps: **lokal zuerst**,
**Ende-zu-Ende-verschlüsselt** (der Server sieht keine Inhalte), mit
**Familien und Profilen** als Grundbegriffen und einem optionalen
**KI-Gateway** zu einem lokalen Modell (Gemma 4 über Ollama).

| | |
|---|---|
| [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | Protokoll v1 und Kryptosuite `mai-hub-1` (verbindlich) |
| [`docs/CLIENT-GUIDE.md`](docs/CLIENT-GUIDE.md) | So bindet eine App den Hub an |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | Betrieb mit Docker, TLS, KI, Sicherung |
| [`docs/test-vectors.json`](docs/test-vectors.json) | Prüfwerte für eigene Implementierungen |
| [`server/`](server) | Server (Go, SQLite, statisches Binary, ~25 MB Image) |
| [`clients/dart/mai_hub_client`](clients/dart/mai_hub_client) | Dart-Paket für die Flutter-Apps |

## Schnellstart

```sh
cp .env.example .env
docker compose up -d                 # Sync
docker compose --profile ai up -d    # Sync + lokale KI
docker compose logs hub              # Einrichtungscode für das erste Konto
```

## Entwicklung

```sh
cd server && go test -race ./...                       # Unit- und Ende-zu-Ende-Tests
HUB_DATA_DIR=/tmp/hub HUB_SETUP_CODE=dev go run ./cmd/mai-hub
cd clients/dart/mai_hub_client && dart test            # Prüfwerte; mit HUB_E2E_URL auch gegen den Server
```

Warum Go: kleines statisches Binary ohne C-Abhängigkeiten (läuft auf
Raspberry Pi/NAS, Image für amd64 und arm64), Ed25519/X25519/AES-GCM/HKDF in
der Standardbibliothek, schnelle CI.
