# Mai Hub betreiben

## Schnellstart

```sh
git clone https://github.com/mai-space/app-hub && cd app-hub
cp .env.example .env          # HUB_PUBLIC_URL anpassen
docker compose up -d          # Image ghcr.io/mai-space/mai-hub:latest (oder lokal bauen: docker compose build)
docker compose logs hub       # Einrichtungscode für das erste Konto
```

Das erste Konto, das sich in einer App mit dem Einrichtungscode registriert,
wird **Server-Admin**. Danach nur noch mit Einladung (`HUB_REGISTRATION=invite`).

## TLS / Reverse-Proxy

Der Hub spricht nur HTTP und bindet standardmäßig an `127.0.0.1:8080`.
Davor gehört ein Proxy mit TLS, z. B. Caddy:

```
hub.example.org {
    reverse_proxy 127.0.0.1:8080 {
        flush_interval -1     # für Live-Meldungen (SSE)
    }
}
```

Für nginx: `proxy_buffering off; proxy_read_timeout 1h;` auf `/v1/events`
und `client_max_body_size 64m;` (Blobs). Nur im Heimnetz geht auch ein
Tunnel (WireGuard/Tailscale) statt einer öffentlichen Adresse.

## KI (optional)

```sh
# .env: HUB_AI_ENABLED=true, HUB_AI_MODEL=gemma4 (oder z. B. gemma4:e4b für schwache Hardware)
docker compose --profile ai up -d
```

`ollama-pull` lädt das Modell einmalig. Eigener Modell-Server (llama.cpp,
vLLM): `HUB_AI_BACKEND=openai`, `HUB_AI_URL=http://…`, optional `HUB_AI_KEY`.
Danach gibt der Familien-Admin in der App frei, welche Apps KI nutzen dürfen.
Der Hub speichert keine Prompts oder Antworten, nur Zähler.

## Einstellungen

| Variable | Standard | |
|---|---|---|
| `HUB_ADDR` | `:8080` | |
| `HUB_DATA_DIR` | `/data` (Image) | SQLite `hub.db` + `blobs/` |
| `HUB_PUBLIC_URL` | – | für Links in Einladungen |
| `HUB_REGISTRATION` | `invite` | `open` nur in geschlossenen Netzen |
| `HUB_SETUP_CODE` | zufällig | Code für das erste Konto |
| `HUB_TOKEN_TTL_HOURS` | 720 | |
| `HUB_MAX_BLOB_MB` / `HUB_MAX_RECORD_KB` / `HUB_MAX_BATCH` | 50 / 256 / 500 | |
| `HUB_AI_ENABLED` | false | |
| `HUB_AI_BACKEND` / `HUB_AI_URL` / `HUB_AI_KEY` | `ollama` / `http://ollama:11434` / – | |
| `HUB_AI_MODEL` / `HUB_AI_MODELS` | `gemma4` / = Modell | erlaubte Modelle, kommagetrennt |
| `HUB_AI_APPS` | `*` | Obergrenze je App |
| `HUB_AI_RATE_PER_MIN` / `HUB_AI_TIMEOUT_SEC` | 30 / 600 | |

## Sicherung

Alles liegt im Volume `hub-data`. Es enthält nur Chiffrate und öffentliche
Schlüssel – trotzdem wie private Daten behandeln (Metadaten).

```sh
docker compose stop hub
docker run --rm -v app-hub_hub-data:/data -v "$PWD":/backup alpine tar czf /backup/hub-$(date +%F).tgz -C /data .
docker compose start hub
```

Ohne die Geräte bzw. Wiederherstellungsschlüssel der Nutzer ist eine
Sicherung nicht lesbar – auch nicht für den Betreiber.

## Aktualisieren

```sh
docker compose pull && docker compose up -d
```

Das Datenbankschema wird beim Start migriert (nur additiv).
