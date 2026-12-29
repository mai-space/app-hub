# Mai Hub (app-hub) — Hinweise für Änderungen

Selbst gehosteter, Ende-zu-Ende-verschlüsselter Sync-Server der Mai-Apps
(Go, SQLite) plus Dart-Client-Paket. Protokoll: `docs/PROTOCOL.md`.

## Pflicht

- **Server sieht nie Klartext** – außer im KI-Gateway, und dort wird nichts
  gespeichert oder protokolliert (nur Zähler). Keine Inhalte in Logs.
- **Protokoll nur additiv** (neue Felder/Endpunkte/Sammlungen); jede Änderung
  in `docs/PROTOCOL.md` § 14 eintragen. Kontext-Zeichenketten der Krypto
  (`mai-hub-1/...`) nie ändern.
- **Krypto-Änderungen**: Go (`server/pkg/hubcrypto`) und Dart
  (`clients/dart/mai_hub_client/lib/src/crypto.dart`) gemeinsam;
  `UPDATE_VECTORS=1 go test ./pkg/hubcrypto/vectors/` und Dart-Tests müssen grün sein.
- **Datenbank**: Migrationen in `server/internal/store/store.go` nur anhängen.
- Keine echten Daten, Schlüssel oder `.env` ins Repo (öffentliches Repo).

## Prüfen vor jedem Commit

- `cd server && gofmt -l . && go vet ./... && go test -race ./...`
- `cd clients/dart/mai_hub_client && dart analyze && dart test`
- Kommentare im Code auf Deutsch.
