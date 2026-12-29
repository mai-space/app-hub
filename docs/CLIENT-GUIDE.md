# Mai Hub – Leitfaden für die App-Anbindung

Für alle, die eine Mai-App (Budget, Fitness, Doctor Hub, Haushalt, Meal Prep,
Ruf durch, Launcher) an den Hub anbinden. Verbindlich ist
[`PROTOCOL.md`](PROTOCOL.md); dieses Dokument sagt, **wie** man es in einer
Flutter-App umsetzt.

## 1. Was jede App bekommt

1. **Lokal zuerst** bleibt: Die App funktioniert ohne Hub vollständig.
   „Mit Familienserver verbinden“ ist eine Option in den Einstellungen.
2. **Nutzerprofile** als Standard: jede App hat eine Profilauswahl („Für
   wen?“) und ordnet Daten einem Profil zu – mit oder ohne Server (§ 4).
3. **Sync** über Spaces: persönlich (alle meine Geräte) und Familie (alle
   Mitglieder); bei Bedarf geteilt mit Einzelnen.
4. **KI optional**: auf dem Gerät oder über das Gateway des Familienservers (§ 7).

## 2. Paket einbinden

Das Dart-Paket `mai_hub_client` liegt in diesem Repo und ist gegen die
Prüfwerte des Servers getestet (gleiche Bytes wie Go):

```yaml
dependencies:
  mai_hub_client:
    git:
      url: https://github.com/mai-space/app-hub.git
      path: clients/dart/mai_hub_client
      ref: main          # für reproduzierbare Builds später auf einen Tag/Commit pinnen
  cryptography_flutter: ^2.3.0   # optional: native Krypto, deutlich schneller
```

```dart
import 'package:mai_hub_client/mai_hub_client.dart';
// main(): FlutterCryptography.enable();   // wenn cryptography_flutter genutzt wird
```

Bausteine:

| Klasse | Zweck |
|---|---|
| `Identity`, `HubAccount` | Schlüssel erzeugen, Anmeldestand speichern/laden (`encode`/`decode`), TOFU (`pin`) |
| `HubApi` | Alle Endpunkte, meldet sich selbst an (Challenge/Response), erneuert Tokens |
| `HubSync` + `HubSyncAdapter` | Spaces finden/anlegen, Schlüssel verwalten, Abholen/Zusammenführen/Hochladen |
| `HubLink` (`InviteLink`, `DeviceLink`) | `maihub:1/…`-Links für QR-Codes und App-zu-App-Übergabe |
| `HubCrypto`, `Hlc` | Kryptosuite `mai-hub-1`, hybride Uhr |

Ein vollständiges Beispiel (zwei Konten, Familie, Konflikt, Kopplung,
Wiederherstellung, Rotation) steht in
[`clients/dart/mai_hub_client/test/e2e_test.dart`](../clients/dart/mai_hub_client/test/e2e_test.dart).

## 3. Android-Vorgaben

- **INTERNET-Berechtigung:** Für den Hub nötig. Sie kommt ins Manifest, aber
  die App baut **nur** Verbindungen zur vom Nutzer eingetragenen Hub-Adresse
  auf (und, wo vorhanden, zu bestehenden festen Quellen wie Modell-Downloads).
  Ohne eingetragenen Hub: keinerlei Netzverkehr. Datenschutzerklärung und
  Play-Angaben entsprechend anpassen („Daten werden Ende-zu-Ende verschlüsselt
  auf deinen eigenen Server übertragen“).
- **Nur HTTPS** im Release (`usesCleartextTraffic=false`; Ausnahme
  `network_security_config` für `localhost`/Emulator in Debug).
- **Anmeldestand** (`HubAccount.encode()`) gehört in die bestehende
  verschlüsselte Datenbank (SQLite3 Multiple Ciphers) oder in den Keystore –
  nie in `SharedPreferences` und nie unverschlüsselt in Sicherungen.
  `allowBackup=false` bleibt.
- **Hintergrund-Sync:** WorkManager (z. B. alle 30 min, nur mit Netz) plus
  Sync beim Öffnen und nach lokalen Änderungen (entprellt, ~2 s). Im
  Vordergrund optional `GET /v1/events` (SSE). Kein FCM.
- **Gerätename:** `Build.MODEL` o. Ä.; `platform: "android"`.

## 4. Profile (gemeinsamer Bereich `hub`)

Profile liegen in `hub`-Spaces (Protokoll § 9), damit alle Apps dieselben
Personen kennen:

- **Ohne Server:** Die App legt lokal mindestens ein Profil „Ich“ an
  (UUID als Profil-ID) und kann weitere anlegen (Kinder, Partner).
- **Mit Server:** Profile werden im Familien-`hub`-Space geteilt
  (`HubSync.ensureSpace(kind: 'family', familyId: …, app: 'hub')`).
  Beim ersten Verbinden lädt die App ihre lokalen Profile hoch; existiert
  schon ein Profil mit demselben `user_id`, wird zusammengeführt (lokale
  Profil-ID auf die vorhandene umschreiben).
- Jede App **liest** `profile` und `diet`; nur die App, in der der Nutzer
  das Profil bearbeitet, schreibt. Meal Prep ist die Hauptquelle für `diet`
  (Unverträglichkeiten, Allergien), Doctor Hub darf `allergies` ergänzen.
- App-Datensätze tragen `"profile": "<uuid>"` (bzw. eine Liste), nie Namen.
- UI: Profilwahl oben (Avatar-Chips), Standard ist das eigene Profil.

## 5. Lokales Datenmodell für Sync

Jede geteilte Tabelle bekommt diese Spalten (drift):

| Spalte | Typ | Bedeutung |
|---|---|---|
| `hub_hlc` | `int` | Zeitstempel der letzten Änderung (`HubSync.stamp()` / `Hlc.next()`) |
| `hub_rev` | `int`, Standard 0 | zuletzt bekannte Server-Revision (= `base_rev`) |
| `hub_dirty` | `bool`, Standard true | noch hochzuladen |
| `hub_node` | `text` | Gerät der letzten Änderung (für Gleichstand) |
| `deleted` | `bool` | Grabstein statt Löschen |

Dazu eine kleine Tabelle `hub_state(space_id PK, cursor int)` und die Uhr
(`clock.last`) in den Einstellungen.

**Regeln:**

- Jede lokale Änderung: `hub_hlc = sync.stamp()`, `hub_node = deviceId`,
  `hub_dirty = true`. Löschen setzt `deleted = true` (Zeile bleibt).
- `collection` = Tabellenname (stabil, nie umbenennen), `key` = Primärschlüssel.
- `d` = Zeile als JSON **ohne** die `hub_*`-Spalten; Beträge weiter als `int`
  Cent, Zeiten als Unix-Millis. Unbekannte Felder beim Einlesen ignorieren,
  fehlende mit Standardwerten füllen (verschiedene App-Versionen!).
- Welche Tabelle in welchen Space gehört, entscheidet die App (Tabelle § 6).
  Rein lokale Tabellen (Einstellungen, Caches, Modelle) werden nie synchronisiert.

`HubSyncAdapter` umsetzen (Muster: `MemoryAdapter` im e2e-Test):

```dart
class DriftHubAdapter implements HubSyncAdapter {
  // cursor/saveCursor → hub_state
  // pending           → alle Zeilen mit hub_dirty = true in den Tabellen dieses Space
  // localVersion      → (hub_hlc, hub_node) der Zeile
  // applyRemote       → immer hub_rev = r.rev; bei apply: Zeile aus r.data schreiben
  //                     (bzw. deleted), hub_hlc/hub_node übernehmen, hub_dirty = false
  // markPushed        → hub_rev = rev; hub_dirty = false nur wenn hub_hlc == hlc
}
```

Ablauf:

```dart
final api = HubApi(account);
final sync = HubSync(api, DriftHubAdapter(db), clock: Hlc(savedClock));
await sync.ensureSpace(kind: 'personal');                       // einmal
if (familyId != null) await sync.ensureSpace(kind: 'family', familyId: familyId);
final results = await sync.syncAll();                            // pflegt Wraps/Rotation, holt ab, lädt hoch
```

## 6. Was die Apps teilen (Vorschlag)

| App | `app` | persönlich | Familie | geteilt |
|---|---|---|---|---|
| Budget | `budget` | eigene Konten, Buchungen | Haushaltsbudget, gemeinsame Konten, Fixkosten | – |
| Fitness | `fitness` | Trainings, Körperwerte, Pläne | Familien-Challenges, gemeinsame Ziele | Trainingspartner |
| Doctor Hub | `doctor` | eigene Akte (Befunde, Dokumente als Blobs) | – | Akte eines Kindes mit beiden Eltern; Notfalldaten mit Partner |
| Haushalt | `household` | – | Aufgaben, Müllkalender, Wäsche, Putzplan | – |
| Meal Prep | `mealprep` | eigene Rezepte (optional) | Rezepte, Wochenplan, Einkaufsliste, Vorräte | – |
| Ruf durch | `stayintouch` | Kontakte-Auswahl, Verlauf | geteilte Kontakte („Oma anrufen“) **ohne** Nummern | – |
| Launcher | `launcher` | Layout-Sicherung | – | – |

Profile/Familienname/Unverträglichkeiten: `hub` (§ 4).

Haushalt hat heute einen eigenen LAN-Sync (QR, `maihh:1`). Der Hub ersetzt
ihn als Standardweg; der LAN-Sync darf als „ohne Server“-Option bleiben.

## 7. Verbinden – Abläufe in der App

**Server eintragen:** Adresse eingeben oder QR scannen → `HubApi.info(url)`
prüfen (`protocol == 1`, `crypto` enthält `mai-hub-1`).

**Neu (erstes Gerät, neues Konto):**
1. `Identity.generate()`, `HubAccount.create(server, app, handle, identity)`.
2. `HubApi.register(acc, setupCode: …)` (erster Nutzer des Servers, Code aus
   dem Server-Log) oder `inviteCode:` aus dem Einladungs-QR.
3. Sicherheitscode des Einladenden (`InviteLink.fingerprint`) mit dem
   Familienmitglied vergleichen → `account.pin(adminId, identity, verified: true)`.
4. Wiederherstellungsschlüssel anbieten: `api.setupRecovery()` → Anzeige
   zum Aufschreiben/Ausdrucken. Ohne ihn sind bei Verlust aller Geräte die
   Daten weg – deutlich sagen.

**Zweite Mai-App auf demselben Handy (Konto existiert schon):**
- App A: `api.createDeviceLink()` → Link per Intent an App B übergeben
  (`ACTION_VIEW`, `setPackage("space.mai.…")`) oder als QR für ein anderes Gerät.
- App B: `HubLink.tryParse` → `HubApi.fetchLink` → `Identity.fromSecret` →
  `HubAccount.create(…)` mit `userId` aus dem Geheimnis → `HubApi.enroll`.
- Jede App ist ein eigenes Gerät mit **App-Bindung**: das Budget-Gerät kommt
  nur an `budget`- und `hub`-Spaces.

**Wiederherstellung:** `HubApi.recover(server, handle, recoveryKey)` →
Identität → `enroll`.

**Familie:** Admin: `createFamily()`, Familienname als `family/main` in den
`hub`-Familien-Space, `createInvite(familyId, familyName: …)` → QR. Neues
Mitglied: QR scannen → registrieren oder `acceptInvite(code)`. Bestehende
Mitglieder verpacken die Schlüssel automatisch beim nächsten `syncAll()`;
bis dahin zeigt die App „Warte auf Freigabe durch ein Familienmitglied“.

**Identitätswechsel:** `IdentityChangedException` → deutliche Warnung mit
altem/neuem Sicherheitscode; erst nach Bestätigung
`acceptChangedIdentity`.

## 8. KI einbinden

Reihenfolge: **auf dem Gerät** (wo die App schon ein Modell hat, z. B.
Doctor Hub mit Gemma) → **Gateway** des Familienservers → **ohne KI**
(jede Funktion hat einen Weg ohne KI).

```dart
final ai = await api.aiInfo();          // enabled, allowed, models
if (ai['enabled'] == true && ai['allowed'] == true) {
  final json = await api.aiChat([
    {'role': 'system', 'content': 'Du planst Mahlzeiten für eine Familie. Antworte nur mit JSON.'},
    {'role': 'user', 'content': jsonEncode({'profiles': diets, 'days': 7, 'pantry': pantry})},
  ], format: weekPlanSchema, temperature: 0.4);
}
```

- Vor dem ersten Aufruf je App einmal erklären: „Die Anfrage geht im
  Klartext an euren Familienserver und wird dort nicht gespeichert.“ Schalter
  in den App-Einstellungen; Standard **aus**.
- Freigabe je App durch den Familien-Admin (`setFamilySettings(aiApps: […])`).
- Strukturierte Antworten über `format` (JSON-Schema) und Ergebnis immer
  validieren; die KI schlägt vor, der Nutzer übernimmt.
- Nur das Nötigste senden (z. B. Unverträglichkeiten statt ganzer Akte),
  keine Namen, wo Profil-Kürzel reichen.
- Zeitlimit großzügig (Standard 10 min), Fortschritt anzeigen, abbrechbar.

Ideen je App: Meal Prep – Wochenplan/Rezepte unter Berücksichtigung aller
Unverträglichkeiten, Einkaufsliste zusammenfassen; Budget – Kategorien
vorschlagen, Monatsrückblick in Worten; Fitness – Plan anpassen; Haushalt –
Aufgaben fair verteilen; Doctor Hub – Befund in einfacher Sprache (wie
bisher, lokal bevorzugt); Ruf durch – Gesprächsanlässe.

## 9. Testen

- **Prüfwerte:** Eigene Krypto (z. B. Kotlin im Launcher) gegen
  [`test-vectors.json`](test-vectors.json) testen.
- **Gegen einen echten Server:** `docker compose up -d` im Repo `app-hub`
  oder `HUB_DATA_DIR=/tmp/hub HUB_SETUP_CODE=dev go run ./cmd/mai-hub` in
  `server/`; dann `HUB_E2E_URL=http://localhost:8080 HUB_E2E_SETUP=dev dart test`.
- Sync-Logik der App mit einem In-Memory-Adapter oder drift-in-memory testen
  (zwei Geräte, gleichzeitige Änderung, Löschen, Gleichstand).
