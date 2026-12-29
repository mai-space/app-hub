# Mai Hub – Protokoll v1

Stand: Protokoll **1**, Kryptosuite **`mai-hub-1`**. Dieses Dokument ist die
verbindliche Grundlage für Server (`server/`) und alle Clients (Budget,
Fitness, Doctor Hub, Haushalt, Meal Prep, Ruf durch, Launcher). Wie eine App
das Protokoll einbindet, steht in [`CLIENT-GUIDE.md`](CLIENT-GUIDE.md);
Prüfwerte für eigene Implementierungen in [`test-vectors.json`](test-vectors.json).

Schlüsselwörter MUSS / SOLL / DARF wie in RFC 2119.

---

## 1. Grundsätze

1. **Lokal zuerst.** Jede App funktioniert vollständig ohne Server. Der Server
   ist ein Treffpunkt für verschlüsselte Änderungen, keine Datenquelle.
2. **Ende-zu-Ende-verschlüsselt.** Der Server sieht keine Inhalte – keine
   Beträge, Befunde, Rezepte, Namen von Kontakten. Er sieht nur Metadaten:
   Konten (Kürzel, öffentliche Schlüssel), Familienmitgliedschaft, welche
   App-Bereiche („Spaces“) es gibt, Größe und Zeitpunkt verschlüsselter
   Datensätze.
3. **Schlüssel gehören den Nutzern.** Private Schlüssel entstehen auf dem
   Gerät und verlassen es nur verschlüsselt (Geräte-Kopplung,
   Wiederherstellungsschlüssel).
4. **Familie als Standard.** Konten, Profile und Familien/Haushalte sind
   Grundbegriffe des Protokolls – nicht jeder App einzeln.
5. **KI ist optional** und die einzige Stelle, an der Klartext den Server
   erreicht – nur auf ausdrücklichen Wunsch, pro Anfrage, ohne Speicherung
   (§ 11).
6. **Ein Familienserver.** Ausgelegt für einige Familien und Dutzende Geräte,
   nicht für Tausende. SQLite reicht.

## 2. Begriffe

| Begriff | Bedeutung |
|---|---|
| **Konto** (`user`) | Eine Person mit Anmeldung. Hat ein *Identitäts-Schlüsselpaar*. |
| **Gerät** (`device`) | Eine App-Installation auf einem Gerät (Budget auf Handy A ist ein anderes Gerät als Fitness auf Handy A). Hat ein eigenes *Geräte-Schlüsselpaar* zur Anmeldung. |
| **Profil** (`profile`) | Eine Person, um die es in den Apps geht. Konten haben genau ein eigenes Profil; Familien können zusätzlich *verwaltete Profile* ohne Konto haben (z. B. Kinder). Profile liegen verschlüsselt im `hub`-Bereich (§ 9). |
| **Familie** (`family`) | Gruppe von Konten (Haushalt). Rollen `admin`, `member`. |
| **Space** | Verschlüsselter Datenbereich einer App: `personal` (nur ich, alle meine Geräte), `family` (alle Mitglieder einer Familie) oder `shared` (ausgewählte Konten). |
| **Space-Schlüssel** | Symmetrischer Schlüssel (32 Byte) je Space und *Epoche*; wird für jedes Mitglied mit dessen öffentlichem Schlüssel verpackt („Wrap“). |
| **Datensatz** (`record`) | Verschlüsselte Zeile eines Space; der Server kennt nur eine undurchsichtige ID, Revision und Chiffrat. |
| **Blob** | Verschlüsselte Datei (Dokument, Foto) in einem Space. |
| **App-Namensraum** (`app`) | Kennung der App, z. B. `budget`. Festgelegte Werte in § 8. |

## 3. Transport und Formate

- HTTPS (TLS terminiert vom Reverse-Proxy oder Server). Clients MÜSSEN im
  Release `https://` verlangen; `http://` nur für `localhost`/Tests.
- Alle Pfade beginnen mit `/v1`. JSON in UTF-8, `Content-Type:
  application/json`; Blobs `application/octet-stream`.
- Binärwerte in JSON: **base64url ohne Auffüllung** (im Folgenden `b64u`).
- Zeitpunkte: Unix-Sekunden (`int64`), Feldnamen enden auf `_at`.
- IDs vom Server: Präfix + 32 Hex-Zeichen, z. B. `usr_…`, `dev_…`, `fam_…`,
  `spc_…`. Clients behandeln sie als undurchsichtige Zeichenketten.
- Unbekannte Felder MÜSSEN ignoriert werden (Server wie Client). Das
  Protokoll wird nur additiv erweitert; Inkompatibles bekäme `/v2`.
- Anmeldung: `Authorization: Bearer <token>` (§ 5).

### Fehler

```json
{ "error": { "code": "conflict", "message": "menschlich lesbar" } }
```

| HTTP | `code` | Bedeutung |
|---|---|---|
| 400 | `bad_request` | Feld fehlt / falsches Format |
| 401 | `unauthorized` | Token fehlt/abgelaufen → neu anmelden (§ 5) |
| 403 | `forbidden` | Kein Zugriff (falsche App, kein Mitglied, keine Rolle) |
| 404 | `not_found` | |
| 409 | `conflict` | z. B. Kürzel vergeben, Epoche veraltet |
| 410 | `gone` | Einladung/Kopplung abgelaufen oder verbraucht |
| 413 | `too_large` | Datensatz/Blob/Stapel zu groß |
| 429 | `rate_limited` | Zu viele Anfragen (KI, Anmeldung) |
| 503 | `unavailable` | z. B. KI-Dienst nicht erreichbar oder abgeschaltet |

## 4. Kryptosuite `mai-hub-1`

| Zweck | Verfahren |
|---|---|
| Signatur | Ed25519 (RFC 8032) |
| Schlüsselvereinbarung | X25519 (RFC 7748) |
| Ableitung | HKDF-SHA256 (RFC 5869) |
| Symmetrisch | AES-256-GCM, 12-Byte-Nonce zufällig, 16-Byte-Tag |
| Hash | SHA-256 |

Alle Kontext-Zeichenketten (`info`, AAD, Signatur-Präfixe) sind ASCII ohne
abschließendes Nullbyte. `‖` heißt Aneinanderhängen von Bytes, `u64be(x)`
ist x als 8 Byte Big-Endian.

### 4.1 Symmetrische Verschlüsselung `seal_sym`

```
seal_sym(key, plaintext, aad) = nonce(12) ‖ AES-256-GCM(key, nonce, plaintext, aad)   // inkl. Tag(16)
```

### 4.2 Verpacken für einen öffentlichen Schlüssel `seal_pk`

Für Space-Schlüssel und Ähnliches (ähnlich HPKE Base-Mode, aber fest):

```
(esk, epk)  = neues X25519-Schlüsselpaar (nur für diese Nachricht)
shared      = X25519(esk, recipient_enc_pk)
key         = HKDF-SHA256(ikm = shared, salt = epk ‖ recipient_enc_pk,
                          info = "mai-hub-1/seal|" ‖ context, L = 32)
seal_pk     = epk(32) ‖ seal_sym(key, plaintext, aad = context)
```

`context` ist je Verwendung festgelegt (§ 7.3). Ein `shared` aus lauter
Nullbytes MUSS abgelehnt werden.

### 4.3 Identität und Fingerabdruck

Jedes Konto hat ein **Identitäts-Schlüsselpaar**, auf dem Gerät erzeugt:

- `sign` – Ed25519 (signiert Geräte-Zertifikate und Schlüssel-Wraps),
- `enc` – X25519 (empfängt Space-Schlüssel).

Öffentlich: `identity = { "sign_pk": b64u, "enc_pk": b64u }`.

**Sicherheitscode** (zum Vergleichen von Person zu Person, im QR-Code der
Einladung):

```
fp = SHA-256("mai-hub-1/fingerprint" ‖ sign_pk ‖ enc_pk)[0..20]
Anzeige: Base32 (RFC 4648, ohne Auffüllung, Großbuchstaben), in 8 Vierergruppen: "ABCD EFGH …"
```

Clients MÜSSEN die Identität anderer Konten beim ersten Kontakt merken
(TOFU) und bei Änderung laut warnen und keine Schlüssel mehr an diese
Identität verpacken, bis der Nutzer bestätigt. Einladungen per QR übertragen
den Sicherheitscode und heben die Prüfung damit auf „verifiziert“.

### 4.4 Geräte-Schlüssel und Zertifikat

Jedes Gerät (= App-Installation) erzeugt ein eigenes Ed25519-Paar `device`.
Damit meldet es sich an; die Identität bestätigt es:

```
cert_msg = "mai-hub-1/device-cert" ‖ 0x00 ‖ device_pk(32) ‖ u64be(issued_at) ‖ app_utf8
cert     = Ed25519.sign(identity.sign_sk, cert_msg)
```

`issued_at` darf höchstens 10 Minuten vor/nach der Serverzeit liegen; `app`
ist der App-Namensraum des Geräts (§ 8) oder `*`. Der Server prüft das
Zertifikat bei Registrierung und Aufnahme (§ 6) und lehnt Schlüssel
widerrufener Geräte für immer ab.

### 4.5 Wiederherstellungsschlüssel

32 zufällige Bytes, angezeigt als Base32 in Vierergruppen (Ausdruck/Notiz für
den Nutzer). Daraus:

```
rec_auth_seed = HKDF(ikm = rk, salt = "", info = "mai-hub-1/recovery-auth", L = 32)  → Ed25519-Seed
rec_enc_key   = HKDF(ikm = rk, salt = "", info = "mai-hub-1/recovery-enc",  L = 32)
bundle        = seal_sym(rec_enc_key, identity_secret_json, aad = "mai-hub-1/recovery|" ‖ user_id)
```

### 4.6 Identitäts-Geheimnis (für Kopplung und Wiederherstellung)

```json
{ "v": 1, "user_id": "usr_…", "handle": "alex", "server": "https://hub.example",
  "sign_sk": "<b64u Ed25519-Seed, 32 Byte>", "enc_sk": "<b64u X25519, 32 Byte>" }
```

## 5. Anmeldung (Challenge/Response)

```
POST /v1/auth/challenge      { "device_pk": b64u }
→ 200 { "challenge": b64u(32), "expires_at": int }          // 2 Minuten gültig, einmalig

POST /v1/auth/token          { "device_pk": b64u, "challenge": b64u, "signature": b64u }
   signature = Ed25519.sign(device_sk, "mai-hub-1/auth" ‖ 0x00 ‖ challenge)
→ 200 { "token": "…", "expires_at": int, "user_id": "usr_…", "device_id": "dev_…", "app": "budget" }
```

Der Token gilt 30 Tage (Server-Einstellung). Auf `401` holt der Client still
einen neuen. Der Server speichert nur `SHA-256(token)`.

**App-Bindung:** Ein Token darf nur Spaces seines eigenen App-Namensraums
und des gemeinsamen Namensraums `hub` lesen und schreiben (Gerät mit `app =
"*"`: alle). Familien-, Konto- und KI-Endpunkte stehen jedem Gerät offen.

`POST /v1/auth/logout` löscht den aktuellen Token.

## 6. Konten und Geräte

### 6.1 Serverinfo (ohne Anmeldung)

```
GET /v1/info → { "server": "mai-hub", "version": "0.1.0", "protocol": 1,
                 "crypto": ["mai-hub-1"], "registration": "invite",
                 "needs_setup": false, "ai": { "enabled": true },
                 "limits": { "record_bytes": 262144, "batch": 500, "blob_bytes": 52428800 } }
GET /healthz → 200 "ok"
```

### 6.2 Registrierung

```
POST /v1/accounts
{ "handle": "alex",                       // ^[a-z0-9][a-z0-9._-]{1,31}$, serverweit eindeutig
  "identity": { "sign_pk": b64u, "enc_pk": b64u },
  "device": { "pk": b64u, "name": "Pixel 9", "platform": "android", "app": "budget",
              "issued_at": int, "cert": b64u },
  "setup_code": "…"   // ODER
  "invite_code": "…" }
→ 201 { "user_id", "device_id", "token", "expires_at", "families": [ … ] }
```

Zulassung (`HUB_REGISTRATION`):

- Ohne Konten auf dem Server ist nur Registrierung mit `setup_code` möglich
  (Umgebungsvariable `HUB_SETUP_CODE` oder beim Start einmalig ins Log
  geschrieben). Dieses Konto wird **Server-Admin**.
- `invite` (Standard): nur mit gültigem `invite_code` (Familien- oder
  Server-Einladung, § 7.2). Familien-Einladungen fügen das Konto sofort der
  Familie hinzu.
- `open`: jeder darf sich registrieren (nur für geschlossene Netze).

### 6.3 Konto

```
GET    /v1/account  → { "user_id", "handle", "identity", "is_admin", "created_at",
                        "devices": [ { "device_id", "name", "platform", "app", "created_at", "last_seen_at", "current": bool } ] }
DELETE /v1/account                      // löscht Konto, Geräte, eigene Wraps; verlässt Familien
DELETE /v1/devices/{device_id}          // eigenes Gerät widerrufen (Schlüssel bleibt gesperrt)
GET    /v1/users/{user_id}  → { "user_id", "handle", "identity" }   // nur für Konten, mit denen man eine Familie/einen Space teilt
```

### 6.4 Weiteres Gerät aufnehmen (`enroll`)

Wer das Identitäts-Geheimnis besitzt (durch Kopplung § 6.5 oder
Wiederherstellung § 6.6), nimmt ein neues Gerät ohne Token auf – das
Zertifikat beweist den Besitz:

```
POST /v1/devices/enroll
{ "user_id": "usr_…", "device": { "pk", "name", "platform", "app", "issued_at", "cert" } }
→ 201 { "device_id", "token", "expires_at" }
```

### 6.5 Kopplung (zweites Gerät oder zweite Mai-App)

Gerät A (angemeldet) erzeugt `link_secret` (32 Byte) und lädt das
Identitäts-Geheimnis verschlüsselt hoch:

```
key    = HKDF(ikm = link_secret, salt = "", info = "mai-hub-1/link", L = 32)
bundle = seal_sym(key, identity_secret_json, aad = "mai-hub-1/link")

POST /v1/links  { "bundle": b64u }          → 201 { "link_id", "expires_at" }   // 10 Minuten, einmal abrufbar
GET  /v1/links/{link_id}   (ohne Anmeldung) → 200 { "bundle": b64u }  | 410
```

A zeigt den **Kopplungs-Link** als QR-Code oder übergibt ihn per Android-Intent
direkt an eine andere Mai-App auf demselben Gerät:

```
maihub:1/link?s=<Server-URL>&l=<link_id>&k=<b64u link_secret>
```

B ruft ab, entschlüsselt, löscht `link_secret` und registriert sich mit
§ 6.4. Der Server sieht `link_secret` nie.

### 6.6 Wiederherstellung (alle Geräte verloren)

```
PUT  /v1/account/recovery  { "auth_pk": b64u, "bundle": b64u }   // angemeldet; ersetzt den alten Stand
POST /v1/recovery/challenge { "handle" }                         → { "challenge", "expires_at" }
POST /v1/recovery/fetch     { "handle", "challenge", "signature" }
   signature = Ed25519.sign(rec_auth_sk, "mai-hub-1/recovery" ‖ 0x00 ‖ challenge)
→ 200 { "user_id", "bundle" }
```

Danach `enroll` (§ 6.4). Ohne Wiederherstellungsschlüssel und ohne Gerät sind
die Daten verloren – das ist gewollt (Ende-zu-Ende).

## 7. Familien

### 7.1 Familie

```
POST   /v1/families                         { }  → 201 { "family_id", … }   // Ersteller wird admin
GET    /v1/families                         → { "families": [ Family ] }
GET    /v1/families/{fid}                   → Family
DELETE /v1/families/{fid}                   // nur admin; löscht auch Familien-Spaces
DELETE /v1/families/{fid}/members/{uid}     // admin entfernt jemanden; jeder darf sich selbst entfernen
PATCH  /v1/families/{fid}/members/{uid}     { "role": "admin" | "member" }   // nur admin
PUT    /v1/families/{fid}/settings          { "ai_apps": ["mealprep", "doctor"] }   // nur admin

Family = { "family_id", "created_at", "role": "<meine Rolle>",
           "settings": { "ai_apps": [ … ] },
           "members": [ { "user_id", "handle", "role", "identity", "joined_at" } ] }
```

Der Familienname, Bilder und Profile liegen **verschlüsselt** im
`hub`-Familien-Space (§ 9) – nicht auf dem Server. Es bleibt immer
mindestens ein `admin`; der letzte admin kann nur die ganze Familie löschen.

### 7.2 Einladungen

```
POST /v1/families/{fid}/invites  { "role": "member", "max_uses": 1, "ttl_hours": 72 }   // nur admin
→ 201 { "code": "…", "expires_at" }
GET  /v1/families/{fid}/invites  → { "invites": [ { "code_hint", "role", "uses", "max_uses", "expires_at" } ] }
POST /v1/invites/accept          { "code" }  → Family        // angemeldetes Konto tritt bei
POST /v1/admin/invites           { "max_uses", "ttl_hours" }   // Server-Admin: Registrierung ohne Familie
```

Einladungs-Link (QR):

```
maihub:1/invite?s=<Server-URL>&i=<code>&fp=<Sicherheitscode des Einladenden, ohne Leerzeichen>&n=<Familienname, optional>
```

Der Name steht nur im QR-Code (Klartext für den Beitretenden), nicht auf dem
Server. Nach dem Beitritt prüft der Client `fp` gegen die Identität des
einladenden admins und markiert sie als verifiziert.

### 7.3 Spaces

```
POST /v1/spaces
{ "app": "budget", "kind": "personal" | "family" | "shared",
  "family_id": "fam_…",             // Pflicht bei family; bei shared optional (Mitglieder müssen dann in der Familie sein)
  "members": [ "usr_…" ],           // nur shared; der Ersteller ist immer Mitglied
  "wraps": [ Wrap ],                // Epoche 1; MUSS den Ersteller enthalten
  "meta": b64u }                    // optional, seal_sym(space_key, json, aad = "mai-hub-1/meta|" ‖ space_id)  – nachträglich per PATCH
→ 201 Space

GET    /v1/spaces?app=budget        → { "spaces": [ Space ] }    // alle Spaces, in denen ich Mitglied bin
GET    /v1/spaces/{sid}             → Space
PATCH  /v1/spaces/{sid}             { "meta": b64u }
DELETE /v1/spaces/{sid}             // personal: Besitzer; family: Familien-admin; shared: Ersteller
POST   /v1/spaces/{sid}/members     { "user_id" }      // shared: Ersteller fügt hinzu
DELETE /v1/spaces/{sid}/members/{uid}

Space = { "space_id", "app", "kind", "family_id", "owner_id", "created_at",
          "epoch": 3,                       // aktuelle Schlüssel-Epoche
          "seq": 1042,                      // höchste Revision
          "meta": b64u | null,
          "members": [ { "user_id", "handle" } ],
          "missing_wraps": [ "usr_…" ],     // Mitglieder ohne Wrap der aktuellen Epoche
          "rotation_needed": false }        // true, nachdem jemand entfernt wurde
```

Mitgliedschaft in `family`-Spaces ergibt sich **immer** aus der Familie. Die
Space-ID MUSS vor dem Verschlüsseln bekannt sein; deshalb schickt der Client
bei `POST /v1/spaces` zusätzlich `"space_id"` (vom Client erzeugt: `spc_` +
32 Hex aus Zufall). Der Server lehnt Kollisionen mit `409` ab.

**Eindeutigkeit:** Je App gibt es höchstens **einen** `personal`-Space pro
Konto und **einen** `family`-Space pro Familie; `shared`-Spaces beliebig
viele. Legen zwei Geräte gleichzeitig an, bekommt das zweite `409` mit
`"existing_space_id"` im Fehlerobjekt und verwendet diesen.

**Wrap** – ein verpackter Space-Schlüssel für einen Empfänger:

```
context   = "mai-hub-1/space-key|" ‖ space_id ‖ "|" ‖ decimal(epoch) ‖ "|" ‖ recipient_user_id
wrapped   = seal_pk(recipient.enc_pk, space_key[epoch], context)
sig_msg   = "mai-hub-1/wrap" ‖ 0x00 ‖ context ‖ 0x00 ‖ wrapped
Wrap      = { "user_id": recipient, "epoch": int, "wrapped": b64u, "signer_id": "usr_…", "signature": b64u(Ed25519(signer.sign_sk, sig_msg)) }
```

Der Empfänger MUSS prüfen, dass `signer_id` Mitglied des Space ist und die
Signatur zu dessen (gemerkter) Identität passt.

```
GET  /v1/spaces/{sid}/keys          → { "wraps": [ Wrap ] }   // meine Wraps, alle Epochen
POST /v1/spaces/{sid}/keys          { "wraps": [ Wrap ] }     // für Mitglieder in missing_wraps; nur aktuelle oder ältere Epochen
POST /v1/spaces/{sid}/rotate        { "epoch": aktuelle+1, "wraps": [ Wrap… für ALLE Mitglieder ] }  → Space
```

**Neue Mitglieder:** Jeder Client, der einen Space mit `missing_wraps` sieht,
SOLL – sofern er die Identität des neuen Mitglieds kennt (TOFU/verifiziert) –
**alle Epochen** für dieses Mitglied verpacken und hochladen. So kann es auch
alte Datensätze lesen.

**Entfernen:** Nach dem Entfernen eines Mitglieds setzt der Server
`rotation_needed = true` und entzieht sofort den Zugriff. Der nächste Client
mit Schreibzugriff MUSS rotieren: neuer Zufallsschlüssel, Epoche +1, Wraps
für alle verbleibenden Mitglieder. Danach schreiben alle mit der neuen
Epoche; Schreibversuche mit älterer Epoche werden mit `409 stale_epoch`
abgelehnt (`code` = `conflict`, `message` beginnt mit `stale_epoch`). Alte
Datensätze bleiben unter ihrer Epoche lesbar; Clients DÜRFEN sie beim
nächsten Bearbeiten neu verschlüsseln.

## 8. App-Namensräume

| `app` | App | Inhalt (Beispiele) |
|---|---|---|
| `hub` | gemeinsam | Profile, Familienname, Avatare, Unverträglichkeiten (§ 9) |
| `budget` | Mai Budget Planer | Konten, Buchungen, Budgets |
| `fitness` | Fitness | Trainings, Pläne, Körperwerte |
| `doctor` | Mai Doctor Hub | Befunde, Medikamente, Dokumente (Blobs) |
| `household` | Mai Household | Aufgaben, Müllkalender, Wäsche, Putzplan |
| `mealprep` | Meal Prep | Rezepte, Essensplan, Einkaufsliste, Vorräte |
| `stayintouch` | Ruf durch | Kontakte-Vorschläge, Verlauf (ohne Telefonnummern im Familien-Space) |
| `launcher` | Mai Launcher | Layout-Sicherung (persönlich) |

Neue Werte: `^[a-z][a-z0-9_-]{1,31}$`; nur ergänzen, nie umbenennen.

## 9. Gemeinsamer Namensraum `hub` (Profile)

Jedes Konto hat einen **persönlichen `hub`-Space**, jede Familie genau einen
**`hub`-Familien-Space** (angelegt vom Ersteller der Familie). Sammlungen
(Feld `c` im Klartext, § 10.2):

| Sammlung | Schlüssel `k` | Inhalt `d` |
|---|---|---|
| `family` | `"main"` | `{ "name": "Familie Beispiel", "color": "#4A7" }` |
| `profile` | Profil-ID (UUID) | `{ "name", "short", "color", "avatar_blob", "birth_year", "user_id": "usr_…" \| null, "managed_by": ["usr_…"], "kind": "adult" \| "child" \| "pet" }` |
| `diet` | Profil-ID | `{ "intolerances": ["lactose"], "allergies": ["peanut"], "diet": "vegetarian", "dislikes": ["Koriander"], "notes": "" }` |
| `pref` | `"<app>"` | App-spezifische, familienweite Voreinstellungen |

Regeln:

- Jede App liest Profile aus dem Familien-`hub`-Space (wenn vorhanden) und
  zeigt eine Profilauswahl („Für wen?“). Ohne Server legt die App Profile im
  lokalen `hub`-Bestand an und lädt sie hoch, sobald gekoppelt.
- Das eigene Profil eines Kontos hat `user_id` gesetzt; **verwaltete Profile**
  (`user_id = null`) dürfen alle in `managed_by` bearbeiten.
- Datensätze in App-Spaces verweisen auf Profile über die Profil-ID
  (`"profile": "<uuid>"`), nie über Namen.
- Codes für `intolerances`/`allergies` (erweiterbar, nur ergänzen): `gluten`,
  `lactose`, `fructose`, `histamine`, `sorbitol`, `peanut`, `tree_nut`,
  `egg`, `fish`, `shellfish`, `soy`, `sesame`, `celery`, `mustard`, `lupin`,
  `sulphite`, `mollusc` (EU-14 + häufige Unverträglichkeiten). `diet`:
  `omnivore`, `vegetarian`, `vegan`, `pescatarian`.

## 10. Synchronisation

### 10.1 Modell

Ein Space ist eine Menge von Datensätzen `(id → {rev, epoch, deleted,
ciphertext})`. Der Server vergibt je Space eine streng steigende `seq`; jede
angenommene Schreiboperation setzt `rev = ++seq`. Gelöscht wird nur als
Grabstein (`deleted = true`, Chiffrat bleibt mit der Löschzeit).

**Bedingtes Schreiben:** Jede Änderung nennt `base_rev` – die Revision, die
der Client zuletzt vom Server kannte (`0` = neu). Weicht sie ab, schreibt der
Server nicht, sondern liefert den aktuellen Stand zurück. Der Client führt
zusammen (§ 10.4) und schickt erneut. So geht nie eine Änderung verloren,
obwohl der Server nichts entschlüsseln kann.

### 10.2 Datensatz

```
record_id_key = HKDF(ikm = space_key[1], salt = "", info = "mai-hub-1/record-id|" ‖ space_id, L = 32)
id            = b64u( HMAC-SHA256(record_id_key, c ‖ "/" ‖ k)[0..16] )      // 22 Zeichen
aad           = "mai-hub-1/record|" ‖ space_id ‖ "|" ‖ id ‖ "|" ‖ decimal(epoch)
ciphertext    = seal_sym(space_key[epoch], plaintext_json, aad)
```

Die ID ist deterministisch: zwei Geräte, die denselben eingebauten Eintrag
anlegen, landen beim selben Datensatz. Der Server erfährt weder Tabelle noch
Schlüssel.

Klartext (JSON, UTF-8):

```json
{ "v": 1,
  "c": "transaction",          // Sammlung (≈ Tabelle), app-spezifisch
  "k": "7b0e…",                // lokaler Schlüssel (≈ Primärschlüssel)
  "hlc": 1735510000000123,     // hybride Uhr, siehe 10.3
  "node": "dev_…",             // Gerät, das zuletzt geändert hat
  "by": "usr_…",               // Konto, das zuletzt geändert hat
  "del": false,
  "d": { … } }                 // Inhalt; bei del=true leer
```

Grenzen: Chiffrat ≤ `limits.record_bytes` (Standard 256 KiB). Größeres
gehört in Blobs.

### 10.3 Hybride Uhr (HLC)

`hlc` ist eine `int64`: `(unix_millis << 16) | counter`. Lokal:
`hlc = max(prev + 1, now_ms << 16)`; beim Empfang: `prev = max(prev,
remote_hlc)`. (Gleiches Verfahren wie der LAN-Sync in Mai Household.)
Die Werte liegen über 2^53 – als 64-Bit-Ganzzahl verarbeiten (Dart `int`,
Kotlin `Long`), nie als Gleitkommazahl.

### 10.4 Zusammenführen

Standard: **Last-Writer-Wins je Datensatz**. Größeres `hlc` gewinnt; bei
Gleichstand das lexikografisch größere `node`. Apps DÜRFEN pro Sammlung
feiner zusammenführen (z. B. Felder einzeln, Mengen vereinigen), MÜSSEN dabei
aber auf allen Geräten zum selben Ergebnis kommen.

### 10.5 Hochladen

```
POST /v1/spaces/{sid}/push
{ "changes": [ { "id": "…", "base_rev": 0, "epoch": 3, "deleted": false, "ciphertext": b64u } ] }   // ≤ limits.batch
→ 200 { "seq": 1050,
        "results": [ { "id": "…", "status": "ok", "rev": 1043 },
                     { "id": "…", "status": "conflict",
                       "current": { "rev": 1001, "epoch": 3, "deleted": false, "ciphertext": b64u } } ] }
```

Jede Änderung wird einzeln angenommen oder abgelehnt (keine Gesamttransaktion).
`"current": null` bei einem Konflikt heißt: der Datensatz existiert auf dem
Server nicht (mehr) – mit `base_rev = 0` erneut senden. Eine ID darf je
Stapel nur einmal vorkommen.
`epoch` MUSS die aktuelle Epoche sein (sonst `409 stale_epoch` für den
ganzen Stapel).

### 10.6 Abholen

```
GET /v1/spaces/{sid}/changes?since=1000&limit=500
→ 200 { "changes": [ { "id", "rev", "epoch", "deleted", "ciphertext", "updated_at" } ],
        "next": 1042,          // als nächstes since verwenden
        "more": false }
```

Sortiert nach `rev`. Ein Datensatz erscheint nur mit seinem neuesten Stand.

### 10.7 Ablauf beim Client (Kurzfassung)

1. `GET /v1/spaces?app=<app>` → neue Spaces / `missing_wraps` /
   `rotation_needed` behandeln, eigene Wraps holen.
2. Je Space: abholen ab gespeichertem `since`, entschlüsseln, zusammenführen,
   `since = next` speichern (erst nach dem lokalen Commit).
3. Lokale Änderungen mit `base_rev` hochladen; Konflikte zusammenführen und
   wiederholen.
4. Live-Meldungen (§ 10.9) oder periodisch (Android: WorkManager, z. B. alle
   30 min) erneut.

### 10.8 Blobs

```
PUT    /v1/spaces/{sid}/blobs/{blob_id}   Body: Chiffrat (octet-stream)  → 201 { "blob_id", "size" }
GET    /v1/spaces/{sid}/blobs/{blob_id}   → Chiffrat
DELETE /v1/spaces/{sid}/blobs/{blob_id}
```

`blob_id`: vom Client, 16 Zufallsbytes als b64u. Inhalt:
`seal_sym(blob_key, datei, aad = "mai-hub-1/blob|" ‖ space_id ‖ "|" ‖ blob_id)`
mit einem eigenen Zufallsschlüssel `blob_key`, der nur im (verschlüsselten)
Datensatz steht, der auf den Blob verweist. Blobs sind unveränderlich; neue
Version = neue ID.

### 10.9 Live-Meldungen

```
GET /v1/events     (Server-Sent Events, Accept: text/event-stream)

event: space     data: {"space_id":"spc_…","seq":1050}
event: keys      data: {"space_id":"spc_…"}        // neue Wraps / Rotation nötig / Mitglieder geändert
event: family    data: {"family_id":"fam_…"}       // Mitglieder/Einstellungen geändert
: ping                                             // alle 25 s
```

Gefiltert nach App-Bindung des Tokens. Kein Push-Dienst von Dritten (kein
FCM) – Hintergrund-Sync per WorkManager.

## 11. KI-Gateway (optional)

Der Server kann Anfragen an ein **lokales** Sprachmodell weiterreichen
(Standard: Ollama mit **Gemma 4**, Modell `gemma4`). Das ist die einzige
Funktion, bei der Klartext den Server erreicht:

- Nur auf ausdrückliche Aktion des Nutzers, nie im Hintergrund.
- Der Server speichert und protokolliert **keine** Inhalte, nur Zähler
  (Anfragen, Tokens je Konto und App).
- Die Familie (admin) gibt KI je App frei (`settings.ai_apps`); zusätzlich
  begrenzt der Server per `HUB_AI_APPS`. Apps zeigen vor der ersten Nutzung,
  dass Daten an den Familienserver gehen.
- Wo es reicht, SOLLEN Apps **auf dem Gerät** rechnen (z. B. Doctor Hub mit
  Gemma auf dem Gerät) und das Gateway nur als Alternative anbieten.

```
GET /v1/ai → { "enabled": true, "default_model": "gemma4",
               "models": [ { "id": "gemma4", "vision": true } ],
               "allowed": true }        // für meine App in mindestens einer meiner Familien freigegeben

POST /v1/ai/chat
{ "app": "mealprep",                    // MUSS der App des Tokens entsprechen (außer "*")
  "family_id": "fam_…",                 // optional; sonst reicht Freigabe in irgendeiner Familie
  "model": "gemma4",                    // optional
  "messages": [ { "role": "system" | "user" | "assistant", "content": "…", "images": [ b64 ] } ],
  "format": { …JSON-Schema… },          // optional: Antwort als JSON nach Schema
  "options": { "temperature": 0.4, "max_tokens": 1024 } }
→ 200 { "model": "gemma4", "message": { "role": "assistant", "content": "…" },
        "usage": { "prompt_tokens": 312, "completion_tokens": 540 }, "duration_ms": 8123 }
```

Fehler: `403` (nicht freigegeben), `429` (Grenze je Konto, Standard 30/min),
`503` (KI aus oder Modell nicht erreichbar). Antworten können auf CPU
Minuten dauern – Clients setzen großzügige Zeitlimits (≥ 5 min) und zeigen
Fortschritt.

`"stream": true` ist für v1 reserviert (noch nicht unterstützt).

## 12. Administration

```
GET    /v1/admin/users            → { "users": [ { "user_id", "handle", "is_admin", "created_at", "devices": n } ] }
DELETE /v1/admin/users/{uid}
POST   /v1/admin/invites          { "max_uses", "ttl_hours" } → { "code", "expires_at" }
GET    /v1/admin/stats            → { "users", "families", "spaces", "records", "blob_bytes", "ai_requests" }
```

Nur Server-Admins. Kein Endpunkt liefert Inhalte – es gibt keine.

## 13. Bedrohungsmodell (kurz)

| Angreifer | Sieht | Kann nicht |
|---|---|---|
| Server/Betreiber, gestohlene Sicherung | Kürzel, öffentliche Schlüssel, Familien, Spaces, Größen, Zeiten, KI-Anfragen *während* der Verarbeitung | Inhalte lesen; Inhalte unbemerkt fälschen (AEAD + AAD bindet an Space/ID/Epoche) |
| Böswilliger Server | – | Fremde Schlüssel unterschieben, ohne dass sich der Sicherheitscode ändert (TOFU-Warnung, QR-Prüfung) |
| Entferntes Familienmitglied | Alte Daten, die es schon hatte | Neues lesen (Zugriff sofort weg, Rotation) |
| Dieb eines Geräts | Was auf dem Gerät entsperrt ist | Nach Widerruf weiter synchronisieren |

Bekannte Grenzen v1: Der Server kann Datensätze zurückhalten oder alte
Stände erneut ausliefern (Rollback); Clients erkennen Rückschritte der
`seq` und warnen. Metadaten (wer hat wann wie viel geändert) sind sichtbar.

## 14. Änderungen an diesem Dokument

Nur additiv (neue Felder, Endpunkte, Sammlungen, Codes). Jede Änderung mit
Eintrag hier:

- **v1 (2026-12)** – erste Fassung.
