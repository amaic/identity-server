# Identity Server

Ein ASP.NET-Core-Dienst für die registrierungsfreie Anforderung einer
Identitätsbestätigung. Client-Anwendungen werden nicht beim Identity Server
registriert. Stattdessen wird jede Authentifizierungstransaktion an genau eine
Ressource gebunden, deren HTTPS-Domäne zuvor verifiziert wurde.

## Funktionsumfang

- Benutzerregistrierung mit gehashten Passwörtern
- Registrierung und Domain-Verifizierung von Ressourcen
- kurzlebige, zweikanalige Authentifizierungstransaktionen
- Anmeldung und ausdrückliche Zustimmung des Benutzers im Browser
- einmalige Ausgabe eines ressourcengebundenen Access Tokens und einer davon
  getrennten Identitätsbestätigung
- OAuth-Authorization-Server-Metadaten und JWKS-Endpunkt

Der Server implementiert einen eigenen OAuth-Extension-Grant
(`urn:identity-server:oauth:grant-type:identity`). Er ist kein vollständiger
OpenID-Connect-Provider: Es gibt beispielsweise keinen Authorization-Code-Flow,
keine Clientregistrierung, keine Scopes und keine Refresh Tokens.

## Architektur und Ablauf

1. Eine Ressource wird mit HTTPS-Domäne und eindeutigem Namen registriert. Der
   Server erstellt eine Challenge und ein einmalig ausgegebenes
   Verwaltungsgeheimnis.
2. Der Betreiber veröffentlicht die Challenge unter
   `https://<domain>/.well-known/identity-server/resource-domain-verification`
   als JSON, zum Beispiel `{"challenge":"<challenge>"}`. Anschließend wird die
   Verifizierung über die Management-API ausgelöst. Eine erfolgreiche
   Verifizierung gilt 30 Tage.
3. Eine nicht registrierte Client-Anwendung startet eine Transaktion für die
   Audience dieser aktiven Ressource. Sie erhält eine Transaktions-ID, einen
   Benutzercode und ein separates Abrufgeheimnis.
4. Der Benutzer öffnet die vollständige Verifizierungs-URL, meldet sich an und
   bestätigt oder lehnt die angezeigte Ressource ab.
5. Die Anwendung fragt den Token-Endpunkt mit Transaktions-ID und
   Abrufgeheimnis ab. Nach Zustimmung wird das Ergebnis genau einmal
   ausgegeben. Der Abruf erfolgt über den Client-Kanal; das Abrufgeheimnis darf
   nicht an den Browser weitergegeben werden.

Eine Transaktion läuft nach fünf Minuten ab. Der Token-Endpunkt antwortet bis
zur Zustimmung mit `authorization_pending`; die vorgesehene Abfragepause
beträgt fünf Sekunden.

## Voraussetzungen

- .NET 10 SDK
- PostgreSQL 17 (lokal oder über Aspire)
- Docker, wenn die Integrationstests mit Testcontainers ausgeführt werden
- Aspire CLI, wenn die Anwendung über den AppHost gestartet werden soll

## Lokal starten

### Mit Aspire

Der AppHost startet PostgreSQL mit persistentem Datenvolume und den
Identity-Server. Er übergibt den Datenbankzugang und setzt den Issuer auf den
HTTPS-Endpunkt des Dienstes.

```bash
aspire start
```

Die Endpunkte und den Zustand der Ressourcen zeigt:

```bash
aspire describe
```

Zum Beenden:

```bash
aspire stop
```

### Direkt starten

Der Server benötigt PostgreSQL und die Umgebungsvariable
`ConnectionStrings__identitydb`. Im Development-Modus werden Signatur- und
Verschlüsselungsschlüssel beim Start im Arbeitsspeicher erzeugt; sie sind nicht
für dauerhafte oder produktive Verwendung gedacht.

```bash
export ConnectionStrings__identitydb='Host=localhost;Port=5432;Database=identitydb;Username=<user>;Password=<password>'
export Identity__Issuer='https://localhost:7057'
dotnet run --project src/IdentityServer.Server/IdentityServer.Server.csproj --launch-profile https
```

Der Issuer muss eine HTTPS-URL auf Root-Ebene sein, ohne Pfad, Query oder
Fragment. EF-Core-Migrationen werden beim Anwendungsstart automatisch
angewendet. Lokal ist der HTTPS-Endpunkt gemäß Launch-Profil
`https://localhost:7057`.

## Konfiguration

| Schlüssel | Zweck |
|---|---|
| `ConnectionStrings:identitydb` | PostgreSQL-Verbindung; erforderlich |
| `Identity:Issuer` | HTTPS-Root-URL des Identity Servers |
| `Identity:SigningKeyPath` | PEM-Datei mit privatem RSA-Signaturschlüssel; außerhalb von Development erforderlich, mindestens 3072 Bit |
| `Identity:EncryptionKeyPath` | PEM-Datei mit privatem RSA-Verschlüsselungsschlüssel; außerhalb von Development erforderlich, mindestens 2048 Bit |
| `Identity:AdditionalSigningKeyPaths:0`, `:1`, ... | Optionale zusätzliche private RSA-Signaturschlüssel, deren öffentliche Schlüssel für die Schlüsselrotation im JWKS veröffentlicht werden |

Schlüsseldateien und Datenbankzugänge müssen außerhalb des Quellcodes sicher
bereitgestellt werden. In Development werden Signaturschlüssel bei jedem
Neustart neu erzeugt; bereits ausgestellte Tokens lassen sich nach einem
Neustart daher nicht mehr mit dem neuen Development-Schlüssel prüfen.

## HTTP-Schnittstellen

Alle Pfade sind relativ zum konfigurierten Issuer.

### Webseiten

Für Menschen gibt es Browser-Seiten, die dieselbe Logik wie die API nutzen
(CSRF-Schutz und Rate-Limits inklusive):

- `GET /` – Startseite
- `GET|POST /register` – Konto erstellen (optional mit `?user_code=…`, um danach
  zur Anmeldung der laufenden Transaktion zurückzukehren)
- `GET|POST /resources/register` – Ressource registrieren; zeigt Challenge und
  einmalig das Verwaltungsgeheimnis
- `GET|POST /resources/verify` – Domänenverifizierung mit Ressourcen-ID und
  Verwaltungsgeheimnis auslösen

Die JSON-Endpunkte unten bleiben unverändert für die Automatisierung bestehen.

### Konten

`POST /users` legt ein Konto an:

```json
{
  "userName": "alice",
  "password": "mindestens-12-Zeichen"
}
```

Der Benutzername muss 3 bis 64 Zeichen lang sein und darf Buchstaben, Ziffern,
Punkt, Unterstrich und Bindestrich enthalten. Passwörter müssen 12 bis 256
Zeichen lang sein. Erfolg liefert `201 Created`; ein bereits verwendeter
Benutzername liefert `409 Conflict`.

### Ressourcen

- `POST /resources` mit JSON `{ "domainUrl": "https://api.example.org", "name": "orders" }`
  registriert eine Ressource. Es werden nur HTTPS-Domänen ohne abweichenden
  Port, Pfad, Query oder Fragment akzeptiert. Die Antwort enthält unter anderem
  `resource_id`, `audience`, `challenge` und `management_secret`.
- `POST /resources/{id}/verification-challenges` erstellt mit dem
  Managementgeheimnis eine neue Challenge.
- `POST /resources/{id}/verification` löst die HTTPS-Domain-Verifizierung aus.
- `GET /resources/{id}` liefert den Status.
- `DELETE /resources/{id}` widerruft die Ressource.

Für die Verwaltungsendpunkte ist
`Authorization: Bearer <management_secret>` erforderlich. Das
Managementgeheimnis wird nur bei der Registrierung ausgegeben; sicher
aufbewahren. Die Audience wird kanonisch aus der Domain und dem Ressourcennamen
gebildet, zum Beispiel `https://api.example.org/resources/orders`.

Bei der Challenge-Prüfung löst der Server die Domain auf und verbindet sich
nur mit öffentlichen IP-Adressen. Redirects werden nicht verfolgt; die Antwort
muss innerhalb von fünf Sekunden HTTP 200 mit einem JSON-Objekt enthalten, das
ausschließlich das String-Feld `challenge` hat.

### Authentifizierungstransaktion

`POST /identity/transactions` erwartet Formulardaten und eine aktive Audience:

```bash
ISSUER='https://localhost:7057'
curl -X POST "$ISSUER/identity/transactions" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'resource=https://api.example.org/resources/orders'
```

Die Antwort enthält `transaction_id`, `user_code`,
`verification_uri_complete`, `transaction_secret`, `expires_in` und `interval`.
Die vollständige URL wird im Browser geöffnet. Nur der Client bewahrt
`transaction_id` und `transaction_secret` auf und verwendet sie für das
Polling.

`POST /oauth/token` erwartet Formulardaten:

```text
grant_type=urn:identity-server:oauth:grant-type:identity
transaction_id=<transaction_id>
transaction_secret=<transaction_secret>
```

Vor der Benutzerzustimmung lautet die Fehlerantwort `authorization_pending`.
Nach Zustimmung liefert der Server JSON mit:

- `access_token`: signiertes JWT vom Typ `at+jwt`, mit `iss`, `sub`, genau einer
  ressourcengebundenen `aud`, `iat`, `exp` und `jti`; Laufzeit 15 Minuten.
- `identity_assertion`: separates signiertes JWT vom Typ
  `identity-assertion+jwt`, mit `iss`, `sub`, `iat`, `exp`, `jti`,
  `auth_time`, `auth_method` und `token_use`; Laufzeit 5 Minuten.
- `token_type`: `Bearer`
- `expires_in`: Laufzeit des Access Tokens in Sekunden.

Die Identitätsbestätigung ist weder ein OIDC-ID-Token noch ein Access Token.
Der Access Token wird derzeit als Bearer-Token ausgegeben und ist nicht
verschlüsselt. Eine zusätzliche Token-Bindung wie DPoP ist nicht implementiert.

### Metadaten

- `GET /.well-known/oauth-authorization-server` veröffentlicht die
  Authorization-Server-Metadaten.
- `GET /.well-known/jwks.json` veröffentlicht die öffentlichen Schlüssel zur
  Tokenprüfung.

## Sicherheitsmechanismen

- Passwörter werden mit ASP.NET Core PasswordHasher und 600.000 Iterationen
  gehasht.
- Browseranmeldung und Zustimmung verwenden CSRF-Schutz; Authentifizierungs-
  Cookies sind `HttpOnly`, `Secure`, `SameSite=Strict` und laufen nach
  20 Minuten ab.
- Nach fünf fehlgeschlagenen Anmeldungen wird das Konto für 15 Minuten
  gesperrt.
- Endpunkte für Kontoanlage, Anmeldung, Ressourcen, Transaktionen und
  Token-Polling haben IP-basierte Rate Limits.
- Transaktions- und Verwaltungsgeheimnisse werden nicht im Klartext
  gespeichert; Tokenantworten und Browserseiten werden mit
  `Cache-Control: no-store` ausgeliefert.

## Bauen und testen

```bash
dotnet build IdentityServer.slnx
dotnet test IdentityServer.slnx
```

Die HTTP-Integrationstests starten PostgreSQL über Testcontainers und benötigen
deshalb eine erreichbare Docker-Umgebung.

## Projektdokumentation

- [Identity-Protokoll](docs/identity-protocol.md)
- [ADR: Registrierungsfreier Identity Grant](docs/adr/0001-unregistered-identity-grant.md)
- [Glossar](GLOSSARY.md)

## Lizenz

Dieses Projekt steht unter der [Apache License 2.0](LICENSE).
