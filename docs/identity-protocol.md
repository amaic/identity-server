# Identity Server: Architektur und Protokolldesign

## Status und Umfang

Dieses Dokument hält Architekturentscheidungen und den aktuellen Implementierungsstand fest. Der registrierungsfreie Identity Grant ist eine projektspezifische OAuth-Erweiterung, kein standardisierter OAuth- oder OIDC-Flow. Ein OIDC-ID-Token wird nicht ausgegeben.

## Architektur

- **Runtime:** .NET 10 / ASP.NET Core als modularer Monolith.
- **Protokollschicht:** OpenIddict Server für OAuth Authorization Server Metadata (RFC 8414), JWKS und die Validierung des Custom Grants im Degraded Mode. Ein HTTP-End-to-End-Test beweist den Ablauf ohne `client_id` oder registrierte Anwendung. Zustandsprüfung, atomarer Verbrauch und die zwei projektspezifischen JWT-Profile liegen im ASP.NET-Core-Transaktionsmodul; es werden keine Dummy-Clients angelegt.
- **Persistenz:** PostgreSQL mit EF Core; Zustandsübergänge und Verbrauch der Transaktion erfolgen atomar in der Datenbank.
- **Lokale Orchestrierung:** Aspire AppHost mit Identity Server und PostgreSQL.
- **Externe Integrationen:** E-Mail, SMS und AusweisApp/Online-Ausweis werden hinter expliziten Adaptern gehalten. Ohne konfigurierte Anbieter wird keine erfolgreiche Zustellung oder Attributvalidierung vorgetäuscht.

Der Identity Server verwaltet Benutzeridentitäten, Authentifizierung, verifizierte Ressourcenidentitäten und signierte Tokens. Er verwaltet keine Client-Identitäten, Rollen, Scopes oder Ressourcenberechtigungen.

## Grant-Kennung und Standardabgrenzung

Der Grant Type lautet:

```text
urn:identity-server:oauth:grant-type:identity
```

Diese Kennung ist eine projektspezifische Erweiterung und kein IANA-registrierter Grant. Vor einer öffentlichen, unabhängigen Interoperabilität muss die Organisation eine dauerhaft kontrollierte URI-/URN-Kennung festlegen. Clients entdecken die unterstützte Kennung über die Provider-Metadaten.

Der Ablauf ähnelt dem Device Authorization Grant (RFC 8628), ist aber nicht RFC 8628: Es gibt keinen `device_code`-Grant, keine verpflichtende `client_id` und keine Behauptung, RFC-8628-Interoperabilität zu bieten. `POST /identity/transactions` ist der eigene Initialisierungsendpunkt; `POST /oauth/token` verarbeitet anschließend den projektspezifischen Extension Grant. Die Erweiterung folgt dem Erweiterungsmechanismus aus RFC 6749, definiert aber ein eigenes Protokoll.

OAuth Authorization Server Metadata nach RFC 8414 und JWKS werden veröffentlicht. Die Metadaten geben ausschließlich den Custom Grant und `token_endpoint_auth_methods_supported: ["none"]` an. Es gibt keinen OIDC-Discovery-Endpunkt, keinen `openid`-Scope, keinen Authorization Code Flow und kein OIDC-ID-Token.

## Protokollendpunkte

Alle Endpunkte sind ausschließlich über HTTPS erreichbar. Formulare verwenden CSRF-Schutz; Antworten mit Geheimnissen erhalten `Cache-Control: no-store`. Browser-Seiten erhalten eine restriktive Content-Security-Policy und `Referrer-Policy: no-referrer`.

| Endpunkt | Methode | Zweck |
|---|---|---|
| `/.well-known/oauth-authorization-server` | GET | RFC-8414-Metadaten mit korrektem Issuer, Token Endpoint, JWKS URI und tatsächlich unterstütztem Grant |
| `/.well-known/jwks.json` | GET | Ausschließlich öffentliche Signaturschlüssel |
| `/identity/transactions` | POST | Anonyme Initialisierung einer Authentifizierungstransaktion |
| `/identity/activate` | GET/POST | Benutzercode eingeben bzw. Transaktion im Browser anmelden und anzeigen |
| `/identity/login` | POST | Passwortprüfung gegen den Identity Server, mit CSRF-Schutz und Kontosperrung |
| `/identity/transactions/{id}/approve` | POST | Ausdrückliche Zustimmung oder Ablehnung der im Browser angezeigten Ressource |
| `/oauth/token` | POST | Statusabruf und einmalige Token-Ausgabe über den Extension Grant |
| `/resources` | POST | Ressource und ausstehenden Domänennachweis anlegen |
| `/resources/{id}/verification` | POST | Verifizierungs-Challenge erneuern |
| `/resources/{id}` | GET/DELETE | Status/Audience abrufen oder Registrierung widerrufen; Autorisierung mit separatem Ressourcen-Verwaltungsgeheimnis |
| `/.well-known/identity-server/resource-domain-verification` | GET (auf Ressourcendomäne) | Von der Ressource veröffentlichte Challenge-Antwort |

Die Verwaltungsgeheimnisse einer Ressource sind keine Client-Anmeldedaten und verleihen keine Token- oder Ressourcenberechtigungen. Sie dienen nur dem Statusabruf und Widerruf ihrer eigenen Registrierung.

## Authentifizierungstransaktion

### Initialisierung

Der Client sendet `POST /identity/transactions` mit genau einem standardisierten `resource`-Parameter (RFC 8707). `resource` muss exakt einer aktiven, verifizierten Audience entsprechen. Fehlende, mehrdeutige, nicht kanonische oder inaktive Werte werden abgelehnt (`invalid_target`). DPoP-Schlüsselbindung ist in dieser Implementierung noch nicht verfügbar.

Der Server erzeugt voneinander unabhängige kryptografisch zufällige Werte für Transaktions-ID, Benutzercode und Abrufgeheimnis. Die Standardlaufzeit beträgt fünf Minuten, die anfängliche Polling-Empfehlung fünf Sekunden. Der Abrufgeheimniswert wird nur einmal über Kanal A ausgegeben; gespeichert wird nur sein Hash. Der Benutzercode ist ausschließlich im Browser nutzbar und kann weder den Status abrufen noch Tokens erhalten.

Beispielantwort:

```json
{
  "transaction_id": "opaque-random-id",
  "user_code": "high-entropy-code",
  "verification_uri": "https://identity.example/identity/activate",
  "verification_uri_complete": "https://identity.example/identity/activate?user_code=high-entropy-code",
  "transaction_secret": "returned-only-on-channel-a",
  "expires_in": 300,
  "interval": 5
}
```

`verification_uri_complete` enthält ausschließlich den Benutzercode. Die UI darf Client-Bezeichnungen nur als unverified anzeigen. Die angefragte, verifizierte Ressourcendomäne und der Ressourcename müssen hervorgehoben und dürfen nicht als Client-Identität bezeichnet werden.

### Browser-Anmeldung und Zustimmung

Der Browser kann mit dem Benutzercode nur eine ausstehende Transaktion lokalisieren. Login allein genehmigt sie nicht. Nach erfolgreicher Anmeldung zeigt der Identity Server die verifizierte Ressource an; Zustimmung und Ablehnung sind separate, CSRF-geschützte POST-Aktionen an die konkrete, in der Browser-Sitzung gebundene Transaktion. Eine parallele Anmeldung desselben Benutzers ändert keine andere Transaktion.

Anmeldedaten werden nur vom Authentifizierungsmodul verarbeitet und nie in Transaktionsdatensätzen gespeichert. Kontosperren, IP-/Konto-Rate-Limits und konstante Fehlermeldungen dämpfen Credential- und Benutzercode-Angriffe. Die UI weist darauf hin, dass die Client-Anwendung nicht registriert oder verifiziert ist.

### Zustandsmodell

```text
Created -> PendingAuthentication -> Authenticated -> Approved -> Consumed
                                              \----> Denied
Created / PendingAuthentication / Authenticated / Approved -> Expired
```

Zustandswechsel sind monotone, atomare Datenbankoperationen. Nur eine Anfrage kann `Approved` in `Consumed` überführen. Zeitablauf wird bei jedem Übergang serverseitig geprüft; abgelaufene Datensätze bleiben nicht abrufbar. `Denied`, `Expired` und `Consumed` sind terminal. Die Datenbank enthält nur Benutzer-UUID, Audience-ID, Zeiten, Authentifizierungsverfahren, Status und Hashes von Geheimnissen.

### Tokenabruf

`POST /oauth/token` enthält `grant_type`, `transaction_id` und `transaction_secret`. Der Client sendet niemals das Abrufgeheimnis im Browser. Falls die Initialisierung einen öffentlichen Schlüssel gebunden hat, muss der Client einen frischen Proof of Possession für den Token-Endpunkt vorlegen; der Proof wird auf Schlüsselbindung, Zeitfenster und Replay geprüft.

- Vor Zustimmung: HTTP 400 / `authorization_pending`.
- Ablehnung: HTTP 400 / `access_denied`.
- Ablauf: HTTP 400 / `expired_token`.
- Unbekannte oder nicht passende Transaktionsdaten: generisches `invalid_grant`, ohne Existenzoffenlegung.
- Audience beim Abruf nicht mehr aktiv/verifiziert: HTTP 400 / `invalid_target`; es wird kein Token ausgegeben.
- Erfolgreiche Ausgabe: atomarer Verbrauch; wiederholte oder parallele Abrufe können keine zweite erfolgreiche Token-Ausgabe erhalten.

Ungültige Eingaben werden als standardisierte OAuth-Fehler ohne Erfolgsscheinantwort, Stacktrace oder sensible Diagnosewerte geliefert.

## Ressourcenidentität und Domänenverifizierung

Eine Audience ist exakt:

```text
https://{kanonische-dns-domäne}/resources/{uri-sicherer-ressourcenname}
```

Hostnamen werden mittels IDNA/STD3 in ASCII normalisiert, kleingeschrieben und von einem abschließenden Punkt befreit. IP-Literale, Userinfo, Pfade, Querystrings, Fragmente, nicht standardisierte Ports und ungültige DNS-Namen werden abgelehnt. Ressourcennamen sind innerhalb einer Domäne eindeutig und werden als genau ein URI-Pfadsegment kanonisiert. Eine Änderung von Domäne oder Name erzeugt eine neue Registrierung.

`POST /resources` erzeugt einen ausstehenden Datensatz, einen zufälligen Challenge-Wert mit 15 Minuten Laufzeit und ein separates Verwaltungsgeheimnis. Der Server ruft anschließend genau `https://{domain}/.well-known/identity-server/resource-domain-verification` ab. Erwartet wird HTTP 200 mit einer exakt übereinstimmenden Challenge. Weiterleitungen, nicht-HTTPS-Verbindungen und abweichende Antworten werden abgelehnt. Eine Audience wird erst nach erfolgreicher Prüfung aktiv; die Verifizierung läuft standardmäßig nach 30 Tagen ab und muss erneuert werden. Widerruf deaktiviert die Audience sofort.

Schutz gegen SSRF und DNS-Rebinding ist Teil des Verifizierungsadapters: vor dem Abruf werden sämtliche aufgelösten IPv4-/IPv6-Ziele geprüft; private, lokale, link-local, multicast, reservierte und nicht globale Ziele sowie IP-Literale werden abgelehnt. Die Verbindung wird an eine geprüfte IP-Adresse gebunden, während TLS-SNI und Zertifikatsprüfung den kanonischen Hostnamen verwenden. Automatische Redirects sind ausgeschaltet; Zieladresse und HTTPS-Schema werden beim Verbindungsaufbau nicht stillschweigend neu aufgelöst. Abrufe haben kurze Verbindungs- und Gesamtzeitlimits sowie begrenzte Antwortgröße. Verifikationsfehler aktivieren die Audience nicht.

Der Ressourcenstatus und die Gültigkeit werden vor Transaktionsinitialisierung und nochmals vor Token-Ausgabe geprüft. Ablauf oder Widerruf verhindert die Ausstellung eines neuen Access Tokens; bereits ausgestellte Tokens bleiben bis zu ihrem kurzen Ablauf gültig, sofern keine zusätzliche Revokationsprüfung eingeführt wird.

## Tokens

Beide Tokenprofile verwenden asymmetrische RS256-Signaturen. Development nutzt flüchtige RSA-Schlüssel; außerhalb von Development sind private PEM-Schlüssel über `Identity:SigningKeyPath` (mindestens 3072 Bit) und `Identity:EncryptionKeyPath` (mindestens 2048 Bit) erforderlich. Beim Signaturschlüssel kann `Identity:AdditionalSigningKeyPaths` vorherige private RSA-Schlüssel während einer Überlappungsfrist aufnehmen. Es wird nur mit dem aktiven Schlüssel signiert; OpenIddict veröffentlicht alle konfigurierten öffentlichen Schlüssel in JWKS. Vorherige Schlüssel müssen mindestens bis zum Ablauf aller damit signierten Tokens erhalten bleiben. Eine KMS-/Secret-Manager-Anbindung und automatisierte Rotation sind noch offen.

### Identitätsbestätigung

Die Identitätsbestätigung ist ein projektspezifisches signiertes JWT, kein OIDC-ID-Token. Sie enthält `iss`, UUID-`sub`, `iat`, `exp`, `jti`, `auth_time`, `auth_method` und `token_use: "identity_assertion"`. Der JOSE-Typ ist `identity-assertion+jwt`; die Standardlaufzeit beträgt fünf Minuten. Es gibt keine Audience, keine Rollen, Gruppen, Scopes oder Berechtigungen. DPoP-/`cnf.jkt`-Bindung ist nicht implementiert. Nur validierte E-Mail-, Telefon- und Ausweisattribute dürfen aufgenommen werden; standardmäßig werden keine optionalen Attribute ausgegeben.

Ein Token ohne `aud` ist ein eigener, besonders replay-sensitiver Vertrag: Empfänger müssen den exakten Issuer und Token-Typ akzeptieren und ihn ausschließlich zur Identitätsbestätigung verwenden. Er darf weder als Access Token noch als klassisches ID-Token interpretiert werden.

### Ressourcenbezogenes Access Token

Das projektspezifische Access Token ist ein JWT mit `typ: at+jwt`, `iss`, UUID-`sub`, exakt einer `aud`, `iat`, `exp` und `jti`. Standardlaufzeit: 15 Minuten. Es enthält keine Rollen, Gruppen, fachlichen oder Ressourcenberechtigungen und keine Scopes. Wegen der absichtlich fehlenden Client-Registrierung und `client_id`-Identität wird keine vollständige RFC-9068-Konformität behauptet. DPoP-/`cnf.jkt`-Bindung ist nicht implementiert; das Token ist ein Bearer-Token. Die Ressource prüft bei jedem Aufruf Signatur, exakten Issuer, Ablauf, Token-Typ und exakte eigene Audience; ihre lokale Autorisierung bleibt ausschließlich bei ihr.

DPoP nach RFC 9449 bleibt eine optionale, noch offene Erweiterung. Es wird aktuell weder ein DPoP-Proof noch ein öffentlicher JWK akzeptiert oder geprüft.

## Standardendpunkte und Konformitätsaussagen

RFC-8414-Metadaten melden nur den implementierten Grant und den anonymen Token-Endpunkt; nicht unterstützte OIDC-Metadaten werden entfernt. JWKS liefert ausschließlich den öffentlichen RSA-Signaturschlüssel. OAuth Token Responses und Fehler folgen den OAuth-Formaten. Authorization Code, Client Credentials, registrierte Clients, Redirect URIs und `openid`-ID-Tokens sind nicht Teil dieses Grants.

## Bedrohungsanalyse und Kontrollen

| Bedrohung | Kontrolle |
|---|---|
| Erraten/Diebstahl von Transaktion oder Abrufgeheimnis | unabhängige CSPRNG-Geheimnisse, nur Hash des Abrufgeheimnisses, TLS, Rate-Limits, generisches `invalid_grant` |
| Login-CSRF / fremde Transaktion | browsergebundene Transaktion, Antiforgery, Login allein genehmigt nichts, explizite Zustimmung zu verifizierter Ressource |
| Wiederholung / paralleler Poll | atomarer Statuswechsel und genau einmaliger Verbrauch |
| Brute Force gegen Passwort/Benutzercode | Passwort-Hashing mit ASP.NET Core Identity PasswordHasher, Kontosperren und IP-basierte Rate-Limits auf Login, Registrierung, Ressourcen, Transaktionen und Polling |
| Nicht verifizierter Client gibt sich als Ressource aus | UI kennzeichnet Client-Text ausdrücklich unverified; separate Anzeige der Domain-proven Ressource |
| Unbekannte oder ausgetauschte Audience | genau eine kanonische Audience bei Erstellung gebunden; Prüfung bei Tokenabruf erneut |
| SSRF, Redirects, DNS-Rebinding | HTTPS-only, festes Ziel, öffentliche DNS-Adressen, IP-Pinning, keine Redirects, Zeit-/Größenlimits |
| Token-Substitution / falscher Verwendungszweck | getrennte Token-Typen und Validierungsprofile, `at+jwt` für Access Tokens, kein `aud`-loses Token als Access Token |
| Schlüsselverlust/Rotation | asymmetrische Schlüssel, private Schlüssel nur serverseitig; JWKS-Rotation mit Überlappungsfrist ist noch offen |
| Spam/Fremdinitiierung | explizite Zustimmung, kurze Laufzeit und IP-basierte Rate-Limits |

Restrisiken: Ein unregistrierter Client kann den Benutzer nicht kryptografisch als Anwendung identifiziert werden. Nutzerzustimmung ist eine Vertrauensentscheidung des Nutzers, keine Prüfung der Client-Anwendung. Ohne DPoP bleibt Token-Diebstahl während der Gültigkeit möglich. Diese Risiken werden sichtbar gemacht und nicht durch Client-Registrierung kaschiert.

## Testplan (bestätigte Schnittstellen)

1. **HTTP-End-to-End:** echte ASP.NET-Core-Endpunkte und PostgreSQL testen Initiierung, Login, Zustimmung/Ablehnung, Polling, RFC-8414-Metadaten, JWKS-Signaturvalidierung, Audiencebindung und parallelen Einmalverbrauch. Keine realen E-Mail-, SMS- oder AusweisApp-Anbieter.
2. **Domain-Verifizierungsadapter:** kontrollierte DNS-/HTTP-Antworten prüfen private/reservierte Adressen, Redirect-Ablehnung, IP-Bindung, Antwortvergleich, Challenge-Ablauf und Widerruf. Keine Aussage über die reale DNS-Infrastruktur.
3. **Browser-Smoke-Test:** Die HTTP-End-to-End-Tests prüfen die Browserformulare, CSRF und sichtbare Ressourcendaten. Ein echter Playwright-Lauf in einem Browser ist noch offen; vollständige Browser- oder Geräteabdeckung ist nicht Teil dieses Slices.

Alle Tests laufen an den genehmigten Schnittstellen; Zustandsprüfungen erfolgen über beobachtbares Verhalten, nicht durch direkte Datenbankabfragen als Ersatz für die Schnittstelle.

## Implementierungsphasen

1. **Abgeschlossen:** Protokolldesign, Identity Core, Ressourcenverifizierung, Browser-Login/Zustimmung und clientloser Custom Grant mit zwei signierten JWT-Profilen.
2. **Abgeschlossen:** RFC-8414-Metadaten, JWKS mit überlappenden Signaturschlüsseln, paralleler Einmalverbrauch, PostgreSQL-Testlauf und Aspire-Graph.
3. **Offen:** KMS-/Secret-Manager-Anbindung und automatisierte Rotation; manuelle Rotation mit `Identity:AdditionalSigningKeyPaths` ist implementiert.
4. **Offen:** echter Playwright-Smoke-Test, DPoP, unabhängiger Referenzclient/Testressource und E-Mail-/Telefon-/Online-Ausweis-Provider.

E-Mail-/Telefonverifikation und Online-Ausweisattribute werden erst als verifizierte Claims ausgegeben, wenn reale Provideradapter und deren Ende-zu-Ende-Tests konfiguriert sind.
