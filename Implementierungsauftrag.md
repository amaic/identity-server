# Implementierungsauftrag: OAuth/OIDC Identity Server mit registrierungsfreiem Identity Grant

# 1. Projektziel

Entwicklung eines OAuth-2.0-/OpenID-Connect-konformen Identity Servers, der neben den standardisierten OAuth-/OIDC-Verfahren einen eigenen Grant Type zur benutzerbezogenen Authentifizierung unterstützt.

Das zentrale Architekturziel ist die konsequente Trennung von:

- Benutzeridentität und Authentifizierung
- Anwendungsidentität
- Ressourcenautorisierung

Der Identity Server soll ausschließlich für die Verwaltung von Benutzeridentitäten, deren Authentifizierung und die kryptografisch abgesicherte Bestätigung dieser Identitäten verantwortlich sein.

Eine vorherige Registrierung von Client-Anwendungen beim Identity Server ist für den neuen Grant Type ausdrücklich NICHT vorgesehen.

Der Identity Server soll insbesondere keine anwendungsspezifischen Berechtigungen, Rollen oder Ressourcenfreigaben verwalten.

# 2. Architekturprinzipien

Folgende Prinzipien sind verbindlich:

## 2.1 Benutzeridentität

Jeder Benutzer erhält eine eindeutige, unveränderliche UUID.

Diese UUID bildet die zentrale Identität des Benutzers.

Der Identity Server verwaltet mindestens:

- Benutzer-ID (UUID)
- Anmeldeinformationen
- Authentifizierungsstatus
- Kontostatus (aktiviert, gesperrt etc.)
- Optional: zusätzliche benutzerbezogene Attribute

Die Benutzer-ID darf nicht von Benutzername, E-Mail-Adresse oder anderen veränderlichen Eigenschaften abhängen.

### 2.1.1 E-Mail-Adressen

Benutzer können nach der Registrierung beliebig viele E-Mail-Adressen registrieren.

- Eine neu registrierte E-Mail-Adresse gilt zunächst als „nicht validiert“.
- Der Benutzer kann für jede E-Mail-Adresse einen Validierungsprozess anstoßen.
- Der Validierungsprozess sendet eine E-Mail mit einem Bestätigungslink an die betreffende Adresse.
- Der Benutzer ruft den Link auf und bestätigt damit die Kontrolle über die E-Mail-Adresse. Erst danach gilt die Adresse als „validiert“.
- Nur validierte E-Mail-Adressen dürfen als Claim in ein Token aufgenommen werden. Nicht validierte Adressen dürfen nie als Claim ausgegeben werden.

### 2.1.2 Telefonnummern

Für Telefonnummern gilt analog zu E-Mail-Adressen:

- Benutzer können beliebig viele Telefonnummern registrieren.
- Eine neu registrierte Telefonnummer gilt zunächst als „nicht validiert“.
- Der Benutzer kann für jede Telefonnummer einen Validierungsprozess anstoßen. Dabei wird eine SMS mit einem Code an die Nummer gesendet.
- Der Benutzer gibt den erhaltenen Code auf der Webseite ein und bestätigt damit den Erhalt. Erst danach gilt die Nummer als „validiert“.
- Nur validierte Telefonnummern dürfen als Claim in ein Token aufgenommen werden.

### 2.1.3 Identitätsvalidierung mit der AusweisApp

Der Identity Server unterstützt die Validierung von Personendaten mit der AusweisApp (https://www.ausweisapp.bund.de/home) und dem Online-Ausweis.

- Validiert werden können Name, Anschrift und Geburtsdatum.
- Der Benutzer kann den Validierungsprozess selbst anstoßen und führt ihn mit der AusweisApp durch.
- Nur die erfolgreich per AusweisApp validierten Attribute gelten als „validiert“; alle anderen Angaben bleiben „nicht validiert“.
- Nur validierte Attribute dürfen als Claim in ein Token aufgenommen werden.

## 2.2 Keine Client-Registrierung

Für den neuen Grant Type existiert keine verpflichtende Client-Registrierung.

Insbesondere gibt es keine zwingende Verwaltung von:

- client_id
- client_secret
- erlaubten Redirect-URIs
- erlaubten Client-Scopes
- Client-Rollen
- Client-spezifischen Berechtigungen

Eine Client-Anwendung kann unmittelbar eine Authentifizierungsanfrage initiieren.

Die Vertrauensentscheidung bezüglich einer Client-Anwendung liegt beim Benutzer.

Der Identity Server darf keine anwendungsspezifische Autorisierung vornehmen.

## 2.3 Dezentrale Ressourcenautorisierung

Der Identity Server bestätigt ausschließlich die Benutzeridentität.

Die Ressourcen entscheiden eigenständig:

1. Ob sie dem Identity Server als Aussteller vertrauen.
2. Ob sie das ausgestellte Token akzeptieren.
3. Ob die darin enthaltene Benutzeridentität Zugriff erhält.
4. Welche Operationen und Datenzugriffe erlaubt sind.

Die Ressourcen benötigen hierfür eigene Autorisierungsmechanismen.

Der Identity Server kennt weder die fachlichen Berechtigungen noch die internen Autorisierungsregeln der Ressourcen.

## 2.4 Kryptografische Absicherung

Alle Identitäts- und Zugriffstokens werden kryptografisch signiert.

Der Identity Server veröffentlicht seine öffentlichen Signaturschlüssel über einen standardisierten JWKS-Endpunkt.

Private Signaturschlüssel dürfen niemals an Clients oder Ressourcen weitergegeben werden.

# 3. Der neue OAuth Grant Type

Es soll ein eigener OAuth Extension Grant implementiert werden.

Vorgeschlagene Bezeichnung:

`urn:example:oauth:grant-type:identity`

Die endgültige URN ist bei der Implementierung festzulegen.

Der Grant Type soll einen zweikanaligen Authentifizierungsprozess ermöglichen.

Dabei existieren zwei voneinander unabhängige Kommunikationskanäle:

- Kanal A: Direkte Kommunikation zwischen Client-Anwendung und Identity Server.
- Kanal B: Browser-Kommunikation zwischen Benutzer und Identity Server.

Eine direkte Kommunikation zwischen Browser und Client-Anwendung ist nicht erforderlich.

Es werden keine Redirect-URIs benötigt.

# 4. Ablauf des neuen Grant Types

## Phase 1: Initialisierung durch die Client-Anwendung

Die Client-Anwendung fordert beim Identity Server eine neue Authentifizierungstransaktion an.

Beispiel:

`POST /identity/transactions`

Der Client übermittelt keine Benutzeridentität und benötigt keine vorherige Registrierung.

Der Identity Server erzeugt:

- Eine zufällige Transaktions-ID.
- Einen einmaligen Benutzer-Code.
- Ein separates Geheimnis für den späteren Abruf des Ergebnisses.
- Eine zeitliche Begrenzung der Transaktion.

Die Transaktions-ID und das Abrufgeheimnis müssen ausreichend sicher und voneinander unabhängig sein.

Optional soll der Client bereits bei der Initialisierung einen ephemeren öffentlichen Schlüssel übermitteln. Die spätere Abfrage kann dadurch kryptografisch an den ursprünglichen Client gebunden werden.

Beispielantwort:

```json
{
  "transaction_id": "random-transaction-id",
  "user_code": "ABCD-EFGH",
  "verification_uri": "https://identity.example.com/activate",
  "verification_uri_complete": "https://identity.example.com/activate?user_code=ABCD-EFGH",
  "expires_in": 300,
  "interval": 5
}
```

Das Abrufgeheimnis wird ausschließlich über Kanal A an den Client übermittelt und darf nicht in der Browser-URL erscheinen.

## Phase 2: Benutzer-Authentifizierung

Die Client-Anwendung öffnet im Browser die vom Identity Server angegebene Verifizierungsseite.

Der Benutzer wird dort zur Anmeldung aufgefordert.

Die Anmeldung erfolgt ausschließlich gegenüber dem Identity Server.

Unterstützt werden sollen zunächst:

- Benutzername und Passwort
- Serverseitige Prüfung der Zugangsdaten
- Schutz gegen Brute-Force-Angriffe
- Kontosperrung und Rate Limiting

Nach erfolgreicher Anmeldung kennt der Identity Server die UUID des Benutzers.

## Phase 3: Bestätigung durch den Benutzer

Nach erfolgreicher Authentifizierung zeigt der Identity Server eine Bestätigungsseite.

Der Benutzer kann die angeforderte Authentifizierung bestätigen oder ablehnen.

Da keine Client-Registrierung existiert, kann der Identity Server keine verifizierten Client-Informationen anzeigen.

Vom Client übermittelte Beschreibungen oder Anwendungsnamen müssen deshalb ausdrücklich als nicht verifizierte Angaben behandelt werden.

Die Bestätigung muss an die konkrete Authentifizierungstransaktion gebunden sein.

Eine erfolgreiche Benutzeranmeldung allein darf nicht automatisch als Zustimmung zu einer fremdinitiierten Transaktion gelten.

## Phase 4: Abschluss der Transaktion

Bei erfolgreicher Bestätigung speichert der Identity Server das Ergebnis der Transaktion:

- Benutzer-UUID
- Authentifizierungszeitpunkt
- Authentifizierungsverfahren
- Bestätigungsstatus
- Ablaufzeitpunkt

Die Transaktion wird dem ursprünglichen Client-Kanal zugeordnet.

Die Transaktion darf nur einmal erfolgreich abgeschlossen werden.

Bei Ablehnung wird der entsprechende Status gespeichert.

## Phase 5: Abruf des Ergebnisses

Der Client fragt über Kanal A den Status seiner Transaktion ab.

Beispiel:

`POST /oauth/token`

Parameter:

```text
grant_type=urn:example:oauth:grant-type:identity
transaction_id=...
transaction_secret=...
```

Mögliche Antworten:

Noch nicht abgeschlossen:

```json
{
  "error": "authorization_pending"
}
```

Benutzer hat abgelehnt:

```json
{
  "error": "access_denied"
}
```

Transaktion abgelaufen:

```json
{
  "error": "expired_token"
}
```

Erfolgreich abgeschlossen:

Der Identity Server stellt die vereinbarte Identitätsbestätigung aus.

Die Abfrage muss gegen unberechtigte Zugriffe geschützt werden.

Bei erfolgreicher Ausstellung wird die Transaktion unwiderruflich verbraucht.

# 5. Token-Modell

Das Token-Modell soll bewusst einfach und ressourcenunabhängig bleiben.

Es sind zwei unterschiedliche Token-Arten vorzusehen.

## 5.1 Identity Assertion

Die Identity Assertion ist eine kryptografisch signierte Bestätigung der Benutzeridentität.

Beispiel:

```json
{
  "iss": "https://identity.example.com",
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "iat": 1793520000,
  "exp": 1793520600,
  "jti": "unique-token-id",
  "auth_time": 1793520000
}
```

Eigenschaften:

- `iss`: Identifiziert den Identity Server.
- `sub`: Eindeutige Benutzer-UUID.
- `iat`: Ausstellungszeitpunkt.
- `exp`: Ablaufzeitpunkt.
- `jti`: Eindeutige Token-ID.
- `auth_time`: Zeitpunkt der Benutzerauthentifizierung.

Die Assertion enthält grundsätzlich keine anwendungsspezifischen Berechtigungen.

Sie ist nicht als klassisches OIDC ID Token zu deklarieren, solange die erforderliche OIDC-Clientbindung (`aud`) nicht vorhanden ist.

Es handelt sich um eine eigene, signierte Identitätsbestätigung.

## 5.2 Neutrales Access Token

Zusätzlich soll ein ressourcenunabhängiges Access Token ausgestellt werden können.

Es enthält mindestens:

```json
{
  "iss": "https://identity.example.com",
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "iat": 1793520000,
  "exp": 1793523600,
  "jti": "unique-access-token-id"
}
```

Es enthält ausdrücklich keine:

- Rollen
- Gruppen
- Fachlichen Berechtigungen
- Ressourcenberechtigungen
- Anwendungsspezifischen Scopes

Die Ressourcen entscheiden selbst über die Verwendung dieses Tokens.

Wichtig: Ein solches ressourcenunabhängiges Token ist eine bewusste Abweichung vom üblichen OAuth-Audience-Modell. Die Sicherheitsfolgen müssen dokumentiert werden. Insbesondere sind Token-Replay, Token-Diebstahl und die Verwendung bei nicht vorgesehenen Ressourcen zu berücksichtigen.

Die bevorzugte Implementierung soll deshalb kurze Token-Laufzeiten und optional eine kryptografische Client-Bindung unterstützen.

# 6. Standardisierte OAuth-/OIDC-Funktionalität

Der Identity Server soll neben dem neuen Grant Type die üblichen Standardschnittstellen bereitstellen.

Mindestens:

- OAuth 2.0 Token Endpoint
- OpenID Connect Discovery Endpoint
- JWKS Endpoint
- Standardisierte Token-Responses
- Standardisierte OAuth-Fehlerbehandlung
- Sichere Signaturverfahren

Die üblichen Authorization-Code- und Client-Credentials-Verfahren können zusätzlich unterstützt werden.

Sie müssen jedoch logisch von dem neuen Grant Type getrennt bleiben.

Insbesondere darf die Unterstützung des neuen Grant Types nicht dazu führen, dass Client-Registrierungen nachträglich zur Voraussetzung für diesen Flow werden.

Die Standardkonformität ist pro unterstütztem Protokollverfahren nachzuweisen.

# 7. Sicherheitsanforderungen

Die Sicherheit hat höchste Priorität.

Folgende Anforderungen sind verbindlich:

1. Kryptografisch sichere Generierung sämtlicher Transaktionskennungen und Geheimnisse.
2. Einmalige Verwendung erfolgreicher Transaktionen.
3. Kurze Ablaufzeiten für Authentifizierungstransaktionen.
4. Schutz gegen Brute-Force-Angriffe.
5. Schutz gegen Replay-Angriffe.
6. Schutz gegen CSRF und Login-CSRF.
7. Keine Übertragung des Client-Abrufgeheimnisses über den Browser.
8. Keine Speicherung von Zugangsdaten in Transaktionsdatensätzen.
9. Sichere Passwortspeicherung mit einem geeigneten Passwort-Hashing-Verfahren.
10. TLS für sämtliche Kommunikationskanäle.
11. Sichere Verwaltung und Rotation der Signaturschlüssel.
12. Schutz gegen Token-Diebstahl und unberechtigte Token-Verwendung.

Besonders zu untersuchen ist die Bindung zwischen dem ursprünglichen Client-Kanal und der Browser-Transaktion.

Eine geeignete Lösung ist die Verwendung eines ephemeren Schlüsselpaars pro Transaktion. Der Client weist beim Token-Abruf den Besitz des privaten Schlüssels nach.

Das Konzept soll sich an bewährten Mechanismen wie PKCE und Proof of Possession orientieren, ohne eine vorherige Client-Registrierung vorauszusetzen.

# 8. Technische Architektur

Die Implementierung soll modular erfolgen.

Vorgesehene Komponenten:

- Identity Management
- Authentication Service
- Transaction Management
- Custom OAuth Grant Handler
- Token Issuer
- Cryptographic Key Management
- User Login Interface
- User Confirmation Interface
- Persistent Storage

Die Transaktionsverwaltung muss atomare Zustandsübergänge gewährleisten.

Mögliche Zustände:

```text
Created
  |
  v
PendingAuthentication
  |
  v
Authenticated
  |
  v
Approved
  |
  v
Completed
```

Alternative Endzustände:

```text
Denied
Expired
Consumed
Failed
```

Unzulässige Zustandsübergänge müssen verhindert werden.

Die Implementierung muss parallele Authentifizierungsanfragen desselben Benutzers unterstützen.

# 9. Technologieauswahl

Die Technologieauswahl soll vor der eigentlichen Implementierung erfolgen.

Bevorzugt wird eine moderne, langfristig wartbare Implementierung.

Zu untersuchen sind insbesondere:

- .NET / ASP.NET Core
- Vorhandene OAuth-/OIDC-Frameworks
- Erweiterungsmöglichkeiten für eigene Grant Types
- Unterstützung eigener Token-Aussteller
- Unterstützung eigener Benutzer- und Transaktionsverwaltung

Die Verwendung eines etablierten OAuth-/OIDC-Frameworks ist einer vollständigen Eigenimplementierung der Protokollschicht vorzuziehen.

Die Architektur darf nicht von einem Framework abhängig werden, das zwingend eine Client-Registrierung für sämtliche Authentifizierungsverfahren voraussetzt.

# 10. Implementierungsphasen

## Phase 1: Architektur und Protokolldesign

- Vollständige Definition des neuen Grant Types.
- Definition aller Endpoints.
- Definition der Request- und Response-Formate.
- Definition des Token-Modells.
- Definition des Transaktionszustandsmodells.
- Bedrohungsanalyse.
- Abgrenzung zu RFC 8628 (Device Authorization Grant).
- Prüfung der OAuth-/OIDC-Konformität.

Ergebnis: Technisches Architektur- und Protokolldokument.

## Phase 2: Identity Core

- Benutzerverwaltung
- UUID-basierte Identitäten
- Passwortverwaltung
- Authentifizierungsservice
- Schlüsselverwaltung
- Token-Signierung
- JWKS-Veröffentlichung

Ergebnis: Funktionsfähiger Identity Core.

## Phase 3: Custom Grant Type

- Implementierung der Transaktionsinitialisierung.
- Implementierung der Browser-Authentifizierung.
- Implementierung der Benutzerbestätigung.
- Implementierung der Transaktionsverwaltung.
- Implementierung des Token-Abrufs.
- Implementierung der Fehlerzustände.

Ergebnis: Vollständig funktionsfähiger neuer Grant Type.

## Phase 4: OAuth-/OIDC-Integration

- Integration in den OAuth Token Endpoint.
- Implementierung des Discovery Endpoints.
- Implementierung des JWKS Endpoints.
- Prüfung der standardisierten Token-Responses.
- Prüfung der Interoperabilität mit geeigneten OAuth-Bibliotheken.

Ergebnis: Integrierter OAuth-/OIDC Identity Server.

## Phase 5: Sicherheitsprüfung

Insbesondere folgende Szenarien testen:

- Manipulation der Transaktions-ID.
- Verwendung fremder Transaktionskennungen.
- Mehrfache Verwendung eines Transaktionstokens.
- Übernahme einer fremden Browser-Sitzung.
- Login-CSRF.
- Replay-Angriffe.
- Zugriff nach Ablauf einer Transaktion.
- Parallele Token-Anforderungen.
- Diebstahl des Abrufgeheimnisses.
- Manipulation der Browser-URL.
- Unberechtigter Zugriff auf noch nicht bestätigte Transaktionen.

Ergebnis: Sicherheitsbericht und automatisierte Sicherheitstests.

## Phase 6: Referenzimplementierung

Eine kleine Referenzanwendung implementieren, die den neuen Grant Type verwendet.

Sie soll:

1. Eine Authentifizierungstransaktion initialisieren.
2. Den Browser zur Login-Seite öffnen.
3. Die Benutzerbestätigung abwarten.
4. Das ausgestellte Token empfangen.
5. Die Identität des Benutzers anzeigen.
6. Das Token einer geschützten Testressource übergeben.

Zusätzlich eine Testressource implementieren, die:

- Die Signatur des Tokens überprüft.
- Den Aussteller überprüft.
- Die Benutzer-UUID ausliest.
- Eine eigene lokale Autorisierungsentscheidung trifft.

Ergebnis: Nachweis der vollständigen Funktionsfähigkeit des Architekturmodells.

# 11. Abnahmekriterien

Die Implementierung gilt als erfolgreich, wenn folgende Bedingungen erfüllt sind:

1. Ein Benutzer kann sich zentral beim Identity Server authentifizieren.
2. Eine Client-Anwendung kann ohne vorherige Registrierung eine Authentifizierung initiieren.
3. Die Authentifizierung erfolgt ausschließlich über den Identity Server.
4. Die Benutzerbestätigung erfolgt im Browser.
5. Die Client-Anwendung benötigt kein Client Secret.
6. Es werden keine Redirect-URIs registriert oder vorausgesetzt.
7. Die Client-Anwendung erhält nach erfolgreicher Authentifizierung eine kryptografisch signierte Identitätsbestätigung.
8. Die Identitätsbestätigung enthält eine eindeutige Benutzer-UUID.
9. Das Access Token enthält keine anwendungsspezifischen Berechtigungen.
10. Ressourcen können das Token unabhängig vom Identity Server überprüfen und eigene Autorisierungsentscheidungen treffen.
11. Transaktionen können nicht mehrfach erfolgreich verwendet werden.
12. Die Sicherheitsanforderungen werden durch automatisierte Tests nachgewiesen.
13. Die standardisierten OAuth-/OIDC-Schnittstellen bleiben von der eigenen Erweiterung getrennt.

# 12. Ausdrückliche Nicht-Ziele

Folgende Funktionen sind ausdrücklich nicht Bestandteil des neuen Grant Types:

- Registrierung von Client-Anwendungen
- Verwaltung von Client Secrets
- Verwaltung von Client-Rollen
- Verwaltung von Ressourcenberechtigungen
- Verwaltung fachlicher Benutzerrollen
- Vergabe anwendungsspezifischer Scopes
- Ressourcenbezogene Autorisierungsentscheidungen
- Verpflichtende Client-Authentifizierung

Diese Einschränkungen sind bewusste Architekturentscheidungen und dürfen nicht durch eine vermeintlich notwendige Anpassung an klassische IdentityServer-Architekturen aufgeweicht werden.

# 13. Arbeitsweise des implementierenden Coding Agents

Die Umsetzung erfolgt schrittweise.

Vor Beginn der Implementierung muss der Agent:

1. Die Architektur vollständig analysieren.
2. Die Anforderungen auf technische Widersprüche prüfen.
3. Die Protokollkonformität des vorgeschlagenen Verfahrens bewerten.
4. Sicherheitsrisiken identifizieren.
5. Einen konkreten Technologie- und Implementierungsvorschlag erstellen.

Bei Abweichungen von den Architekturprinzipien muss der Agent diese ausdrücklich begründen und eine Entscheidung einholen.

Insbesondere darf er nicht eigenständig eine Client-Registrierung einführen, nur weil diese von einem verwendeten Framework standardmäßig vorgesehen wird.

Sicherheitsrelevante Entscheidungen müssen dokumentiert werden.

Die Implementierung soll testgetrieben erfolgen. Alle wesentlichen Protokollabläufe und Sicherheitsanforderungen benötigen automatisierte Tests.
