# Umsetzungsplan: Identity Server

## Ziel und Ausgangslage

Ziel ist ein Identity Server auf Basis von .NET 10 mit:

- Authorization Code Flow
- Client Credentials Flow
- Logout
- Widerruf von Tokens bzw. Autorisierungen
- Administrationsoberfläche

Der Workspace enthält aktuell eine kurze Zielbeschreibung und einen noch nicht verdrahteten Aspire-AppHost (`apphost.cs`). Es gibt noch keine Anwendungsprojekte, Persistenz, Tests oder UI. Die projektspezifische Aspire-Anleitung unter `.agents/skills/aspire/` ist bei späteren Aspire-Arbeiten maßgeblich.

## Festgelegter MVP-Rahmen

- OAuth 2.0 und OpenID Connect standardkonform umsetzen; Authorization Code mit PKCE für interaktive Anmeldungen verwenden.
- PostgreSQL als relationale Persistenz verwenden.
- Die Administrationsoberfläche als separate Anwendung umsetzen. Sie greift über eine geschützte administrative API mit eng begrenzten Berechtigungen auf Verwaltungsfunktionen zu.
- Lokale Benutzerkonten und ein Single-Tenant-Modell für den MVP vorsehen.
- Container-basiertes Hosting anstreben; konkrete Plattform und Betriebsanforderungen sind noch festzulegen.

## Technologievorschläge zur Prüfung

- Eine etablierte .NET-Protokollbibliothek evaluieren, statt Protokollendpunkte selbst zu implementieren. OpenIddict ist ein möglicher Kandidat; Lizenz, benötigte OIDC-Funktionen und Betriebsanforderungen sind vor der Auswahl zu prüfen.
- ASP.NET Core Identity als Grundlage für Benutzer, Passworthashes und lokale Anmeldung prüfen.
- Zugangsdaten, Signierschlüssel und sonstige Secrets ausschließlich über geeignete Secret-Konfiguration bereitstellen, nicht im Repository speichern.

## Arbeitspakete

### 1. Anforderungen und Architektur festlegen

- Zielgruppen und unterstützte Clients bestimmen: öffentliche Clients, vertrauliche Clients oder beide.
- Unterstützte Clienttypen und benötigte Rollen/Claims bestimmen; MFA und externe Identity Provider als MVP oder spätere Erweiterung einordnen.
- Konkrete Containerplattform, Umgebungen und Verfügbarkeitsanforderungen festlegen.
- Protokollbibliothek und Authentifizierung der getrennten Admin-Anwendung anhand der Anforderungen und Lizenzbedingungen auswählen.
- Sicherheits- und Betriebsanforderungen festhalten: MFA, Passwortregeln, Aufbewahrung, Auditierung, Schlüsselrotation und Wiederherstellung.

**Ergebnis:** bestätigte Architekturentscheidungen und priorisierter MVP-Umfang.

### 2. Lösung und Entwicklungsumgebung aufbauen

- .NET-10-Lösung mit getrennten Projekten für Identity Server, administrative API, Admin-Anwendung und Tests anlegen.
- PostgreSQL-Persistenz und Migrationen für Benutzer, Clients, Scopes, Autorisierungen und notwendige Token-/Schlüsseldaten einrichten.
- Aspire-AppHost für die gewählten Projekte und PostgreSQL verdrahten; Service Defaults und Telemetrie passend ergänzen.
- Konfiguration nach Umgebung trennen und lokale Entwicklungs-Secrets dokumentieren.

**Ergebnis:** lokal startbare, persistente Basis mit reproduzierbarem Entwicklungssetup.

### 3. Benutzeranmeldung und Authorization Code Flow

- Anmeldung, Abmeldung und Consent-/Autorisierungsverhalten für interaktive Benutzer festlegen und implementieren.
- Authorization Code Flow mit PKCE, Redirect-URI-Prüfung, State und Nonce für OIDC integrieren.
- Cookie-Sitzungen und Token-Laufzeiten sicher konfigurieren.
- Ungültige Clients, Redirect-URIs, Scopes und abgelaufene bzw. wiederverwendete Codes zuverlässig zurückweisen.

**Ergebnis:** getesteter Login für einen registrierten Client, einschließlich negativer Sicherheitsfälle.

### 4. Client Credentials Flow

- Vertrauliche Clients registrieren und zulässige Scopes/Berechtigungen zuordnen.
- Client-Authentifizierung und Zugangsdatenrotation implementieren.
- Token-Ausstellung auf erlaubte Scopes und Ressourcen begrenzen.
- Fehlerfälle und Auditereignisse für fehlgeschlagene Client-Authentifizierung abdecken.

**Ergebnis:** nicht-interaktive Token-Anforderung für einen autorisierten Dienst-Client.

### 5. Logout und Widerruf

- Lokale Sitzung beenden und OIDC Logout-Endpunkt bzw. RP-initiated Logout gemäß ausgewähltem Protokollumfang bereitstellen.
- Widerrufsmechanismus für Refresh Tokens und unterstützte Token-/Autorisierungstypen definieren und umsetzen.
- Festlegen, wie Widerruf bei Access Tokens wirksam wird (z. B. kurze Laufzeit, Referenztokens/Introspection oder andere geeignete Strategie).
- Logout- und Widerrufsverhalten über mehrere Clients und erneute Token-Anforderungen testen.

**Ergebnis:** nachvollziehbares Sitzungsende und dokumentierte, getestete Widerrufssemantik.

### 6. Administrationsoberfläche

- Geschützten Zugriff für Administratoren mit rollenbasierter Autorisierung implementieren; die getrennte Admin-Anwendung authentifiziert sich gegenüber der administrativen API mit eng begrenzten Rechten.
- MVP-Funktionen priorisieren: Clients und Scopes verwalten, Benutzer/Rollen verwalten sowie Autorisierungen und Widerrufe einsehen bzw. auslösen.
- Änderungen an sicherheitsrelevanten Einstellungen auditieren; Secrets nicht erneut im Klartext anzeigen.
- Validierung, CSRF-Schutz und sichere Fehlerbehandlung für administrative Aktionen umsetzen.

**Ergebnis:** nur autorisierten Administratoren zugängliche Verwaltungsfunktionen.

### 7. Qualität, Sicherheit und Betrieb

- Unit- und Integrationstests für Protokollflows, Persistenz und Admin-Berechtigungen ergänzen.
- End-to-End-Tests für Authorization Code + PKCE, Client Credentials, Logout und Widerruf erstellen.
- Sicherheitsprüfungen für Redirect-URI-Validierung, CSRF/State/Nonce, Cookie-Einstellungen, Secret-Handhabung, Rate Limits und Berechtigungsgrenzen durchführen.
- Health Checks, strukturierte Logs, Metriken/Tracing und Audit-Logs ohne Token- oder Secret-Leaks ergänzen.
- CI-Build, Tests, Migrationen und Deployment-/Backup-Verfahren entsprechend dem gewählten Ziel definieren.

**Ergebnis:** überprüfbarer MVP mit dokumentierten Betriebs- und Sicherheitsgrenzen.

## Abnahmekriterien für den MVP

- Ein registrierter interaktiver Client kann sich mit Authorization Code + PKCE anmelden und erhält nur die konfigurierten Claims/Scopes.
- Ein vertraulicher Dienst-Client erhält per Client Credentials ausschließlich erlaubte Scopes.
- Nicht registrierte Clients, unzulässige Redirect-URIs und nicht erlaubte Scopes werden abgewiesen.
- Logout beendet die konfigurierte Sitzung; das Verhalten für bestehende Tokens ist ausdrücklich dokumentiert.
- Widerruf verhindert die weitere Nutzung der unterstützten widerrufbaren Credentials gemäß der festgelegten Semantik.
- Administrative Funktionen sind serverseitig geschützt und sicherheitsrelevante Änderungen nachvollziehbar.
- Build, automatisierte Tests und lokaler Start über den Aspire-AppHost sind reproduzierbar.

## Noch offene Entscheidungen

1. Welche konkrete Containerplattform und welches Deployment-Ziel werden verwendet?
2. Sind MFA oder externe Identity Provider nach dem lokalen Konto-MVP vorgesehen?
3. Welche .NET-Protokollbibliothek erfüllt Lizenz-, OIDC- und Betriebsanforderungen?
4. Welche Anforderungen gelten für Hochverfügbarkeit, Schlüsselverwaltung und Backup/Restore?
