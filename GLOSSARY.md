# Identity Server

Begriffe für die Identitätsbestätigung und die verifizierten Ressourcen dieses Projekts.

## Sprache

**Benutzer**:
Eine Person mit einer stabilen UUID und eigenen Anmeldeinformationen.
_Vermeiden_: Client, Konto

**Client-Anwendung**:
Ein nicht beim Identity Server registriertes Programm, das eine Authentifizierungstransaktion startet und deren Ergebnis über den direkten Kanal abruft.
_Vermeiden_: Client-Identität, vertrauenswürdiger Client

**Ressource**:
Ein Dienst, der eine HTTPS-Domäne kontrolliert und unter einem eindeutigen Ressourcennamen eine Audience registriert. Eine Ressource ist keine Berechtigung.
_Vermeiden_: Client, Scope

**Audience**:
Die kanonische HTTPS-URI einer verifizierten Ressource, für die genau ein Access Token bestimmt ist.
_Vermeiden_: Ressourceberechtigung, Rolle

**Identitätsbestätigung**:
Eine eigene signierte Aussage über eine Benutzeridentität, die kein OIDC-ID-Token und kein Access Token ist.
_Vermeiden_: ID Token

**Authentifizierungstransaktion**:
Ein zeitlich begrenzter Ablauf, der eine Benutzeranmeldung und eine ausdrückliche Zustimmung an eine einzige Audience bindet und genau einmal ein Ergebnis ausgeben kann.
_Vermeiden_: Sitzung, Client-Autorisierung

**Benutzercode**:
Ein kurzlebiger Code, den der Benutzer ausschließlich im Browser beim Identity Server eingibt, um eine ausstehende Transaktion zu finden.
_Vermeiden_: Abrufgeheimnis

**Abrufgeheimnis**:
Ein hochentropischer Kanal-A-Geheimwert, der den Client zum Statusabruf und Tokenempfang berechtigt und nie im Browser auftaucht.
_Vermeiden_: Benutzercode, Client Secret

**Domänennachweis**:
Ein einmaliger Challenge-Wert, den der Identity Server unter einem festen HTTPS-Pfad einer Ressourcendomäne abruft, um deren Kontrolle zu verifizieren.
_Vermeiden_: Ressourcenberechtigung
