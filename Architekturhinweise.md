## Meine zusätzlichen Architekturhinweise

Drei Punkte würde ich bei diesem Vorhaben besonders im Auge behalten.

### 1. Abgrenzung zum Device Code Flow

Dein Verfahren hat viele Gemeinsamkeiten mit RFC 8628, ist aber nicht identisch.

Ich würde deshalb zunächst prüfen lassen, ob sich dein Konzept als Erweiterung des Device Authorization Grant realisieren lässt oder ob ein eigener Grant Type tatsächlich Vorteile bietet.

Der wesentliche Unterschied: Du möchtest eine Identitätsinfrastruktur ohne Client-Registrierung. Das ist eine weitergehende Architekturentscheidung.

### 2. Identitätstoken und Access Token

Hier würde ich die Begriffe sauber auseinanderhalten:

| Token | Zweck |
|---|---|
| Identity Assertion | Bestätigt die Identität eines Benutzers |
| Access Token | Ermöglicht den Zugriff auf geschützte Ressourcen |

Ein klassisches OIDC ID Token ist an einen Client adressiert. Deine neutrale Identity Assertion ist etwas anderes.

Das sollte auch in der Implementierung nicht vermischt werden.

### 3. Eine wichtige Sicherheitsentscheidung: Token-Bindung

Dein Modell verzichtet bewusst auf die Client-Registrierung. Damit entfällt aber auch eine wichtige Möglichkeit, die Verwendung eines Tokens einzuschränken.

Ich würde deshalb unbedingt untersuchen, ob du deine Tokens mittels DPoP (RFC 9449) an einen kryptografischen Schlüssel binden möchtest.

Das würde insbesondere verhindern, dass ein gestohlenes Token ohne den zugehörigen privaten Schlüssel beliebig verwendet werden kann.
