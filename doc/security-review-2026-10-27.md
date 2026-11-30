# Sicherheits- und Dependency-Review

Datum: 27.10.2026  
Projekt: Gatehouse (C++20, Crow, SQLite, Kerberos, LDAP, Guacamole)

## Ergebnis

Vor einem produktiven Einsatz sollten insbesondere das Logging von
Guacamole-Schlüsselmaterial, die HTML-Ausgabe unzureichend escapeter Eingaben,
die Kerberos-Identitätszuordnung und die Behandlung widerrufener Einladungen
überarbeitet werden. Bibliotheksupdates allein beheben diese Anwendungsfehler nicht.

Dieses Review dokumentiert die Untersuchung; es implementiert keine Korrekturen
und installiert keine Updates. Die Einstufungen sind qualitative Prioritäten,
keine berechneten CVSS-Werte.

## Umfang und Grenzen

- Statische Prüfung der Authentifizierung, HTTP-Routen, Einladungsabläufe,
  Datenbankzugriffe, LDAP-/SMTP-Anbindung und Guacamole-Integration.
- Prüfung von CMake-Abhängigkeiten und der ausgelieferten systemd-Unit.
- Inventur der auf dem Untersuchungsrechner installierten Systembibliotheken
  sowie Abgleich mit Hersteller-Releases und dem Debian Security Tracker.
- Ausführung der bestehenden Core-Tests mit AddressSanitizer und
  UndefinedBehaviorSanitizer in einem separat kompilierten Testprogramm.
- Kein vollständiger Integrationstest gegen Kerberos, LDAP, SMTP oder Guacamole;
  keine Untersuchung einer Produktionsinstallation und kein vollständiger Pentest.

Die Codebefunde sind durch die Implementierung belegt. Ihre Auswirkungen wurden
nicht durch einen Ende-zu-Ende-Angriff auf eine laufende Umgebung nachgewiesen.
Konfigurationsabhängige Voraussetzungen sind bei den Befunden genannt.

## Sicherheitsbefunde

### SEC-01 — Kritisch: Guacamole-Schlüssel und Zugangstoken im Log

**Fundstelle:** [src/app/routes_guacamole.cc](../src/app/routes_guacamole.cc),
`BuildGuacData()`.

Die Funktion schreibt das Klartext-JSON einschließlich des Zugangstokens sowie
den vollständig dekodierten gemeinsamen Guacamole-Schlüssel nach `stderr`.
Leser entsprechender Logs können damit eigene Guacamole-Authentifizierungsdaten
signieren und verschlüsseln. Das kurzlebige Credential-Fetch-Token kann außerdem
vor seinem Verbrauch zum Abruf des zugehörigen Kerberos-Caches verwendet werden.

**Maßnahmen:** Schlüssel und Token vollständig aus Logs entfernen. Wenn diese
Version mit einem produktiven Schlüssel verwendet wurde, diesen rotieren und
auch Logexporte, Journale und Backups bei der Behandlung der Offenlegung beachten.

### SEC-02 — Hoch: Reflektiertes XSS durch JSON-Escaping in HTML

**Fundstellen:** [src/app/routes_auth.cc](../src/app/routes_auth.cc),
`GET /login`; [src/app/routes_portal.cc](../src/app/routes_portal.cc);
[src/app/routes_invite.cc](../src/app/routes_invite.cc);
[src/app/http_utils.cc](../src/app/http_utils.cc), `HtmlPage()`.

Der frei steuerbare Query-Parameter `err` wird auf der Loginseite mit
`crow::json::escape()` in HTML eingesetzt. JSON-Escaping maskiert keine
HTML-Tags. Entsprechend präparierte Links können JavaScript im Ursprung der
Anwendung ausführen. Die aktuelle CSP erlaubt mit `unsafe-inline` auch
Inline-Skripte. Ähnliche Ausgaben existieren in Portal- und Einladungsseiten,
darunter Werte innerhalb von HTML-Attributen.

**Maßnahmen:** HTML-Text und HTML-Attribute kontextgerecht escapen, sämtliche
vergleichbaren Ausgabestellen prüfen und Inline-JavaScript anschließend auf
externe Dateien oder Nonces umstellen. Regressionstests müssen sowohl Tags als
auch Anführungszeichen in Attributwerten abdecken.

### SEC-03 — Hoch, konfigurationsabhängig: Kerberos-Realm geht bei Autorisierung verloren

**Fundstellen:** [src/infra/krb5_client.cc](../src/infra/krb5_client.cc),
`MakePrincipal()`; [src/app/auth.cc](../src/app/auth.cc),
`CanonicalUidFromUsername()` und `AuthService::Verify()`;
[src/app/server_context.cc](../src/app/server_context.cc), `IsAdminUid()`.

Explizit angegebene Realms werden unverändert an Kerberos übergeben. Nach einer
erfolgreichen Anmeldung wird die lokale UID jedoch aus der Eingabe durch
Abschneiden ab `@` gebildet. Damit können beispielsweise `admin@FREMDREALM` und
der lokale Benutzer `admin` dieselbe für Berechtigungen verwendete UID erhalten.
Voraussetzung ist, dass die lokale Kerberos-Konfiguration den fremden Realm
auflösen und dessen KDC erreichen kann und die Anmeldung dort erfolgreich ist.

**Maßnahmen:** Erlaubte Realms ausdrücklich einschränken. Die lokale Identität
aus dem verifizierten Principal ableiten und Realm, UID und Tenant eindeutig
zuordnen. Fremde Realms und gleichnamige Benutzer in Regressionstests abdecken.

### SEC-04 — Hoch: Widerruf und Ablauf einer Einladung sperren bestehende Sessions nicht zuverlässig

**Fundstellen:** [src/app/routes_invite.cc](../src/app/routes_invite.cc),
`POST /invite/complete` und OTP-Routen;
[src/app/server_context.cc](../src/app/server_context.cc), `RequireInviteSession()`;
[src/infra/invite_repo.cc](../src/infra/invite_repo.cc), Widerrufsfunktionen.

Der Abschluss prüft Session, CSRF-Token und erfolgreiche OTP-Verifikation,
anschließend aber nur die Existenz der Einladung. Widerruf, Ablauf und bereits
abgeschlossener Status werden vor den Änderungen nicht erneut geprüft.
`RequireInviteSession()` prüft ebenfalls nicht den Zustand der Einladung.
Eine zuvor angelegte, noch gültige Session kann dadurch trotz Widerruf weiter
für den Abschluss verwendet werden; eine vorhandene OTP-Verifikation reicht aus.
Eine Prüfung allein auf der GET-Seite schützt den POST-Endpunkt nicht.

**Maßnahmen:** Den Einladungszustand vor jeder Mutation prüfen, Sessions beim
Widerruf invalidieren und den Abschluss gegen parallele Zustandswechsel sichern.
Externe Kerberos-/LDAP-Änderungen benötigen eine ausdrücklich modellierte
Fehlerbehandlung, da sie nicht Teil einer SQLite-Transaktion sind.

### SEC-05 — Hoch bei unsicherer Konfiguration: LDAP-Simple-Bind ohne TLS

**Fundstelle:** [src/infra/ldap_directory.cc](../src/infra/ldap_directory.cc),
Verbindungsaufbau; außerdem das Produktionsbeispiel in [README.md](../README.md).

Bei `ldap://` ohne aktiviertes StartTLS wird lediglich gewarnt. Danach wird
der Simple-Bind einschließlich Passwort unverschlüsselt durchgeführt. Ein
Angreifer auf dem Netzwerkpfad kann die Zugangsdaten mitlesen. Das dokumentierte
Produktionsbeispiel verwendet ebenfalls `ldap://` ohne `--ldap-starttls`.

**Maßnahmen:** TLS mit Zertifikatsprüfung verpflichtend machen und unsichere
Produktionskonfigurationen beim Start ablehnen. Dokumentation korrigieren.

### SEC-06 — Mittel: Einladungs-Cookie ignoriert Secure-Konfiguration

**Fundstelle:** [src/app/routes_invite.cc](../src/app/routes_invite.cc),
`GET /invite/accept`.

Das Einladungs-Cookie erhält kein `Secure`-Attribut, auch wenn
`--secure-cookies` gesetzt ist. Bei erreichbarem HTTP kann es unverschlüsselt
übertragen werden.

**Maßnahmen:** Cookie-Attribute zentral erzeugen und die Secure-Konfiguration
konsistent anwenden. HTTPS am vorgeschalteten Proxy erzwingen.

### SEC-07 — Mittel: Login-Limit kann Nutzer hinter einem Proxy gemeinsam sperren

**Fundstellen:** [src/app/server_context.cc](../src/app/server_context.cc),
`LoginRateLimiter::Check()`; [include/app/server_context.h](../include/app/server_context.h).

Das Limit von zehn Versuchen in fünf Minuten verwendet die direkte Peer-IP.
Hinter einem gemeinsamen Reverse-Proxy teilen Nutzer damit denselben Zähler.
Ein Angreifer kann das Limit aufbrauchen und andere Anmeldungen verhindern.
Zusätzlich werden alte IP-Einträge nie entfernt; nach 100.000 verschiedenen
Einträgen werden neue IPs dauerhaft bis zum Prozessneustart abgewiesen.

**Maßnahmen:** Client-Adressen ausschließlich über ausdrücklich vertrauenswürdige
Proxies bestimmen, kontobezogene Limits ergänzen und abgelaufene Einträge löschen.
Ungeprüftes Vertrauen in beliebige `X-Forwarded-For`-Header wäre keine sichere Lösung.

### SEC-08 — Mittel: Gemeinsam verwendete SQLite-Verbindung isoliert Requests nicht

**Fundstellen:** [src/app/http_server.cc](../src/app/http_server.cc), Repository-
Initialisierung; [src/infra/sqlite_db.cc](../src/infra/sqlite_db.cc);
[src/infra/invite_otp_repo.cc](../src/infra/invite_otp_repo.cc);
[src/infra/cred_fetch_token_repo.cc](../src/infra/cred_fetch_token_repo.cc).

Mehrere HTTP-Worker verwenden dieselbe SQLite-Verbindung. `SQLITE_OPEN_FULLMUTEX`
serialisiert einzelne API-Aufrufe, nicht komplette Abfolgen zwischen `BEGIN`
und `COMMIT`. Schreibzugriffe anderer Requests können dadurch in eine fremde
Transaktion geraten und beispielsweise mit zurückgerollt werden. Konkurrierende
Transaktionsanfänge können außerdem fehlschlagen. Ein konkreter Autorisierungs-
Bypass durch dieses Verhalten wurde nicht nachgewiesen.

**Maßnahmen:** Getrennte Verbindungen pro Worker/Request oder eine konsistente
Sperre verwenden, die vollständige Transaktionen und alle konkurrierenden
Zugriffe umfasst. Parallelität gezielt mit Integrationstests prüfen.

### SEC-09 — Härtung: systemd-Service verwendet standardmäßig root

**Fundstelle:** [data/gatehouse.service](../data/gatehouse.service).

Die ausgelieferte Unit setzt weder `User=` noch `Group=`. Ohne externes Override
läuft sie als Systemdienst mit root-Rechten. Die vorhandenen Schutzoptionen
wie `ProtectSystem=strict` und `NoNewPrivileges=yes` sind sinnvoll, ersetzen
aber keinen unprivilegierten Dienstbenutzer.

**Maßnahmen:** Eigenen Dienstbenutzer einsetzen, Dateirechte entsprechend setzen
und die benötigten Fähigkeiten begrenzen.

### SEC-10 — Verfügbarkeit: SMTP-Aufrufe ohne explizite Zeitlimits

**Fundstelle:** [src/app/email_sender.cc](../src/app/email_sender.cc), `SendMailSmtps()`.

Der synchrone Aufruf `curl_easy_perform()` erfolgt ohne explizite Verbindungs-
und Gesamtzeitlimits. Ein nicht antwortender Mailserver kann HTTP-Worker lange
blockieren. Dies ist von Mailserver und Netzwerkverhalten abhängig.

**Maßnahmen:** Verbindungs- und Transferzeitlimits setzen; bei Bedarf Versand
über eine begrenzte Hintergrundwarteschlange abwickeln.

## Abhängigkeiten und Updatebedarf

Die Systemversionen gelten für den Untersuchungsrechner mit Debian 13 (Trixie).
Für Produktionssysteme ist eine separate Inventur erforderlich. Debian-Versionen
mit zurückportierten Sicherheitskorrekturen dürfen nicht allein anhand der
Upstream-Versionsnummer als verwundbar eingestuft werden.

| Abhängigkeit | Gefundene Version | Bewertung |
| --- | --- | --- |
| Crow | CMake-Pin `v1.3.0` | Zeitnah aktualisieren. Das aktuell veröffentlichte Release `v1.3.4` enthält Sicherheitskorrekturen; nachfolgende Releases gegenüber 1.3.0 enthalten auch Parserkorrekturen. |
| GoogleTest | CMake-Pin `v1.14.0` | Update auf `v1.18.0` sinnvoll. Testabhängigkeit; C++20 erfüllt die C++17-Mindestanforderung. |
| OpenSSL | `3.5.7-1~deb13u3` | Entspricht dem abgeglichenen Trixie-Security-Paket. Kein zusätzlicher Versionssprung aus dieser Prüfung erforderlich. |
| libcurl | `8.14.1-2+deb13u7` | Aktuelles Trixie-Security-Paket; Tracker enthält weiterhin offene Meldungen. Kein konkreter Exploit im untersuchten SMTP-Pfad nachgewiesen. |
| SQLite | `3.46.1-7+deb13u2` | Aktuelles Trixie-Paket mit Backports. Verbleibende Meldungen bedeuten nicht automatisch Erreichbarkeit über Gatehouses gebundene SQL-Abfragen. |
| MIT Kerberos | `1.21.3-5+deb13u1` | Aktueller Trixie-Stand. Offene Meldungen weiter beobachten; die unten genannten DoS-Probleme betreffen KDC-/GSS-Acceptor-Funktionen. |
| OpenLDAP | `2.6.10+dfsg-1` | Aktueller Trixie-Stand. Die anwendungsseitige TLS-Konfiguration ist hier vorrangig zu korrigieren. |
| Boost | Entwicklungspaket `1.83.0.2+b2` | Inventarwert; kein abschließender Schwachstellenabgleich. Für den regulären Build fehlt hier die `boost_system`-Entwicklungskomponente. |

Crow 1.3.4 ist nicht pauschal frei von bekannten Problemen: Advisory
`GHSA-mxx5-m65w-5qv2` nennt 1.3.5 als korrigierte Version für ein WSS-Payload-Limit.
Zum Recherchezeitpunkt meldete die GitHub-Releases-API weiterhin 1.3.4 als neuestes
veröffentlichtes Release. Gatehouse registriert derzeit keine WebSocket-Routen;
die WSS-Lücke ist damit im untersuchten Anwendungscode nicht unmittelbar erreichbar.
Auch andere Crow-Advisories sind anhand der tatsächlich verwendeten Funktionen
zu bewerten, nicht pauschal als ausnutzbare Gatehouse-Lücken zu zählen.

`apt list --upgradable` zeigte anhand der vorhandenen lokalen Paketlisten keine
Updates. Das ersetzt keine Prüfung mit frisch aktualisierten Paketindizes.
Systempakete wurden nicht verändert.

### Quellen zum Dependency-Abgleich

- [Crow-Releases](https://github.com/CrowCpp/Crow/releases)
- [Crow-Sicherheitsmeldungen](https://github.com/CrowCpp/Crow/security/advisories)
- [Crow: WSS-Limit, GHSA-mxx5-m65w-5qv2](https://github.com/CrowCpp/Crow/security/advisories/GHSA-mxx5-m65w-5qv2)
- [Crow: Redirect, GHSA-x6vq-298x-6qgq](https://github.com/CrowCpp/Crow/security/advisories/GHSA-x6vq-298x-6qgq)
- [GoogleTest-Releases](https://github.com/google/googletest/releases)
- [Debian: OpenSSL](https://security-tracker.debian.org/tracker/source-package/openssl)
- [Debian: curl](https://security-tracker.debian.org/tracker/source-package/curl)
- [Debian: SQLite](https://security-tracker.debian.org/tracker/source-package/sqlite3)
- [Debian: Kerberos](https://security-tracker.debian.org/tracker/source-package/krb5)
- [Debian: OpenLDAP](https://security-tracker.debian.org/tracker/source-package/openldap)
- [Kerberos: GSS-Acceptor-DoS, CVE-2026-107778](https://security-tracker.debian.org/tracker/CVE-2026-107778)
- [Kerberos: KDC-DoS, CVE-2026-107708](https://security-tracker.debian.org/tracker/CVE-2026-107708)

## Validierung

Der reguläre Configure-Aufruf mit aktivierten Sanitizern scheiterte an der
fehlenden CMake-Paketkonfiguration für `boost_system`:

```sh
cmake -S . -B /tmp/gatehouse-audit-build -DGATEHOUSE_ENABLE_ASAN=ON
```

Die bestehenden Core-Tests wurden deshalb separat mit dem installierten
GoogleTest kompiliert und ausgeführt:

```sh
g++ -std=c++20 -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Iinclude tests/core_*_test.cc \
  src/core/result.cc src/core/crypto_aead.cc src/core/hex.cc \
  src/core/random.cc src/core/sha256.cc src/core/time.cc src/core/url.cc \
  -lcrypto -lgtest_main -lgtest -pthread \
  -o /tmp/gatehouse-core-audit-tests
/tmp/gatehouse-core-audit-tests
```

**Ergebnis:** 91 Tests aus 16 Test-Suites bestanden, ohne gemeldete
AddressSanitizer-/UndefinedBehaviorSanitizer-Befunde. Dieser Lauf verwendet
nicht zwingend die in CMake gepinnte GoogleTest-Version und ersetzt keinen
erfolgreichen Gesamtbuild. Die Tests decken Core-Hilfsfunktionen ab, nicht die
HTTP-, Autorisierungs-, Einladungs- oder parallelen Datenbankabläufe.

## Empfohlene Reihenfolge

1. SEC-01 bis SEC-04 beheben; gegebenenfalls den verwendeten Guacamole-Schlüssel rotieren.
2. LDAP-TLS und Cookie-Sicherheit verbindlich machen; Proxy-/Rate-Limit-Verhalten korrigieren.
3. Crow aktualisieren, Dependency-Versionen reproduzierbar pinnen und Gesamtbuild herstellen.
4. Integrationstests für XSS-Abwehr, Realm-Zuordnung, Einladungswiderruf und Parallelität ergänzen.
5. Datenbankzugriffe isolieren, SMTP-Zeitlimits setzen und Dienstrechte reduzieren.

Der ältere Auditbericht im Projekt wurde nicht ungeprüft übernommen. Beispielsweise
ist die dort bzw. in der README beschriebene Demo-Anmeldung mit beliebigen Passwörtern
im untersuchten Authentifizierungspfad nicht vorhanden: Dieser ruft Kerberos auf.
