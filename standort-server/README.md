# Standort-Server

Kleine Seite fürs Handy mit zwei Wegen zum Ort:

- **Router-Adressen** (genau): Der Server fragt die Google Geolocation API.
- **WLAN-Namen** (ungenauer): Der Server sucht die seltensten Namen bei WiGLE. Einen Ort gibt es nur, wenn mindestens
  3 verschiedene Namen dicht beieinander liegen. Einzelne Namen sucht er nie, und Netze mit `_nomap` lässt er aus.
  Orte, die man mit GPS gemerkt oder schon gefunden hat, erkennt das Handy ohne Abfrage (nur im Browser gespeichert).

Die Schlüssel stehen nur auf dem Server (Railway → *Variables*), nie hier und nie auf dem Handy.

| Variable | Bedeutung |
|---|---|
| `GOOGLE_API_KEY` | für Router-Adressen: Schlüssel, in der Google Cloud Console auf die Geolocation API beschränkt |
| `PASSWORT` | Zugang zur Seite, mindestens 12 Zeichen |
| `WIGLE_TOKEN` | für WLAN-Namen: `API-Name:API-Token` von wigle.net/account |
| `GRENZE_WIGLE` | höchstens so viele WiGLE-Abfragen am Tag (ab Werk 20; WiGLE erlaubt neuen Konten oft weniger) |
| `GRENZE_TAG` | höchstens so viele Abfragen am Tag (ab Werk 50) |
| `GRENZE_MONAT` | … und im Monat (ab Werk 1000) |

Railway: neuer Dienst aus diesem Repository, *Root Directory* `/standort-server`, Variablen eintragen, unter
*Networking* eine Domain erzeugen. Die Zähler beginnen bei jedem Neustart bei 0. Standorte, Router und Namen
werden nicht protokolliert. Antworten von WiGLE bleiben bis zum Neustart im Arbeitsspeicher, um Abfragen zu sparen.
