# Standort-Server

Kleine Seite fürs Handy: Liste von WLAN-Routern einfügen, der Server fragt die **Google Geolocation API** und zeigt den Ort.
Der API-Schlüssel steht nur auf dem Server (Railway → *Variables*), nie hier und nie auf dem Handy.

| Variable | Bedeutung |
|---|---|
| `GOOGLE_API_KEY` | Schlüssel, in der Google Cloud Console auf die Geolocation API beschränkt |
| `PASSWORT` | Zugang zur Seite, mindestens 12 Zeichen |
| `GRENZE_TAG` | höchstens so viele Abfragen am Tag (ab Werk 50) |
| `GRENZE_MONAT` | … und im Monat (ab Werk 1000) |

Railway: neuer Dienst aus diesem Repository, *Root Directory* `/standort-server`, Variablen eintragen, unter
*Networking* eine Domain erzeugen. Die Zähler beginnen bei jedem Neustart bei 0. Standorte und Router werden
weder gespeichert noch protokolliert.
