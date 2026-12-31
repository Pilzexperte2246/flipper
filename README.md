# Flipper Fernbedienung

Die Fernbedienungs-Seite für das Flipper-WLAN-Modul („Flipper WLAN-Remote“) – für den
**Fernzugriff übers Internet**. Unterwegs kann das Handy die Seite nicht vom Modul laden,
deshalb liegt sie hier (GitHub Pages).

- `index.html` ist dieselbe Datei wie im Modul (Firmware 1.31.7). Sie erkennt selbst, dass sie
  aus dem Internet kommt, und verbindet sich dann über den MQTT-Vermittler mit dem Modul –
  Ende-zu-Ende verschlüsselt.
- Hier liegt **kein Schlüssel**. Den bekommt nur das eigene Handy über den Kopplungslink
  (⚙️ → Fernzugriff übers Internet → Kopplungslink erzeugen). Der Teil hinter `#` wird nie an
  GitHub geschickt.
- `firmware.bin` und `version.json` sind für das **Firmware-Update aus der App** (⚙️ → Firmware-Update):
  Die App prüft hier, ob es eine neuere Version gibt, lädt `firmware.bin`, vergleicht Größe und
  MD5 aus `version.json` und legt die Datei über das Modul auf die SD-Karte des Flippers
  (`apps_data/esp_flasher/`). Aufgespielt wird sie am Flipper mit dem ESP Flasher.
- Bei einer neuen Version alle drei Dateien hier ersetzen.
- `standort-server/` ist ein eigener kleiner Server (Railway) für Standort-Abfragen vom Handy. Er gehört nicht zur
  Fernbedienungs-Seite; Anleitung dort in der README.
