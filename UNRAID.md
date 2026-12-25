# Kontor auf Unraid

Der Container liefert die App aus, speichert alle Daten in `/mnt/user/appdata/kontor`
und ruft Umsätze per FinTS bei der Bank ab. Deine Daten gehen nur an deine Bank.
Kurse holt der Server bei onvista, dorthin geht nur die ISIN. Die PIN wird nur gespeichert, wenn du das
beim Abruf anhakst, und dann verschlüsselt (siehe Abschnitt 5).

## 1. Code auf den Server holen

Im Unraid-Terminal (oben rechts `>_`):

```bash
git clone https://github.com/wumonline/kontor.git /mnt/user/appdata/kontor-src
```

Später aktualisieren mit `cd /mnt/user/appdata/kontor-src && git pull`, danach Schritt 2 wiederholen.

Ohne Git: auf GitHub unter **Code → Download ZIP** herunterladen und nach `/mnt/user/appdata/kontor-src` entpacken.

## 2. Image bauen

Im Unraid-Terminal (oben rechts `>_`):

```bash
cd /mnt/user/appdata/kontor-src
docker build -t kontor:latest -t kontor:$(cat VERSION) .
```

Für spätere Updates siehe [Updates und Versionen](#updates-und-versionen).

## 3. Container anlegen

Vorlage einmalig kopieren:

```bash
cp /mnt/user/appdata/kontor-src/unraid/kontor.xml /boot/config/plugins/dockerMan/templates-user/my-kontor.xml
```

Dann im Reiter **Docker** → **Container hinzufügen** → Vorlage **kontor** wählen:

| Feld | Empfehlung |
|---|---|
| Web-Port | 8090 (oder ein freier Port) |
| Daten | `/mnt/user/appdata/kontor` |
| Passwort | für den ersten Start setzen, der Benutzername im Anmeldefenster ist beliebig. Kontor speichert es als Hash in `appdata/kontor/auth.json`; danach kann das Feld leer bleiben. Ändern in Kontor unter **Einstellungen → Sicherheit** |
| Eingangsordner | `/mnt/user/finanzen/eingang`, siehe Abschnitt 6 |
| FinTS-Produkt-ID | siehe Abschnitt 5 |

**Anwenden**, danach ist die App unter `http://<unraid-ip>:8090` erreichbar.

Alternativ mit Docker Compose: `docker-compose.yml` in diesem Ordner anpassen und `docker compose up -d --build`.

## 4. Bisherige Daten übernehmen

Die Daten aus dem Browser-Prototyp liegen nur in diesem Browser. So kommen sie auf den Server:

1. Im bisherigen Browser-Prototyp unter **Konten & Daten** ein **Backup herunterladen**.
2. Die App über `http://<unraid-ip>:8090` öffnen, dort **Backup wiederherstellen** und die Datei wählen.

Unten links steht dann „Daten liegen auf deinem Server“.
Abgelegte Kontoauszüge (PDF/CSV) sind nicht im Backup und müssen bei Bedarf neu abgelegt werden.

## 5. Online-Abruf (FinTS)

1. **Konten & Daten** → Institut → **Online-Zugang einrichten** → Verfahren „FinTS / HBCI“.
2. Bankleitzahl, FinTS-Adresse und Anmeldename eintragen. Die FinTS-Adresse nennt die Bank
   (oft im Hilfebereich unter „Finanzsoftware“ oder „HBCI/FinTS“).
3. **Verbindung testen**: PIN eingeben, TAN-Verfahren wählen, in der Banking-App freigeben.
   Die App zeigt die Konten, die die Bank meldet. Damit sie automatisch zugeordnet werden,
   bei den Konten die IBAN eintragen.
4. **Umsätze abrufen**: holt Umsätze und Saldo. Schon vorhandene Buchungen werden übersprungen,
   der Saldo landet als „Stand laut Bank“ beim Konto.

**Produkt-ID:** Banken verlangen seit 2019 eine bei der Deutschen Kreditwirtschaft registrierte
Software-Kennung. Die Registrierung ist kostenlos (Antrag über die Website der Deutschen Kreditwirtschaft
zum FinTS-Produktregistrierungsverfahren) und dauert einige Wochen. Ohne sie ist kein Abruf möglich:
Die Bibliothek python-fints verlangt sie zwingend, und die App sperrt die Knöpfe mit einem Hinweis.
Die Nummer im Container als `FINTS_PRODUCT_ID` eintragen. Sie gilt nur für das eigene Produkt und darf nicht
veröffentlicht werden; wer Kontor selbst baut, registriert sich selbst. Neue Nummern erreichen die Banken
gesammelt einmal pro Woche und werden je nach Bank erst nach Tagen bis Wochen aktiv. Bis dahin kann ein Abruf
scheitern, obwohl der Verbindungstest klappt. Die Antwortcodes der Bank stehen im Container-Log (`FinTS …`).

**PIN speichern:** Im Abrufdialog „PIN verschlüsselt speichern“ anhaken. Das geht nur, wenn ein Kontor-Passwort
gesetzt ist: Der Schlüssel (AES-256-GCM) wird bei jeder Anmeldung aus dem Passwort abgeleitet und nirgends abgelegt,
in `appdata/kontor/tresor.json` steht nur der verschlüsselte Wert. Gespeichert wird erst nach erfolgreicher
Anmeldung bei der Bank; lehnt die Bank eine gespeicherte PIN ab, wird sie gelöscht. Beim Ändern des Passworts in
Kontor werden die PINs neu verschlüsselt. Wird das Passwort über `auth.json` zurückgesetzt, sind die gespeicherten
PINs verloren und müssen neu eingegeben werden. Nötig ist das Paket `cryptography` (im Image enthalten; nach dem
Update auf 0.14 einmal neu bauen).

Die Bank erkennt den Server nach dem ersten Abruf wieder (der Zustand liegt in `appdata/kontor/fints`).
Eine erneute starke Freigabe verlangt sie dann typischerweise erst nach 90 Tagen.

## 6. Eingangsordner für Bankdateien

Im Container ist `/eingang` ein eigener Ordner, standardmäßig `/mnt/user/finanzen/eingang`.
Gib die Freigabe `finanzen` per SMB frei (Reiter **Shares**), dann kannst du heruntergeladene Dateien vom PC direkt
dort hineinlegen oder den Download-Ordner des Browsers dorthin zeigen lassen.

Solange die App in einem Browser offen ist, prüft sie den Ordner jede Minute:

| Datei | Was passiert |
|---|---|
| CSV mit Umsätzen | Import, wenn IBAN oder Kontonummer (in der Datei oder im Dateinamen) zu genau einem Konto passt. Duplikate werden übersprungen, Regeln angewendet. |
| Trade-Republic-Export | Import, sobald Cash-Konto und Depot einmal von Hand angelegt sind |
| Depotübersicht (z. B. ING) | Bestand abgleichen, sobald das Depot über die Depotnummer bekannt ist |
| PDF-Kontoauszug | Ablage beim Konto, wenn IBAN oder Kontonummer im Text zu genau einem Konto passt |
| alles andere | kommt nach `eingang/Inbox`, mit Begründung unter **Import → Eingang** |

In der Inbox kannst du Dateien von Hand importieren, einem Konto zuordnen, erneut prüfen lassen
(z. B. nachdem du beim Konto die IBAN eingetragen hast) oder verwerfen. Verarbeitete Dateien liegen danach in
`appdata/kontor/kontoauszuege/<Konto>`, verworfene in `appdata/kontor/papierkorb`. Gelöscht wird nichts.

Belege zu Buchungen (Rechnungen, Fotos) liegen in `appdata/kontor/belege/<Konto>/<Jahr>`. Ein PDF in der
Inbox lässt sich mit **Als Beleg …** einer Buchung zuordnen.

PDFs müssen echten Text enthalten. Eingescannte Auszüge ohne Texterkennung landen in der Inbox.

## Sicherheit

- **Passwort setzen.** Ohne Passwort kann jeder im Heimnetz die Finanzdaten sehen. Adressen aus dem Internet weist
  Kontor dann ab. Hinter einem Reverse Proxy oder bei IPv6-Freigaben über Docker erkennt es sie aber nicht, und ein
  eigenes Netz mit öffentlichen Adressen muss als Heimnetz eingetragen sein. Gespeichert wird nur ein
  Hash (PBKDF2-SHA256) in `appdata/kontor/auth.json`, nicht das Passwort. Statt Klartext in der Vorlage geht auch
  die Variable `APP_PASSWORD_HASH`; den Wert erzeugt `docker exec -it kontor python /srv/server/app.py hash`.
  **Passwort vergessen:** `appdata/kontor/auth.json` löschen, in der Vorlage ein neues Passwort eintragen, Container neu starten.
  Ist dort `APP_PASSWORD_HASH` gesetzt, die Variable dabei leeren: Sie hat Vorrang vor dem neuen Passwort.
  Dasselbe hilft, wenn die Datei beschädigt ist: Kontor bleibt dann gesperrt, statt ohne Anmeldung zu starten.
- **Anmelden.** Im Browser zeigt Kontor eine Anmeldeseite, die auch Passwortmanager ausfüllen können. Der Benutzername ist
  beliebig, außer bei der Anmeldung an einem einzelnen Profil. Danach gilt die Anmeldung für diesen Browser, bis er
  geschlossen wird oder 12 Stunden nichts passiert, mit „angemeldet bleiben“ 30 Tage. **Abmelden** steht unter
  Einstellungen → Sicherheit. Nach einem Neustart des Containers melden sich alle neu an: Die Anmeldungen liegen nur im
  Arbeitsspeicher. Skripte und andere Programme melden sich wie bisher per HTTP Basic an (`curl -u x:passwort …`).
- Nicht ins Internet freigeben. Für den Zugriff von unterwegs WireGuard (in Unraid eingebaut) nutzen.
- **Zugriff über VPN begrenzen:** In Kontor unter **Einstellungen → Sicherheit** wählen, was Geräte außerhalb des
  Heimnetzes dürfen: voller Zugriff, nur lesen oder gesperrt. Heimnetz sind standardmäßig `192.168.0.0/16` und
  `172.16.0.0/12`; das Unraid-WireGuard (meist `10.253.0.x`) zählt damit als „von außen“. Gespeichert in
  `appdata/kontor/access.json`, ändern lässt es sich nur aus dem Heimnetz. Ist die Datei beschädigt, bleibt Kontor von
  außen gesperrt, bis du die Regeln im Heimnetz neu speicherst. Als Heimnetz gelten dann die noch lesbaren Netze, sonst die
  Vorgaben. Liegt dein Netz nicht darin, z. B. `10.0.0.x`, trage es in die Datei ein und starte den Container neu:
  `{"remote": "off", "nets": ["10.0.0.0/24"]}` (`off` gesperrt, `read` nur lesen, `full` voller Zugriff). Ganz ohne die Datei
  gelten die Vorgaben, und von außen ist voller Zugriff möglich.
- Zwischen Browser und Server läuft die PIN unverschlüsselt über HTTP, solange kein HTTPS davor sitzt.
  Im eigenen Netz ist das vertretbar; mit einem Reverse Proxy (z. B. Nginx Proxy Manager) und HTTPS ist es besser.
- **Schutz vor fremden Webseiten:** Kontor nimmt Änderungen nur von seiner eigenen Oberfläche an. Eine andere Webseite,
  die nebenbei im Browser offen ist, kann keine Befehle an Kontor schicken. Außerdem antwortet Kontor nur unter
  IP-Adressen, Namen ohne Punkt (z. B. `tower`) und lokalen Namen (`.local`, `.lan`, `.home.arpa`, `.fritz.box`).
  Läuft Kontor unter einem eigenen Domainnamen, etwa hinter einem Reverse Proxy, diesen Namen in der Variable
  `ALLOWED_HOSTS` eintragen (kommagetrennt, `.example.org` erlaubt alle Namen darunter).
- **Belege:** PDFs und Bilder zeigt der Browser direkt an. Andere Dateien, etwa HTML oder SVG, gibt Kontor nur als
  Download heraus, damit darin versteckte Skripte nicht unter der Adresse von Kontor laufen.

## Profile (mehrere Haushalte)

Über das Profilsymbol oben in der Seitenleiste lassen sich weitere Haushalte anlegen, z. B. für die Konten der Eltern.
Jedes Profil hat eine eigene Farbe (Rand oben), eigene Daten, Sicherungen, FinTS-Zugänge und gespeicherte PINs:

- Hauptprofil: wie bisher direkt in `appdata/kontor`,
- weitere Profile: `appdata/kontor/profile/<id>/` (kontor.json, backups, kontoauszuege, belege, fints, tresor.json),
- Eingangsordner: `eingang/<id>` für die Dateien dieses Profils.

Die FinTS-Produkt-ID gilt für alle Profile. Ein Profil kann ein eigenes Passwort bekommen. Wer sich dann mit dem
Profilnamen als Benutzernamen und diesem Passwort anmeldet, sieht nur dieses Profil und kann weder Profile noch die
Zugriffsregeln ändern. Gelöschte Profile landen in `appdata/kontor/papierkorb/profil-<id>-<zeit>`.

## Updates und Versionen

Die laufende Version steht in Kontor unter **Konten & Daten → Backup**. Die Versionsnummer steht in der Datei
`VERSION`; jede Version ist auf GitHub als Tag markiert (z. B. `v0.3.0`), mit einer Notiz unter **Releases**.

Update im Unraid-Terminal:

```bash
cd /mnt/user/appdata/kontor-src && curl -fsSL https://github.com/wumonline/kontor/archive/refs/heads/main.tar.gz | tar xz --strip-components=1 && docker build -t kontor:latest -t kontor:$(cat VERSION) .
```

Danach den Container **neu anlegen**, nicht nur neu starten (ein Neustart behält das alte Image):
Docker → Kontor → **Edit** → **Apply**. Ist Apply ausgegraut, ein Feld kurz ändern und zurücksetzen.

Zurück zu einer früheren Version: Docker → Kontor → **Edit**, bei **Repository** statt `kontor:latest`
z. B. `kontor:0.3.0` eintragen → **Apply**. `docker images kontor` zeigt, welche Versionen vorhanden sind.
Alte Images löschen mit `docker rmi kontor:0.3.0`.

## Sicherungen

Der Server sichert `kontor.json` selbst nach `appdata/kontor/backups` (weitere Profile in `profile/<id>/backups`):

- stündlich beim Speichern, die letzten 72 bleiben (`BACKUP_KEEP`, 0 = alle behalten),
- täglich in `backups/taeglich`, die letzten 30 bleiben (`BACKUP_DAYS`, 0 = alle behalten),
- beim ersten Start einer neuen Version als `kontor-vor-<version>-<zeit>.json`, die letzten 10 bleiben.

Wiederherstellen: Container stoppen, die gewünschte Sicherung als `kontor.json` nach `appdata/kontor` kopieren,
Container starten. Hat ein Browser noch einen neueren Stand, fragt Kontor dort beim Öffnen, welcher gelten soll:
**Stand vom Server laden** nimmt die Sicherung. Oder die Datei in Kontor über **Backup wiederherstellen** laden.
Den `appdata`-Ordner zusätzlich mit dem Unraid-Plugin „Appdata Backup“ sichern.
