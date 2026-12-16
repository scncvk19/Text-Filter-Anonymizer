# Text-Filter & Anonymizer

**Kundendaten in Texten anonymisieren und Befehle oder Code nach Sprache filtern: lokal, offline und ohne Zusatzpakete.**

*English: Offline Python/tkinter tool that replaces personal data (PII) in text with reversible placeholders and filters commands and code by language. The interface and detection rules are made for German text. See [English summary](#english-summary).*

Ich habe dieses Tool entwickelt, um Tickets, E-Mails, Logs und Skripte von Kundendaten zu befreien, bevor ich sie weitergebe oder in eine KI wie ChatGPT oder Claude einfüge.

## Beispiel

| Vorher | Nachher |
|---|---|
| `Sehr geehrter Herr Max Müller,` | `Sehr geehrter Herr [PERSON_1],` |
| `Musterstraße 12a, 12345 Musterstadt` | `[STRASSE_1], [PLZ_1] [ORT_1]` |
| `ssh mmueller@192.168.10.25` | `ssh [BENUTZER_1]@[IP_1]` |
| `password = "Geheim123!"` | `password = "[GEHEIM_1]"` |
| `Herr Müller ist erreichbar.` | `Herr [PERSON_1_NACHNAME] ist erreichbar.` |

## Funktionen

- **Anonymisieren:** Namen, Firmen, Straßen, PLZ, Orte, E-Mail-Adressen, Telefonnummern, Kundennummern, IBAN, Geburtsdaten, IP- und MAC-Adressen, Domains, Benutzernamen, Passwörter und Tokens
- **Filtern:** nur Text, nur Code oder einzelne Sprachen (Bash, PowerShell, Windows CMD, Python, SQL, JavaScript/TypeScript, C/C++/C#/Java, PHP, HTML/XML, CSS, Dockerfile, JSON, YAML/Config)
- **Zurückübersetzen:** Platzhalter, zum Beispiel in einer KI-Antwort, wieder durch die Originaldaten ersetzen
- **Eigene Begriffe:** eintippen, per Rechtsklick markieren oder als `.txt` laden (ein Begriff pro Zeile)
- **Kontrolle:** Alle Ersetzungen stehen in einer Tabelle und sind im Ergebnis farbig markiert

## Wichtige Hinweise

- **Ergebnis vor der Weitergabe immer prüfen.** Die Erkennung arbeitet mit Regeln und kann etwas übersehen, zum Beispiel seltene Namen ohne Anrede.
- Solange die Zuordnung existiert, handelt es sich nach DSGVO eher um eine Pseudonymisierung als um eine Anonymisierung.
- Das Programm baut keine Netzwerkverbindung auf. Die Zuordnung liegt nur im Arbeitsspeicher und ist nach dem Schließen weg.
- Geöffnet werden nur Textdateien. Inhalte aus Word oder PDF kopiere ich hinein.

## Installation

Voraussetzung ist Python ab Version 3.9 mit tkinter. Das Programm besteht aus einer einzigen Datei.

Wer kein Git nutzt, lädt das Projekt über **Code → Download ZIP** herunter, entpackt es und öffnet das Terminal in diesem Ordner. Der `git clone`-Schritt entfällt dann.

### Windows

In PowerShell:

```powershell
winget install --id Python.Python.3.13 -e
winget install --id Git.Git -e
```

Danach ein **neues** PowerShell-Fenster öffnen:

```powershell
git clone https://github.com/scncvk19/Text-Filter-Anonymizer.git
cd Text-Filter-Anonymizer
py text_anonymizer.py
```

### Linux

Debian und Ubuntu:

```bash
sudo apt update
sudo apt install -y python3 python3-tk git
```

Fedora:

```bash
sudo dnf install -y python3 python3-tkinter git
```

Arch Linux:

```bash
sudo pacman -S --needed python tk git
```

Danach auf allen Distributionen:

```bash
git clone https://github.com/scncvk19/Text-Filter-Anonymizer.git
cd Text-Filter-Anonymizer
python3 text_anonymizer.py
```

Das Programm braucht eine grafische Oberfläche. Auf einem Server ohne Desktop läuft es nicht.

### macOS

Mit [Homebrew](https://brew.sh):

```bash
brew install python@3.13 python-tk@3.13 git
git clone https://github.com/scncvk19/Text-Filter-Anonymizer.git
cd Text-Filter-Anonymizer
python3.13 text_anonymizer.py
```

### Fehlerbehebung

| Meldung | Lösung |
|---|---|
| `No module named 'tkinter'` | Das tkinter-Paket aus der Anleitung oben installieren. Unter Windows im Python-Installer „tcl/tk and IDLE“ aktivieren. |
| `py` wird nicht erkannt | Neues PowerShell-Fenster öffnen oder `python text_anonymizer.py` verwenden. |
| `no display name` | Es gibt keine grafische Sitzung. Das Programm am Desktop starten. |

### Aktualisieren

```bash
git pull
```

## Bedienung

1. Text links einfügen oder über **Öffnen …** laden. **Beispiel** lädt erfundene Testdaten.
2. Unter **Filter** und **Datenschutz** auswählen, was erhalten bleibt und was ersetzt wird.
3. Das Ergebnis rechts prüfen. Übersehene Begriffe im Original markieren und per Rechtsklick ersetzen.
4. **Ergebnis kopieren** oder **Ergebnis speichern …** anklicken.
5. Eine Antwort mit Platzhaltern über **Zurückübersetzen …** wieder mit den Originaldaten füllen, solange das Programm geöffnet ist.

## Stand

| Bereich | Status |
|---|---|
| Erkennung und Rückübersetzung mit Beispieldaten geprüft | ✅ Erledigt |
| Sichtprüfung der Oberfläche unter Windows, Linux und macOS | ⬜ Offen |

## Fehler melden

Bitte ein Issue mit **erfundenen** Beispieldaten anlegen und niemals echte Kundendaten oder Passwörter posten.

## Lizenz

Ich stelle dieses Tool unter der [MIT-Lizenz](LICENSE) zur Verfügung. Es darf auch kommerziell genutzt, verändert und weitergegeben werden, sofern der Lizenz- und Urheberrechtshinweis erhalten bleibt.

## English summary

Text-Filter & Anonymizer is a single-file desktop app for redacting personal data before sharing tickets, logs, emails or scripts with others or with AI chatbots. It detects names, addresses, phone numbers, IBANs, IP addresses, passwords and more, and replaces them with placeholders such as `[PERSON_1]`. Placeholders can be turned back into the original data while the app is open. It can also keep only code or only selected languages.

It requires Python 3.9+ with tkinter, has no other dependencies and makes no network connections. Run it with `python3 text_anonymizer.py`, or `py text_anonymizer.py` on Windows. Detection is rule-based, so always review the result before sharing it.
