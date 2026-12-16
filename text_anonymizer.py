#!/usr/bin/env python3
"""Text-Filter & Anonymisierer

Filtert Texte nach Fließtext, Befehlen und Programmiersprachen und ersetzt
Kundendaten durch Platzhalter wie [PERSON_1]. Läuft vollständig lokal, ohne
Netzwerkzugriff und ohne Zusatzpakete (nur Python ab 3.9 mit tkinter).

Aufbau:  1. Anonymisierung   2. Sprach-Erkennung   3. Oberfläche
"""
import ipaddress
import re
from collections import Counter

# ============================================================ 1. ANONYMISIERUNG

U = "A-ZÄÖÜÇŞİĞÉ"
L = "a-zäöüßçşığéèêáàâóôñ"
CAP = rf"[{U}][{L}]+(?:-[{U}][{L}]+)*"          # Müller, Müller-Lüdenscheidt
NAME = rf"(?:{CAP}|[{U}]{{3,}}(?:-[{U}]{{3,}})*)"    # zusätzlich MÜLLER
PARTICLE = r"(?:(?:von der|von dem|von|vom|zu|zur|van der|van den|van|de|del|di|al|el)[ ])?"

# Schlüssel -> (Beschriftung, Präfix des Platzhalters)
CATEGORIES = {
    "person":  ("Personen / Namen", "PERSON"),
    "firma":   ("Firmen", "FIRMA"),
    "strasse": ("Straße + Hausnr.", "STRASSE"),
    "plz":     ("PLZ", "PLZ"),
    "ort":     ("Ort", "ORT"),
    "email":   ("E-Mail", "EMAIL"),
    "telefon": ("Telefon", "TELEFON"),
    "nummer":  ("Kunden-/Rechnungsnr.", "NUMMER"),
    "bank":    ("IBAN / Karte / USt-ID", "BANK"),
    "geburt":  ("Geburtsdatum", "GEBURTSDATUM"),
    "ip":      ("IP-Adressen", "IP"),
    "mac":     ("MAC-Adressen", "MAC"),
    "domain":  ("Domains / Hosts", "DOMAIN"),
    "user":    ("Benutzer in Pfaden", "BENUTZER"),
    "secret":  ("Passwörter / Tokens", "GEHEIM"),
    "eigene":  ("Eigene Begriffe", "BEGRIFF"),
}

# Häufige Vornamen. Bei Bedarf einfach erweitern.
FIRST_NAMES = set("""
Achim Adam Adrian Ahmet Albert Alex Alexander Alexandra Ali Alina Amelie Andrea Andreas Angela Angelika
Anja Anke Anna Anne Annette Anton Antonia Arthur Axel Ayşe Ayse Barbara Bastian Beate Ben Benjamin Bernd
Bernhard Bettina Birgit Björn Brigitte Burak Can Carina Carla Carmen Carola Carolin Caroline Carsten Charlotte
Christa Christian Christiane Christina Christine Christoph Christopher Claudia Clemens Cornelia Dagmar
Daniel Daniela David Deniz Dennis Detlef Diana Dieter Dietmar Dirk Dominik Doris Eberhard Edith Elena Elias
Elif Elisabeth Elke Ella Emil Emilia Emily Emine Emma Emre Erik Erika Ernst Esra Eva Fabian Fatih Fatma Felix
Finn Florian Frank Franz Franziska Frida Friedrich Fritz Gabriele Georg Gerd Gerhard Gisela Greta Günter
Günther Hakan Hanna Hannah Hannelore Hannes Hans Harald Hasan Hatice Heidi Heike Heiko Heinrich Heinz Helga
Helmut Henrik Henry Herbert Hermann Holger Horst Hüseyin Ibrahim İbrahim Ida Ingo Ingrid Irene Iris Isabel
Isabell Ivan Jakob Jan Jana Janina Jannik Jasmin Jennifer Jens Jessica Joachim Jochen Johann Johanna Johannes
John Jonas Jonathan Jörg Josef Julia Julian Jürgen Jutta Kai Karin Karl Karsten Katharina Kathrin Katja Katrin
Kemal Kerstin Kevin Kirsten Klaus Konrad Kristina Kurt Lara Lars Laura Lea Leah Lena Leo Leon Leonie Lina Linda
Lisa Lothar Louis Luca Lukas Luis Luisa Manfred Manuel Manuela Marc Marcel Marco Marcus Margarete Maria Marie
Marina Mario Marion Mark Marko Markus Marlene Martha Martin Martina Matthias Max Maximilian Mehmet Melanie
Merve Mia Michael Michaela Michelle Mila Mohamed Mohammed Monika Moritz Murat Mustafa Nadine Natalie Nicole
Niklas Nils Nina Noah Norbert Oliver Olaf Oskar Ömer Osman Otto Özlem Patricia Patrick Paul Paula Peter Petra
Philipp Rainer Ralf Ralph Ramona Regina Reiner Reinhard Renate René Richard Rita Robert Robin Roland Rolf
Roman Rosemarie Rudolf Rüdiger Sabine Sabrina Samuel Sandra Sara Sarah Sascha Sebastian Selin Serkan Sercan
Silke Silvia Simon Simone Sofia Sonja Sophia Sophie Stefan Stefanie Steffen Stephan Stephanie Susanne Sven
Sylvia Tanja Theo Theresa Thomas Thorsten Till Tim Timo Tobias Tom Torsten Udo Ulrich Ulrike Ursula Ute Uwe
Vanessa Vera Verena Viktor Viktoria Volker Walter Werner Wilhelm Willi Wolfgang Yasemin Yusuf Yvonne Zeynep
""".split())

# Großgeschriebene Wörter, die nie (Teil eines) Namens oder Orts sind.
NOT_NAME = set("""
Montag Dienstag Mittwoch Donnerstag Freitag Samstag Sonntag Januar Februar März April Mai Juni Juli August
September Oktober November Dezember Der Die Das Den Dem Ein Eine Und Oder Wir Sie Ihr Ihre Ich Bitte Danke
Hallo Guten Sehr Mit Von Für Server Client Router Switch Firewall Drucker Rechner Laptop Notebook Telefon
Tel Fax Mobil Handy Mail Email Ticket Termin Rechnung Angebot Auftrag Kunde Kunden Kundin Problem Fehler
Windows Linux Debian Ubuntu Docker Python Outlook Office Backup Update Netzwerk Passwort Benutzer Konto
Adresse Anschrift Straße Strasse Ort Datum Uhr Euro Dollar Dateien Datei Verbindungen Stück Meter Einträge
Zeilen Pakete Benutzern Port Ports Bytes Nutzer Punkte Kilometer Prozent Name Vorname Nachname
""".split())

KEEP_DOMAINS = re.compile(
    r"(?:^|\.)(?:github|gitlab|githubusercontent|google|googleapis|microsoft|office|office365|azure|windows|"
    r"docker|debian|ubuntu|python|pypi|npmjs|kubernetes|cloudflare|stackoverflow|mozilla|apache|nginx|"
    r"openai|chatgpt|anthropic|claude|example|w3)\.(?:com|org|net|de|io|ai)$")

PLACEHOLDER = re.compile(r"\[([A-Z]+)_(\d+)(?:_(?:VORNAME|NACHNAME))?\]")


def _iban_ok(value):
    s = re.sub(r"\s", "", value).upper()
    if not 15 <= len(s) <= 34:
        return False
    return int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


def _luhn_ok(value):
    digits = [int(c) for c in re.sub(r"\D", "", value)][::-1]
    total = sum(digits[0::2]) + sum(sum(divmod(2 * d, 10)) for d in digits[1::2])
    return 13 <= len(digits) <= 19 and total % 10 == 0


def _ip_ok(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if ":" in value and (len(value) < 6 or not re.search(r"\d", value)):
        return False                      # z. B. a::b in C++-Code
    # localhost, 0.0.0.0 und Netzmasken verraten nichts und bleiben lesbar
    return not (ip.is_loopback or ip.is_unspecified or value.startswith("255."))


def _phone_ok(value):
    return 7 <= len(re.sub(r"\D", "", value)) <= 16


def _secret_ok(value):
    """Variablen und Funktionsaufrufe (kein Klartext-Geheimnis) stehen lassen."""
    return not (PLACEHOLDER.fullmatch(value)
                or re.match(r"\$\{|\$\(|\$[A-Z_]+$|%\w+%$|[A-Za-z_][\w.]*\(|(?:None|null|true|false)$", value))


_SUFFIX = (r"(?:GmbH[ ]?&[ ]?Co\.?[ ]?KG(?:aA)?|gGmbH|GmbH|mbH|AG|KGaA|KG|OHG|GbR|SE|"
           r"UG(?:[ ]\(haftungsbeschränkt\))?|e\.[ ]?K\.|e\.[ ]?V\.|eG|Ltd\.?|Inc\.?|LLC)(?!\w)")
_FW = rf"(?!(?:Die|Der|Das|Den|Dem|Firma|Fa|Bei|Beim|Für|Von|Kunde|Kunden|An|Mit|Wir)\b)[{U}0-9][\w&.\-]*"
_NO_STREET = (r"(?!(?:\w*(?:Monitor|Engineer|String|Speicher|Arbeits|Stell|Steck|Park|Sitz|Fest|Lager|"
              r"Lizenz|Unter|Aus|Um|Trans|Rück|Daten|Übertragungs)(?:ing|platz|weg)?)(?:ing|platz|weg|\b)[ ]?\d)")
_HNR = r"\d{1,4}(?:[ ]?[a-zA-Z]\b)?(?:[ ]?[-/+][ ]?\d{1,4}(?:[ ]?[a-zA-Z]\b)?)?(?![\d.,:]*\d)"
_STREET = (r"(?:[Ss]traße|[Ss]trasse|STRASSE|[Ss]tr\.|[Ww]eg|[Pp]latz|[Aa]llee|[Gg]asse|[Rr]ing|[Dd]amm|[Uu]fer|"
           r"[Ss]teig|[Pp]fad|[Cc]haussee|[Pp]romenade|[Hh]of|[Bb]erg|[Mm]arkt)")
_LABEL_NAME = (r"(?:Name|Vorname|Nachname|Familienname|Vor- und Nachname|Kunde|Kundin|Kundenname|"
               r"Ansprechpartner(?:in)?|Kontakt(?:person)?|Inhaber(?:in)?|Geschäftsführer(?:in)?|"
               r"Mitarbeiter(?:in)?|Empfänger(?:in)?|Absender(?:in)?|Bearbeiter(?:in)?|Techniker(?:in)?|"
               r"Anrufer(?:in)?|Melder(?:in)?|Patient(?:in)?|Mieter(?:in)?|Eigentümer(?:in)?)")
_FIRST = "(?:" + "|".join(sorted(map(re.escape, FIRST_NAMES), key=len, reverse=True)) + ")"
_STOP = "(?!(?:" + "|".join(sorted(NOT_NAME, key=len, reverse=True)) + r")\b)"
_CITY = (rf"{_STOP}(?:(?:Bad|Sankt|St\.|Groß|Klein|Neu|Alt|Markt|Burg|Schwäbisch)[ ])?{NAME}"
         rf"(?:[ ](?:am|an der|an den|im|in der|ob der|vor der|bei)[ ]{CAP}|[ ]?\([^()\n]{{2,25}}\)|/{CAP})?")

_SYS_USER = r"(?!(?:root|admin|administrator|git|pi|ubuntu|debian)@)"   # Standardkonten bleiben lesbar

# (Kategorie, Regex, optionale Prüfung). Gibt es eine Gruppe, wird nur sie ersetzt.
# Reihenfolge = Priorität: Bei Überschneidungen gewinnt die frühere Regel.
RULES = [(c, re.compile(p, f), check) for c, p, f, check in [
    ("secret", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", 0, None),
    ("secret", r"\b(?:gh[pousr]_\w{20,}|github_pat_\w{20,}|sk-[\w-]{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[\w-]{10,}|"
               r"eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*)", 0, None),
    ("secret", r"\bBearer[ ]+([\w.~+/=-]{8,})", re.I, None),
    ("secret", r"://[^\s:/@]+:([^\s@/]+)@", 0, None),
    ("secret", r"(?:passwor[dt]|passwd|passphrase|kennwort|pwd|secret|token|api[_-]?key|access[_-]?key|\bpsk|"
               r"wlan-?schlüssel|\bpin)[\w-]*[\"']?[ \t]*(?:[:=]|[ ]lautet:?|[ ]ist:?)[ \t]*[\"']([^\"'\n]+)[\"']",
     re.I, _secret_ok),
    ("secret", r"(?:passwor[dt]|passwd|passphrase|kennwort|pwd|secret|token|api[_-]?key|access[_-]?key|\bpsk|"
               r"wlan-?schlüssel|\bpin)[\w-]*[\"']?[ \t]*(?:[:=]|[ ]lautet:?)[ \t]*([^\s\"',;]+)", re.I, _secret_ok),
    ("secret", r"\bcurl\b[^\n]*?[ ](?:-u|--user)[ ]*[\"']?([^\s\"']+:[^\s\"']+)", 0, None),
    ("secret", r"--(?:password|passwd|token|secret|api-key)[ ]+[\"']?([^\s\"']+)", re.I, _secret_ok),
    ("email", r"(?<![\w.+%-])(?!git@)[\w.+%-]+@(?:[\w-]+\.)+[^\W\d_]{2,}(?![\w-])", 0, None),
    ("user", rf"(?<![\w.-]){_SYS_USER}([\w.-]+)@(?=(?:\d{{1,3}}\.){{3}}\d)", 0, None),
    ("user", rf"\b(?:ssh|scp|sftp|rsync)[ ][^\n]*?(?<![\w.-]){_SYS_USER}([\w.-]+)@(?=[\w\[])", 0, None),
    ("user", rf"(?m)^[ \t]*{_SYS_USER}([\w.-]+)@(?=[\w.-]+:\S*[$#])", 0, None),
    ("bank", r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b", 0, _iban_ok),
    ("bank", r"\bDE\d{2}(?:[ ]?\d{4}){4}[ ]?\d{2}\b", 0, None),
    ("bank", r"\b(?:DE[ ]?\d{9}|ATU\d{8})\b", 0, None),
    ("bank", r"(?<![\d.-])\d{4}(?:[ -]?\d{4}){2}[ -]?\d{1,7}(?![\d.-])", 0, _luhn_ok),
    ("mac", r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b|\b(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b", 0, None),
    ("ip", r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)", 0, _ip_ok),
    ("ip", r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])", 0, _ip_ok),
    ("geburt", r"(?:geburtsdatum|geburtstag|geb\.?(?:oren)?(?:[ ]am)?|date of birth)[ \t]*:?[ \t]*"
               r"(\d{1,2}\.[ ]?\d{1,2}\.[ ]?\d{2,4}|\d{4}-\d{2}-\d{2})", re.I, None),
    ("nummer", r"\b(?:kunden|rechnungs|vertrags|auftrags|bestell|angebots|ticket|personal|mitglieds|"
               r"versicherungs|steuer|serien)[- ]?(?:nummer|nr\.?|id)[ \t]*[:#=]?[ \t]*"
               r"((?=[\w/.-]*\d)[\w/-]+(?:\.[\w/-]+)*)", re.I, None),
    ("telefon", r"(?<![\w.:/+-])(?!\d{1,2}[./-]\d{1,2}[./-]\d{2,4})(?:\+\d{1,3}|00[1-9]\d{0,2}|0(?=[1-9(]))"
                r"[ ]?(?:\(0\)[ ]?)?[\d(](?:[ ]?[-/()][ ]?|[ ]?)(?:\d(?:[ ]?[-/()][ ]?|[ ]?)){4,13}\d(?![\w.:]*\d)",
     0, _phone_ok),
    ("telefon", r"\b(?:Telefon|Tel|Mobil|Handy|Fax|Durchwahl)\.?(?:nummer)?[ \t]*:?[ \t]*(\+?\d[\d ()/-]{4,18}\d)",
     re.I, None),
    ("user", r"(?:[A-Za-z]:\\+Users\\+)(?!Public\b|Default\b|Administrator\b|All Users\b)([^\\\s\"'<>|:]+)",
     re.I, None),
    ("user", r"/(?:home|Users)/(?!shared\b|Shared\b)([\w.-]+)", 0, None),
    ("firma", rf"(?<![\w-])(?:{_FW}[ ](?:(?:&|und)[ ])?){{1,4}}{_SUFFIX}", 0, None),
    ("firma", rf"\b(?:Firma|Fa\.)[ ]*:?[ ]*({_STOP}{_FW}(?:[ ](?:&[ ])?{_STOP}{CAP}){{0,2}})", 0, None),
    ("strasse", r"\b(?:Straße|Strasse|Str\.|Anschrift|Adresse)(?:[ ]?/[ ]?(?:Hausnummer|Nr\.?))?[ \t]*:[ \t]*"
                r"([^\n,;|]*[^\s,;|])", 0, None),
    ("strasse", rf"(?<![\w-]){_NO_STREET}(?:(?:Am|An der|An den|Auf der|Auf dem|Im|In der|In den|Zum|Zur|Alte[rn]?|"
                rf"Neue[rn]?|Große[rn]?|Kleine[rn]?|Obere[rn]?|Untere[rn]?)[ ])?"
                rf"(?:[{U}][\w.]*-)*[{U}][{L}]*(?:(?<=\w){_STREET}|(?:[ ]|-){_STREET})[ ]{{0,2}}{_HNR}", 0, None),
    ("strasse", rf"(?<![\w-])[{U}][{L}]{{2,}}(?:-[{U}][{L}]+)*(?:-?[Ss]traße|-?[Ss]trasse|[ ]Straße)\b", 0, None),
    ("strasse", rf"\b(?:Am|An der|An den|Auf der|Auf dem|Im|In der|In den|Zum|Zur)[ ](?:Alten[ ]|Neuen[ ])?{_STOP}"
                rf"(?!(?:Standort|Raum|Schritt|Punkt|Abschnitt|Kapitel|Jahr|Haus|Stock|Version|Bereich|Zeile|"
                rf"Schnitt|Anhang|Seite|Tag|Phase|Teil|Regel|Aufgabe|Woche|Slot|VLAN)\b)"
                rf"[{U}][{L}]{{2,}}[ ]{_HNR}(?=[ \t]*(?:$|,|\n|\d{{5}}))", 0, None),
    ("plz", r"\b(?:PLZ|Postleitzahl)(?:[ ]?/[ ]?Ort)?[ \t]*[:=]?[ \t]*(\d{4,5})\b", 0, None),
    ("plz", rf"(?<![\w.:,/-])((?:D|DE)-\d{{5}}|\d{{5}})(?=[ ]{{1,3}}{_CITY})", 0, None),
    ("ort", rf"(?<![\w.:,/-])(?:(?:D|DE)-)?\d{{5}}[ ]{{1,3}}({_CITY})", 0, None),
    ("ort", rf"\b(?:Ort|Stadt|Wohnort|Wohnhaft in)[ \t]*:[ \t]*({_CITY})", 0, None),
    ("person", rf"\b(?:Herrn?|Frau|Hr\.|Fr\.|Mr\.?|Mrs\.?|Ms\.?|Familie|Fam\.|Bay|Bayan)[ ]+"
               rf"(?:(?:Dr\.|Prof\.|Dipl\.-\w+\.?|med\.|Ing\.)[ ]*)*"
               rf"({PARTICLE}{_STOP}{NAME}(?:[ ]{PARTICLE}{_STOP}{NAME}){{0,2}})", 0, None),
    ("person", rf"\b(?:Dr\.|Prof\.)[ ]*(?:(?:Dr\.|med\.)[ ]*)*({_STOP}{NAME}(?:[ ]{PARTICLE}{_STOP}{NAME})?)", 0, None),
    ("person", rf"\b{_LABEL_NAME}[ \t]*[:=][ \t]*(?!(?:Herrn?|Frau|Firma|Familie)\b)"
               rf"({PARTICLE}{_STOP}{NAME}(?:,?[ ]{PARTICLE}{_STOP}{NAME}){{0,3}})", 0, None),
    ("person", rf"(?:Grüßen|Grüße|Gruß|Gruss|Grüssen|MfG|regards|Regards)[ \t]*,?[ \t]*\n(?:[ \t]*\n)?[ \t]*"
               rf"(?:(?:i\.[ ]?[AV]\.|ppa\.)[ ]*)?({_STOP}{NAME}(?:[ ]{PARTICLE}{_STOP}{NAME}){{0,2}})[ \t]*(?=\n|$)", 0, None),
    ("person", rf"(?<![\w-]){_FIRST}(?:-{_FIRST})?(?:[ ]{_FIRST})?[ ](?:[{U}]\.[ ])?{PARTICLE}{_STOP}{NAME}(?!\w)", 0, None),
    ("person", rf"(?<![\w-]){_STOP}{NAME},[ ]{_FIRST}(?![\w-])", 0, None),
    ("person", rf"\b(?:Hallo|Hi|Hey|Lieber|Liebe|Moin|Servus|Merhaba)[ ]({_STOP}(?!Zusammen|Team|Kolleg|Leute|Herr|Frau|Welt)"
               rf"{CAP})(?=[ ]*[,!\n])", 0, None),
    ("domain", r"(?<![\w.-])(?<!git@)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:de|com|net|org|eu|info|at|ch|local|lan|"
               r"intern|internal|corp|tr|shop|cloud|biz)(?![\w-]|\.\w)", 0, lambda v: not KEEP_DOMAINS.search(v)),
]]


class Anonymizer:
    """Ersetzt Funde durch Platzhalter. Die Zuordnung lebt nur im Arbeitsspeicher."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.forward = {}        # (Kategorie, Original) -> Platzhalter
        self.backward = {}       # Platzhalter -> Original
        self.counter = Counter()

    def _placeholder(self, cat, value):
        key = (cat, value)
        if key in self.forward:
            return self.forward[key]
        token = self._partial_name(value) if cat == "person" else None
        if token is None:
            prefix = CATEGORIES[cat][1]
            self.counter[prefix] += 1
            token = f"[{prefix}_{self.counter[prefix]}]"
        self.forward[key] = token
        self.backward[token] = value
        return token

    def _partial_name(self, value):
        """'Müller' nach 'Max Müller' -> [PERSON_1_NACHNAME], bleibt so zuordenbar."""
        if " " in value:
            return None
        for (cat, full), token in self.forward.items():
            if cat != "person" or " " not in full:
                continue
            last, first = _split_name(full)
            part = "NACHNAME" if value == last else "VORNAME" if value == first else None
            if part:
                candidate = f"{token[:-1]}_{part}]"
                if self.backward.get(candidate, value) == value:
                    return candidate
        return None

    def _spans(self, text, enabled, custom):
        taken = [m.span() for m in PLACEHOLDER.finditer(text)]   # vorhandene Platzhalter schützen
        found = []

        def add(start, end, cat):
            if start < end and not any(start < e and s < end for s, e in taken):
                taken.append((start, end))
                found.append((start, end, cat))

        for term, cat in sorted(custom, key=lambda t: -len(t[0])):
            if cat in enabled:
                for m in re.finditer(rf"(?<!\w){re.escape(term)}(?=s?(?!\w))", text, re.I):
                    add(*m.span(), cat)
        for cat, rx, check in RULES:
            if cat not in enabled:
                continue
            for m in rx.finditer(text):
                start, end = m.span(1 if rx.groups else 0)
                if check and not check(text[start:end]):
                    continue
                # Mehrzeilige Funde (Private Keys) zeilenweise, damit die Zeilenzahl stabil bleibt
                pos = start
                for line in text[start:end].split("\n"):
                    body = line.strip()
                    if body:
                        off = pos + line.index(body)
                        add(off, off + len(body), cat)
                    pos += len(line) + 1

        # Einmal erkannte Namen und Orte auch an anderen Stellen ersetzen
        repeat = {}
        for start, end, cat in found:
            value = text[start:end]
            if cat == "person":
                for part in (value, *_split_name(value)):
                    if part and len(part) >= 3 and part not in NOT_NAME:
                        repeat[part] = cat
            elif cat in ("ort", "firma") and len(value) >= 4:
                repeat.setdefault(value, cat)
        for value in sorted(repeat, key=len, reverse=True):
            for m in re.finditer(rf"(?<!\w){re.escape(value)}(?=s?(?!\w))", text):
                add(*m.span(), repeat[value])
        return sorted(found)

    def anonymize(self, text, enabled=None, custom=()):
        """Liefert (Text, Funde). Funde: Liste aus (Kategorie, Original, Platzhalter)."""
        enabled = set(CATEGORIES) if enabled is None else set(enabled)
        for m in PLACEHOLDER.finditer(text):      # Nummern aus fremden Texten nicht doppelt vergeben
            if m.group(0) not in self.backward:
                self.counter[m.group(1)] = max(self.counter[m.group(1)], int(m.group(2)))
        spans = self._spans(text, enabled, custom)
        for start, end, cat in spans:             # volle Namen zuerst, damit Teilnamen andocken können
            if cat == "person" and " " in text[start:end]:
                self._placeholder(cat, text[start:end])
        out, hits, pos = [], [], 0
        for start, end, cat in spans:
            token = self._placeholder(cat, text[start:end])
            out += [text[pos:start], token]
            hits.append((cat, text[start:end], token))
            pos = end
        return "".join(out) + text[pos:], hits

    def restore(self, text):
        return PLACEHOLDER.sub(lambda m: self.backward.get(m.group(0), m.group(0)), text)


def _split_name(full):
    """'Max Müller' / 'Müller, Max' -> (Nachname, Vorname)"""
    if "," in full:
        last, _, first = full.partition(",")
        return last.strip(), first.strip()
    parts = full.split()
    return (parts[-1], parts[0]) if len(parts) > 1 else (full, None)


# ========================================================= 2. SPRACH-ERKENNUNG

TEXT = "Text"
_CMDS = ("sudo|apt|apt-get|dnf|yum|pacman|apk|opkg|uci|systemctl|journalctl|docker|docker-compose|podman|kubectl|git|"
         "ssh|scp|rsync|curl|wget|chmod|chown|mkdir|rmdir|touch|rm|cp|mv|ls|cd|cat|grep|sed|awk|tar|unzip|gzip|nano|"
         "vim|vi|echo|export|source|alias|ip|ufw|iptables|nft|fail2ban-client|nmap|tcpdump|dig|nslookup|lsblk|blkid|"
         "fdisk|mkfs\\S*|umount|df|du|free|ps|pip3?|python3?|npm|npx|node|crontab|useradd|usermod|adduser|passwd|"
         "hostnamectl|timedatectl|tailscale|qm|pct|pveam|zfs|zpool|openssl|certbot|pwd|whoami|uname|ln|tee|xargs|"
         "az|terraform|ansible\\S*|psql|mysql|pg_dump|mysqldump|snap|dpkg|a2ensite|nginx")
_AMBIGUOUS = "find|make|kill|killall|cut|sort|head|tail|watch|mount|service|date|which|who|test|less|more|top|history|screen|tmux|ping|route|host"

# Sprache -> [(Gewicht, Regex)], geprüft pro Zeile
LANGS = {name: [(w, re.compile(p, f)) for w, p, f in rules] for name, rules in {
    "Bash / Linux": [
        (4, r"^\s*#!.*\b(?:ba|z|da)?sh\b", 0), (4, r"^\s*(?:\w+@[\w.-]+:\S*[$#]|\$)\s+\S", 0),
        (3, rf"^\s*(?:{_CMDS})(?:\s+\S|\s*$)", 0),
        (3, rf"^\s*(?:{_AMBIGUOUS})\s+(?:.*\s)?(?:-{{1,2}}\w|[~./]|\d|\w+\.\w)", 0),
        (3, r"^\s*(?:if \[|elif \[|then$|fi$|done\b|esac$|for \w+ in .*;?\s*do$|while .*;\s*do$|do$)", 0),
        (3, r"^\s*[A-Za-z_]\w*=(?:\"?\$[({\w]|\"[^\"]*\"$)", 0), (1, r"\s(?:&&|\|\||\|)\s|2>&1|\$\{?\w+", 0)],
    "PowerShell": [
        (5, r"\b(?:Get|Set|New|Remove|Add|Start|Stop|Restart|Enable|Disable|Install|Uninstall|Import|Export|Invoke|"
            r"Test|Write|Read|Select|Where|ForEach|Out|Format|Connect|Copy|Move|Rename|Update|ConvertTo|ConvertFrom|"
            r"Clear|Join|Sort|Measure|Register|Enter|Exit|Resolve|Mount|Dismount|Checkpoint)-[A-Z][A-Za-z]+\b", 0),
        (4, r"^\s*PS [A-Z]:\\[^>]*>", 0), (4, r"^\s*\$\w+(?::\w+)?\s*=", 0), (3, r"\$(?:env:|_\.|true\b|false\b|null\b)", 0),
        (2, r"\s-(?:eq|ne|like|match|gt|lt)\s", 0)],
    "Windows CMD": [
        (5, r"^\s*(?:ipconfig|netsh|sfc|dism|chkdsk|robocopy|xcopy|tasklist|taskkill|gpupdate|gpresult|diskpart|"
            r"bcdedit|schtasks|wmic|tracert|systeminfo|net (?:use|user|start|stop|localgroup|share)|sc (?:query|start|stop|config)|"
            r"reg (?:add|query|delete)|winget|wsl|bootrec|manage-bde)\b", re.I),
        (4, r"^\s*[A-Z]:\\[^>\n]*>", 0), (4, r"^\s*(?:@echo (?:off|on)|REM\s|setlocal|goto\s|set \w+=)", re.I)],
    "Python": [
        (5, r"^\s*(?:async )?def \w+\(.*\).*:", 0), (5, r"^\s*from [\w.]+ import\s", 0),
        (3, r"^\s*import \w[\w.]*(?:\s+as \w+|,\s*\w+)*\s*$", 0), (4, r"^\s*class \w+(?:\(.*\))?:\s*$", 0),
        (4, r"^\s*(?:if|elif|for|while|with|except)\b.*:\s*(?:#.*)?$", 0), (4, r"^\s*(?:try|else|finally):\s*$", 0),
        (4, r"^\s*print\(", 0), (4, r"^\s*@\w[\w.]*(?:\(.*\))?\s*$", 0), (4, r"^\s*#!.*python", 0),
        (3, r"^\s*[a-z_][\w.]*\s*[+-]?=\s*(?![=>]).*[\w\])}\"']\s*$(?<!;)", 0), (2, r"\bself\.|\bNone\b|__\w+__", 0),
        (3, r"^\s*(?:return|raise|yield)\b.*(?<![;.])$", 0), (3, r"^\s*[a-z_][\w.]*\([^;]*\)\s*$", 0)],
    "SQL": [
        (6, r"^\s*(?:SELECT\b.+|SELECT$|INSERT INTO\b.*|UPDATE \S+ SET\b.*|DELETE FROM\b.*|(?:CREATE|ALTER|DROP) "
            r"(?:TABLE|DATABASE|VIEW|INDEX|USER|UNIQUE|OR REPLACE)\b.*|GRANT \w+.* ON .*)", 0),
        (6, r"^\s*(?:select .+ from |insert into |update \S+ set |delete from |create table )", re.I),
        (5, r"^\s*(?:FROM|WHERE|(?:LEFT |RIGHT |INNER |OUTER )?JOIN|GROUP BY|ORDER BY|HAVING|VALUES|LIMIT)\s+[^:/]+$", 0)],
    "JavaScript / TS": [
        (5, r"^\s*(?:export )?(?:const|let|var) [\w{\[].*=", 0), (5, r"\bconsole\.\w+\(|=>\s*[{(\w]|\bdocument\.\w+", 0),
        (5, r"^\s*(?:export )?(?:default )?(?:async )?function\b.*\(", 0), (5, r"^\s*import .* from ['\"]", 0),
        (4, r"^\s*(?:export |interface \w+ \{|type \w+ =)", 0)],
    "C / C++ / C# / Java": [
        (6, r"^\s*#include\s*[<\"]", 0), (5, r"^\s*(?:public|private|protected|static|using namespace|namespace|package)\s.*[;{)]\s*$", 0),
        (5, r"^\s*using [\w.]+;", 0), (5, r"^\s*(?:int|void|char|float|double|bool|String|string|long) \w+\s*(?:\(|=|;|\[)", 0),
        (5, r"System\.out\.|Console\.Write|\bstd::|\bprintf\(.*;", 0)],
    "PHP": [(6, r"<\?php|^\s*\$\w+\s*=.*;\s*$|^\s*\$\w+->", 0)],
    "HTML / XML": [(6, r"^\s*<(?:!DOCTYPE|!--|\?xml|/?[A-Za-z][\w:-]*(?:\s[^<>]*)?/?>)", re.I)],
    "CSS": [(5, r"^\s*[.#]?[\w-]+(?:[ ,>:.#][\w-]+)*\s*\{\s*$", 0), (5, r"^\s*[a-z-]+:\s*[^;]+;\s*$", 0)],
    "Dockerfile": [(6, r"^(?:FROM [\w./:-]+(?: AS \w+)?$|(?:RUN|CMD|ENTRYPOINT|WORKDIR|COPY|EXPOSE|ENV|VOLUME|ARG) \S)", 0)],
    "JSON": [(5, r"^\s*\"[^\"]+\"\s*:\s*(?:[\"\[{\d-]|true|false|null)", 0), (5, r"^\s*[\[{]\s*\"[^\"]*\"\s*[:,\]]", 0)],
    "YAML / Config": [
        (4, r"^\s*(?:- )?[a-z_][\w.-]*:(?:\s+[^\s].*)?$", 0), (5, r"^\s*\[[\w. :-]+\]\s*$", 0), (5, r"^---\s*$", 0),
        (4, r"^\s*[A-Z][A-Z0-9_]+=\S*", 0), (3, r"^\s*[a-zA-Z_][\w.-]*\s*=\s*\S+\s*$", 0), (4, r"^\s+- \"?[\w./:-]+\"?\s*$", 0)],
}.items()}

FENCE = re.compile(r"^\s*(?:```|~~~)\s*([\w+#-]*)")
FENCE_NAMES = {n: lang for lang, names in {
    "Bash / Linux": "bash sh shell zsh console", "PowerShell": "powershell ps1 pwsh", "Windows CMD": "cmd bat batch dos",
    "Python": "python py python3", "SQL": "sql mysql postgresql", "JavaScript / TS": "js javascript ts typescript jsx tsx",
    "C / C++ / C# / Java": "c cpp c++ cs csharp c# java", "PHP": "php", "HTML / XML": "html xml svg", "CSS": "css scss",
    "Dockerfile": "dockerfile docker", "JSON": "json", "YAML / Config": "yaml yml ini toml conf env",
}.items() for n in names.split()}


def _scores(line):
    res = {}
    for lang, rules in LANGS.items():
        score = sum(w for w, rx in rules if rx.search(line))
        if score >= 3:
            res[lang] = score
    return res


def _best_of_block(lines):
    total = Counter()
    for line in lines:
        total.update(_scores(line))
    return total.most_common(1)[0][0] if total else "Sonstiger Code"


def classify(text):
    """Ordnet jeder Zeile eine Sprache zu; '' = Leerzeile oder Codeblock-Begrenzung."""
    lines = text.split("\n")
    labels = [None] * len(lines)
    i = 0
    while i < len(lines):                           # ```-Blöcke haben Vorrang
        m = FENCE.match(lines[i])
        if not m:
            i += 1
            continue
        end = next((j for j in range(i + 1, len(lines)) if FENCE.match(lines[j])), len(lines))
        lang = FENCE_NAMES.get(m.group(1).lower()) or _best_of_block(lines[i + 1:end])
        for j in range(i, min(end + 1, len(lines))):
            labels[j] = lang
        labels[i] = ""
        if end < len(lines):
            labels[end] = ""
        i = end + 1

    prev, prev_line = TEXT, ""
    for i, line in enumerate(lines):
        if labels[i] is not None:
            prev, prev_line = TEXT, ""
            continue
        if not line.strip():
            labels[i] = ""
            prev_line = ""
            continue
        scores = _scores(line)
        in_code = prev != TEXT
        continued = in_code and prev_line.rstrip().endswith(("\\", "|", "`", ",", "(", "{", "["))
        indented = in_code and line[0] in " \t"
        bracket = re.fullmatch(r"\s*[\])}]+[;,]?\s*", line)
        comment = re.match(r"\s*(?:#|//|--|/\*|\*)\s?", line)
        if in_code and (prev in scores or continued or bracket or (indented and not line.lstrip()[0].isupper())
                        or (comment and prev_line)):
            # Nur bei klar stärkerem Treffer die Sprache wechseln
            best = max(scores, key=scores.get) if scores else prev
            keep = continued or indented or scores.get(best, 0) < scores.get(prev, 0) + 2
            label = prev if keep else best
        elif scores:
            label = max(scores, key=scores.get)
        elif bracket or re.fullmatch(r"\s*[\[{(]+\s*", line):
            label = next((max(s, key=s.get) for s in map(_scores, lines[i + 1:i + 3]) if s), "Sonstiger Code")
        else:
            label = TEXT
        labels[i] = prev = label
        prev_line = line
    return labels


def filter_lines(text, labels, wanted):
    """Behält nur Zeilen der gewünschten Sprachen; Lücken werden zu einer Leerzeile."""
    out, gap = [], False
    for line, label in zip(text.split("\n"), labels):
        if label and label in wanted:
            if gap and out:
                out.append("")
            out.append(line)
            gap = False
        else:
            gap = True
    return "\n".join(out)


# =============================================================== 3. OBERFLÄCHE

SAMPLE = """Sehr geehrter Herr Max Müller,

wie besprochen kommt der Techniker am Montag vorbei.
Firma: Beispiel Technik GmbH
Musterstraße 12a, 12345 Musterstadt
Tel.: 030 23125001, max.mueller@example.com
Kundennummer: K-2024-0815

Bitte auf dem Server ausführen:
sudo apt update && sudo apt upgrade -y
ssh mmueller@192.168.10.25

Get-Service -Name Spooler | Restart-Service

def verbinden(host):
    password = "Geheim123!"
    return connect(host, password)

Herr Müller ist ab 14 Uhr erreichbar.

Mit freundlichen Grüßen
Erika Musterfrau
"""


def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from tkinter.scrolledtext import ScrolledText

    class App(tk.Tk):
        def __init__(self):
            super().__init__()
            self.title("Text-Filter & Anonymisierer")
            self.geometry("1280x800")
            self.minsize(900, 600)
            self.engine = Anonymizer()
            self.custom = []                       # [(Begriff, Kategorie)]
            self.job = None
            self.cat_vars = {c: tk.BooleanVar(value=True) for c in CATEGORIES}
            self.lang_vars = {n: tk.BooleanVar(value=True) for n in [TEXT, *LANGS, "Sonstiger Code"]}
            self.lang_boxes = {}
            self.anon_on = tk.BooleanVar(value=True)
            self._build()

        # ---------- Aufbau
        def _build(self):
            bar = ttk.Frame(self, padding=6)
            bar.pack(fill="x")
            for label, cmd in [("Öffnen …", self.open_file), ("Einfügen", self.paste), ("Beispiel", self.sample),
                               ("Leeren", self.clear), (None, None), ("Ergebnis kopieren", self.copy),
                               ("Ergebnis speichern …", self.save), (None, None),
                               ("Zurückübersetzen …", self.restore_window), ("Zuordnung löschen", self.reset_map)]:
                if label:
                    ttk.Button(bar, text=label, command=cmd).pack(side="left", padx=2)
                else:
                    ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)

            self.status = tk.StringVar(value="Text links einfügen. Markieren + Rechtsklick ersetzt übersehene Begriffe.")
            ttk.Label(self, textvariable=self.status, padding=6, relief="sunken").pack(side="bottom", fill="x")

            main = ttk.PanedWindow(self, orient="horizontal")
            main.pack(fill="both", expand=True, padx=6, pady=(0, 6))

            side = ttk.Notebook(main, width=250)
            main.add(side, weight=0)
            self._build_filter_tab(side)
            self._build_anon_tab(side)
            self._build_custom_tab(side)

            work = ttk.PanedWindow(main, orient="vertical")
            main.add(work, weight=1)
            texts = ttk.PanedWindow(work, orient="horizontal")
            work.add(texts, weight=4)
            font = "TkFixedFont"
            left, right = ttk.Labelframe(texts, text="Original"), ttk.Labelframe(texts, text="Ergebnis")
            texts.add(left, weight=1)
            texts.add(right, weight=1)
            self.src = ScrolledText(left, wrap="word", undo=True, font=font, width=40)
            self.dst = ScrolledText(right, wrap="word", state="disabled", font=font, width=40)
            self.src.pack(fill="both", expand=True)
            self.dst.pack(fill="both", expand=True)
            self.dst.tag_configure("hit", background="#ffe08a", foreground="#222222")
            self.src.bind("<<Modified>>", self._modified)

            menu = tk.Menu(self, tearoff=False)
            for cat in ("person", "firma", "strasse", "ort", "eigene"):
                menu.add_command(label=f"Anonymisieren als: {CATEGORIES[cat][0]}",
                                 command=lambda c=cat: self.mark_selection(c))
            for button in ("<Button-3>", "<Button-2>") if self.tk.call("tk", "windowingsystem") == "aqua" else ("<Button-3>",):
                self.src.bind(button, lambda e: menu.tk_popup(e.x_root, e.y_root))

            box = ttk.Labelframe(work, text="Funde zur Kontrolle")
            work.add(box, weight=1)
            self.table = ttk.Treeview(box, columns=("cat", "orig", "token", "n"), show="headings", height=7)
            for col, head, width in [("cat", "Kategorie", 160), ("orig", "Original", 320),
                                     ("token", "Platzhalter", 220), ("n", "Anzahl", 60)]:
                self.table.heading(col, text=head)
                self.table.column(col, width=width, stretch=col == "orig")
            scroll = ttk.Scrollbar(box, command=self.table.yview)
            self.table.configure(yscrollcommand=scroll.set)
            scroll.pack(side="right", fill="y")
            self.table.pack(fill="both", expand=True)

        def _set_all(self, variables, value):
            for var in variables.values():
                var.set(value)
            self.process()

        def _build_filter_tab(self, book):
            tab = ttk.Frame(book, padding=8)
            book.add(tab, text="Filter")
            ttk.Label(tab, text="Im Ergebnis behalten:").pack(anchor="w")
            row = ttk.Frame(tab)
            row.pack(fill="x", pady=4)

            def only_code():
                for name, var in self.lang_vars.items():
                    var.set(name != TEXT)
                self.process()

            def only_text():
                for name, var in self.lang_vars.items():
                    var.set(name == TEXT)
                self.process()
            for label, cmd in [("Alles", lambda: self._set_all(self.lang_vars, True)),
                               ("Nur Code", only_code), ("Nur Text", only_text)]:
                ttk.Button(row, text=label, command=cmd, width=9).pack(side="left", padx=1)
            for name, var in self.lang_vars.items():
                box = ttk.Checkbutton(tab, text=name, variable=var, command=self.process)
                box.pack(anchor="w")
                self.lang_boxes[name] = box

        def _build_anon_tab(self, book):
            tab = ttk.Frame(book, padding=8)
            book.add(tab, text="Datenschutz")
            ttk.Checkbutton(tab, text="Anonymisierung aktiv", variable=self.anon_on, command=self.process).pack(anchor="w")
            row = ttk.Frame(tab)
            row.pack(fill="x", pady=4)
            ttk.Button(row, text="Alle", command=lambda: self._set_all(self.cat_vars, True)).pack(side="left")
            ttk.Button(row, text="Keine", command=lambda: self._set_all(self.cat_vars, False)).pack(side="left")
            for cat, var in self.cat_vars.items():
                ttk.Checkbutton(tab, text=CATEGORIES[cat][0], variable=var, command=self.process).pack(anchor="w")

        def _build_custom_tab(self, book):
            tab = ttk.Frame(book, padding=8)
            book.add(tab, text="Eigene")
            ttk.Label(tab, text="Begriffe, die immer ersetzt werden:", wraplength=220).pack(anchor="w")
            self.term = ttk.Entry(tab)
            self.term.pack(fill="x", pady=4)
            self.term.bind("<Return>", lambda e: self.add_entry())
            self.term_cat = ttk.Combobox(tab, state="readonly", values=[v[0] for v in CATEGORIES.values()])
            self.term_cat.set(CATEGORIES["eigene"][0])
            self.term_cat.pack(fill="x")
            ttk.Button(tab, text="Hinzufügen", command=self.add_entry).pack(fill="x", pady=4)
            self.term_list = tk.Listbox(tab, height=10)
            self.term_list.pack(fill="both", expand=True)
            ttk.Button(tab, text="Markierten entfernen", command=self.remove_term).pack(fill="x", pady=(4, 0))
            ttk.Button(tab, text="Liste laden (.txt) …", command=self.load_terms).pack(fill="x")
            ttk.Label(tab, text="Datei: ein Begriff pro Zeile", foreground="#666666").pack(anchor="w")

        # ---------- Verarbeitung
        def _modified(self, _event):
            if self.src.edit_modified():
                self.src.edit_modified(False)
                if self.job:
                    self.after_cancel(self.job)
                self.job = self.after(350, self.process)

        def process(self):
            if self.job:
                self.after_cancel(self.job)
                self.job = None
            text = self.src.get("1.0", "end-1c")
            labels = classify(text)
            counts = Counter(label for label in labels if label)
            for name, box in self.lang_boxes.items():
                box.configure(text=f"{name}  ({counts[name]})" if counts[name] else name)
            hits = []
            if self.anon_on.get():
                enabled = [c for c, var in self.cat_vars.items() if var.get()]
                text, hits = self.engine.anonymize(text, enabled, self.custom)
            if not all(var.get() for var in self.lang_vars.values()):
                text = filter_lines(text, labels, {n for n, var in self.lang_vars.items() if var.get()})
            self.dst.configure(state="normal")
            self.dst.delete("1.0", "end")
            pos = 0
            for m in PLACEHOLDER.finditer(text):
                self.dst.insert("end", text[pos:m.start()])
                self.dst.insert("end", m.group(0), "hit")
                pos = m.end()
            self.dst.insert("end", text[pos:])
            self.dst.configure(state="disabled")
            self.table.delete(*self.table.get_children())
            for (cat, orig, token), n in Counter(hits).items():
                self.table.insert("", "end", values=(CATEGORIES[cat][0], orig, token, n))
            if not self.anon_on.get():
                self.status.set("Achtung: Anonymisierung ist ausgeschaltet.")
            else:
                self.status.set(f"{len(hits)} Stellen ersetzt. Ergebnis vor der Weitergabe bitte prüfen: "
                                "Die Erkennung ist regelbasiert und kann etwas übersehen.")

        # ---------- Aktionen
        def set_source(self, text):
            self.src.delete("1.0", "end")
            self.src.insert("1.0", text)
            self.process()

        def result(self):
            self.process()                         # nie einen veralteten Stand weitergeben
            return self.dst.get("1.0", "end-1c")

        def read_file(self, path):
            with open(path, "rb") as fh:
                raw = fh.read()
            if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
                return raw.decode("utf-16").replace("\r\n", "\n")
            if b"\0" in raw[:4096]:
                raise ValueError("Das ist keine Textdatei. Bitte den Inhalt kopieren und einfügen.")
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                text = raw.decode("cp1252", errors="replace")
            return text.replace("\r\n", "\n")

        def open_file(self):
            path = filedialog.askopenfilename(title="Textdatei öffnen")
            if path:
                try:
                    self.set_source(self.read_file(path))
                except (OSError, ValueError) as err:
                    messagebox.showerror("Öffnen fehlgeschlagen", str(err))

        def paste(self):
            try:
                self.set_source(self.clipboard_get())
            except tk.TclError:
                self.status.set("Die Zwischenablage enthält keinen Text.")

        def sample(self):
            self.set_source(SAMPLE)

        def clear(self):
            self.set_source("")

        def copy(self):
            text = self.result()
            self.clipboard_clear()
            self.clipboard_append(text)
            self.status.set("Ergebnis kopiert. Bitte vor der Weitergabe prüfen.")

        def save(self):
            text = self.result()
            path = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="anonymisiert.txt")
            if path:
                try:
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(text)
                    self.status.set(f"Gespeichert: {path}")
                except OSError as err:
                    messagebox.showerror("Speichern fehlgeschlagen", str(err))

        def add_term(self, term, cat):
            term = term.strip()
            if len(term) < 2 or any(t.lower() == term.lower() for t, _ in self.custom):
                return
            self.custom.append((term, cat))
            self.term_list.insert("end", f"{term}  [{CATEGORIES[cat][1]}]")
            self.cat_vars[cat].set(True)

        def add_entry(self):
            cat = next(c for c, v in CATEGORIES.items() if v[0] == self.term_cat.get())
            self.add_term(self.term.get(), cat)
            self.term.delete(0, "end")
            self.process()

        def remove_term(self):
            for i in reversed(self.term_list.curselection()):
                self.term_list.delete(i)
                del self.custom[i]
            self.process()

        def load_terms(self):
            path = filedialog.askopenfilename(title="Begriffsliste laden", filetypes=[("Text", "*.txt"), ("Alle", "*.*")])
            if path:
                try:
                    for line in self.read_file(path).splitlines():
                        self.add_term(line, "eigene")
                    self.process()
                except (OSError, ValueError) as err:
                    messagebox.showerror("Laden fehlgeschlagen", str(err))

        def mark_selection(self, cat):
            try:
                selection = self.src.get("sel.first", "sel.last")
            except tk.TclError:
                self.status.set("Bitte zuerst im Original einen Begriff markieren.")
                return
            for line in selection.splitlines():
                self.add_term(line, cat)
            self.process()

        def reset_map(self):
            if messagebox.askyesno("Zuordnung löschen", "Danach lassen sich bisherige Platzhalter nicht mehr "
                                   "zurückübersetzen. Fortfahren?"):
                self.engine.reset()
                self.process()

        def restore_window(self):
            win = tk.Toplevel(self)
            win.title("Platzhalter zurückübersetzen")
            win.geometry("800x560")
            ttk.Label(win, padding=6, text="Text mit Platzhaltern einfügen, z. B. eine KI-Antwort. "
                      "Funktioniert, solange das Programm geöffnet ist.").pack(anchor="w")
            box = ScrolledText(win, wrap="word", undo=True)
            row = ttk.Frame(win, padding=6)
            row.pack(side="bottom", fill="x")
            box.pack(fill="both", expand=True, padx=6)

            def restore():
                text = self.engine.restore(box.get("1.0", "end-1c"))
                box.delete("1.0", "end")
                box.insert("1.0", text)

            def copy():
                self.clipboard_clear()
                self.clipboard_append(box.get("1.0", "end-1c"))
            ttk.Button(row, text="Originaldaten einsetzen", command=restore).pack(side="left")
            ttk.Button(row, text="Kopieren", command=copy).pack(side="left", padx=4)
            box.focus_set()

    App().mainloop()


if __name__ == "__main__":
    run_gui()
