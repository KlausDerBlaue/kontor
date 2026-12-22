"""Kontor-Server für Unraid.

Liefert die App aus, speichert die Daten als JSON in DATA_DIR (mit stündlichen Sicherungen)
und ruft Umsätze per FinTS ab (siehe fints_session.py).

Nur Standardbibliothek; python-fints wird erst beim ersten Abruf geladen.
Umgebungsvariablen:
  PORT              Port im Container (Standard 8080)
  DATA_DIR          Datenordner (Standard /data)
  APP_DIR           Ordner mit index.html (Standard ../app neben diesem Skript)
  APP_PASSWORD      Passwort für den ersten Start: wird als Hash in DATA_DIR/auth.json übernommen,
                    danach kann die Variable leer bleiben (Passwort ändern in Kontor unter Einstellungen)
  APP_PASSWORD_HASH statt Klartext ein fertiger Hash (python app.py hash erzeugt ihn)
  FINTS_PRODUCT_ID  bei der Deutschen Kreditwirtschaft registrierte Produkt-ID
  BACKUP_KEEP       Anzahl stündlicher Sicherungen (Standard 72, 0 = alle behalten)
  BACKUP_DAYS       Anzahl täglicher Sicherungen (Standard 30, 0 = alle behalten)
  ALLOWED_HOSTS     zusätzliche Hostnamen (z. B. hinter einem Reverse Proxy), kommagetrennt

Anmeldung per Browser-Dialog (Benutzername beliebig). Passwort vergessen: DATA_DIR/auth.json löschen,
APP_PASSWORD neu setzen und APP_PASSWORD_HASH leeren (der Hash hat Vorrang).
Zugriff aus anderen Netzen (z. B. VPN) regelt DATA_DIR/access.json: voll, nur lesen oder gesperrt.
Ohne Passwort sind Adressen aus dem Internet gesperrt, außer sie sind dort als Heimnetz eingetragen.
Ist auth.json vorhanden, aber nicht lesbar, bleibt Kontor gesperrt, bis sie repariert oder gelöscht ist.

Sicherungen in DATA_DIR/backups: stündlich und täglich beim Speichern, dazu bei jedem
Start mit einer neuen Version (kontor-vor-<version>-<zeit>.json, die letzten 10 bleiben).

Profile (z. B. für die Konten der Eltern): DATA_DIR/profiles.json listet sie. Das Hauptprofil liegt wie bisher
direkt in DATA_DIR, jedes weitere in DATA_DIR/profile/<id> mit eigenen Daten, Sicherungen, Auszügen, Belegen,
FinTS-Zuständen und PIN-Tresor; im Eingangsordner hat es den Unterordner <id>. Die App nennt das Profil
bei jeder Anfrage (Header X-Kontor-Profile, bei Links ?profile=), sonst zählt das Cookie kontor_profile. Ein Profil kann ein eigenes Passwort haben: Anmeldung mit dem Profilnamen als Benutzername
und diesem Passwort zeigt nur dieses Profil.

MCP (Model Context Protocol) unter /mcp: Claude und andere KI-Assistenten lesen die Daten eines Profils, nur lesen und nur
aus dem Heimnetz. Anmeldung mit einem eigenen Schlüssel je Profil (Kontor → Einstellungen → Claude & KI), siehe mcp.py.
"""
import base64
import errno
import functools
import hashlib
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import shutil
import sys
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse

import drop
import fints_session
import mcp
import quotes
import vault

HERE = os.path.dirname(os.path.abspath(__file__))


def _version():
    """Die Versionsnummer steht in der Datei VERSION im Hauptordner (im Container neben server/)."""
    for p in (os.path.join(HERE, '..', 'VERSION'), os.path.join(HERE, 'VERSION')):
        try:
            with open(p, encoding='utf-8') as f:
                return f.read().strip()
        except OSError:
            pass
    return 'unbekannt'


VERSION = _version()
PORT = int(os.environ.get('PORT', '8080'))
HOST = os.environ.get('HOST', '0.0.0.0')   # 127.0.0.1 = nur von diesem Rechner erreichbar
DATA_DIR = os.path.abspath(os.environ.get('DATA_DIR', '/data'))
APP_DIR = os.path.abspath(os.environ.get('APP_DIR', os.path.join(HERE, '..', 'app')))
PASSWORD = os.environ.get('APP_PASSWORD', '')
PASSWORD_HASH = os.environ.get('APP_PASSWORD_HASH', '').strip()
BACKUP_KEEP = int(os.environ.get('BACKUP_KEEP', '72'))
BACKUP_DAYS = int(os.environ.get('BACKUP_DAYS', '30'))
UPDATE_KEEP = 10
MAX_BODY = 64 * 1024 * 1024
# Hostnamen, unter denen Kontor antwortet (Schutz gegen DNS-Rebinding). IP-Adressen, Namen ohne Punkt und lokale
# Endungen sind immer erlaubt; eigene Namen (z. B. für einen Reverse Proxy) kommagetrennt, „.example.org“ = alle darunter.
ALLOWED_HOSTS = [h.strip().lower().rstrip('.') for h in os.environ.get('ALLOWED_HOSTS', '').split(',') if h.strip()]
LOCAL_SUFFIXES = ('.local', '.localhost', '.home.arpa', '.lan', '.internal', '.fritz.box')
# Diese Dateitypen zeigt der Browser direkt an; alles andere (HTML, SVG, …) nur als Download, sonst liefe ein Skript
# darin unter der Adresse von Kontor und könnte alle Daten lesen.
INLINE_TYPES = {'application/pdf', 'image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/bmp'}

OLD_DATA_FILE = os.path.join(DATA_DIR, 'finanzmanager.json')   # Name bis zur Umbenennung in Kontor
AUTH_FILE = os.path.join(DATA_DIR, 'auth.json')
ACCESS_FILE = os.path.join(DATA_DIR, 'access.json')
PROFILES_FILE = os.path.join(DATA_DIR, 'profiles.json')
LOCK = threading.Lock()


def _hostname(netloc):
    """„Name:Port“ oder „[IPv6]:Port“ -> Name in Kleinbuchstaben"""
    h = (netloc or '').strip().lower()
    if h.startswith('['):
        return h[1:h.find(']')] if ']' in h else h[1:]
    return h.rsplit(':', 1)[0] if h.count(':') == 1 else h


def explicitly_allowed(name):
    return any(name == a or (a.startswith('.') and (name.endswith(a) or name == a[1:])) for a in ALLOWED_HOSTS)


def host_allowed(name):
    """Antwortet Kontor unter diesem Hostnamen? Fremde Domains (DNS-Rebinding) nicht."""
    name = (name or '').rstrip('.')
    if not name:
        return False
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    return '.' not in name or name == 'localhost' or name.endswith(LOCAL_SUFFIXES) or explicitly_allowed(name)


def log(msg):
    print(f'{datetime.now():%Y-%m-%d %H:%M:%S} {msg}', flush=True)


# ---------- Profile ----------
MAIN = 'main'
PROFILES = {}                 # id -> {'id', 'name', 'color', 'hash'}; das Hauptprofil nutzt auth.json
RETIRED = set()               # Kennungen gelöschter Profile, werden nicht neu vergeben
PROFILE_ID = re.compile(r'[a-z0-9][a-z0-9-]{0,29}')
RESERVED = {MAIN, 'inbox', 'profile', 'profil', 'backups', 'fints'}
COLORS = ['#2f9e8f', '#c2410c', '#7c3aed', '#2563eb', '#be185d', '#4d7c0f', '#b45309', '#0e7490']


def load_profiles():
    PROFILES.clear()
    RETIRED.clear()
    PROFILES[MAIN] = {'id': MAIN, 'name': 'Ich', 'color': COLORS[0], 'hash': ''}
    try:
        with open(PROFILES_FILE, encoding='utf-8') as f:
            j = json.load(f)
        lst, old = j.get('profiles', []), j.get('retired')
        RETIRED.update(x for x in (old if isinstance(old, list) else []) if isinstance(x, str) and PROFILE_ID.fullmatch(x))
    except FileNotFoundError:
        lst = []
    except Exception as e:
        log(f'profiles.json nicht lesbar ({e}), nur das Hauptprofil')
        lst = []
    for p in lst:
        pid = str(p.get('id') or '')
        if pid == MAIN:
            PROFILES[MAIN].update(name=str(p.get('name') or 'Ich')[:40], color=_color(p.get('color'), COLORS[0]))
        elif PROFILE_ID.fullmatch(pid) and pid not in RESERVED:
            PROFILES[pid] = {'id': pid, 'name': str(p.get('name') or pid)[:40], 'color': _color(p.get('color'), COLORS[1]),
                             'hash': str(p.get('hash') or '')}


def save_profiles():
    lst = []
    for p in PROFILES.values():
        e = {'id': p['id'], 'name': p['name'], 'color': p['color']}
        if p['id'] != MAIN and p['hash']:
            e['hash'] = p['hash']
        lst.append(e)
    tmp = PROFILES_FILE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'profiles': lst, **({'retired': sorted(RETIRED)} if RETIRED else {})}, f, ensure_ascii=False, indent=1)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, PROFILES_FILE)


def _color(c, fallback):
    c = str(c or '')
    return c if re.fullmatch(r'#[0-9a-fA-F]{6}', c) else fallback


def new_profile_id(name):
    t = str(name).lower()
    for x, y in (('ä', 'ae'), ('ö', 'oe'), ('ü', 'ue'), ('ß', 'ss')):
        t = t.replace(x, y)
    t = re.sub(r'[^a-z0-9]+', '-', t).strip('-')[:24] or 'profil'
    if t in RESERVED:
        t = 'profil-' + t
    # Nie eine Kennung zweimal: Browser haben von einem gelöschten Profil noch die Kopie und schickten sie dem neuen.
    # Der Papierkorb nennt auch Profile, die vor dieser Liste gelöscht wurden.
    try:
        trash = os.listdir(os.path.join(DATA_DIR, 'papierkorb'))
    except OSError:
        trash = []
    used = RETIRED | {m[1] for m in (re.fullmatch(r'profil-(.+)-\d{8}-\d{6}', n) for n in trash) if m}
    pid, i = t, 2
    while pid in PROFILES or pid in used or os.path.exists(pdir(pid)):
        pid, i = f'{t}-{i}', i + 1
    return pid


def pdir(pid):
    return DATA_DIR if pid == MAIN else os.path.join(DATA_DIR, 'profile', pid)


def data_file(pid):
    return os.path.join(pdir(pid), 'kontor.json')


def backup_dir(pid):
    return os.path.join(pdir(pid), 'backups')


def drop_dir(pid):
    return drop.DROP_DIR if pid == MAIN else os.path.join(drop.DROP_DIR, pid)


def profile_by_login(user):
    u = str(user or '').strip().casefold()
    if not u:
        return None
    # Der Name geht vor: Nach einem Umbenennen kann die alte Kennung so heißen wie ein anderes Profil
    others = [p for p in PROFILES.values() if p['id'] != MAIN]
    return next((p for p in others if p['name'].casefold() == u), None) or next((p for p in others if p['id'] == u), None)


# ---------- Datenablage ----------

class StoreBroken(Exception):
    pass


def read_store(pid):
    try:
        with open(data_file(pid), 'r', encoding='utf-8') as f:
            store = json.load(f)
    except FileNotFoundError:
        return {'rev': 0, 'saved': None, 'data': None}
    except (ValueError, OSError, RecursionError) as e:   # kaputtes JSON, fehlende Leserechte, zu tief verschachtelt
        store = e
    else:
        if isinstance(store, dict) and isinstance(store.get('rev'), int) and isinstance(store.get('data'), (dict, type(None))):
            return store
        store = ValueError('unerwarteter Inhalt')
    log(f'Datendatei {data_file(pid)} lässt sich nicht lesen: {store}')
    raise StoreBroken('Die Datendatei kontor.json lässt sich nicht lesen. Sie bleibt unverändert, Kontor speichert nichts, '
                      'bis sie repariert ist. Zum Wiederherstellen eine Sicherung aus dem Ordner backups im Datenordner '
                      'als kontor.json zurückkopieren.') from (store if isinstance(store, Exception) else None)


def write_store(pid, store):
    """Atomar schreiben: erst in eine Temp-Datei, dann umbenennen."""
    os.makedirs(pdir(pid), exist_ok=True)
    target = data_file(pid)
    tmp = target + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(store, f, ensure_ascii=False, separators=(',', ':'))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, target)


BACKUP_KINDS = {
    # Art: (Unterordner, Erkennung am Dateinamen, wie viele bleiben)
    'hourly': ('', lambda f: f.startswith('kontor-') and f[7:8].isdigit(), lambda: BACKUP_KEEP),
    'daily': ('taeglich', lambda f: f.startswith('kontor-'), lambda: BACKUP_DAYS),
    'update': ('', lambda f: f.startswith('kontor-vor-'), lambda: UPDATE_KEEP),
}


def _bfolder(pid, kind):
    sub = BACKUP_KINDS[kind][0]
    return os.path.join(backup_dir(pid), sub) if sub else backup_dir(pid)


def backup_files(pid, kind):
    folder, match = _bfolder(pid, kind), BACKUP_KINDS[kind][1]
    try:
        files = [f for f in os.listdir(folder) if f.endswith('.json') and match(f)]
    except FileNotFoundError:
        return []
    # Sicherungen nach Versionswechseln sind nach Version benannt, nicht nach Zeit: nach Alter sortieren
    return sorted(files, key=(lambda f: os.path.getmtime(os.path.join(folder, f))) if kind == 'update' else None)


def backup_copy(pid, kind, name):
    """Kopie anlegen (falls noch nicht vorhanden) und die ältesten über dem Limit löschen."""
    src = data_file(pid)
    if not os.path.exists(src):
        return
    folder, keep = _bfolder(pid, kind), BACKUP_KINDS[kind][2]
    os.makedirs(folder, exist_ok=True)
    target = os.path.join(folder, name)
    if os.path.exists(target):
        return
    # Erst in eine Temp-Datei: Reicht der Platz nicht, bliebe sonst eine halbe Datei liegen, die als Sicherung zählt
    tmp = target + '.tmp'
    try:
        shutil.copyfile(src, tmp)
        try:
            shutil.copystat(src, tmp)
        except OSError:   # Rechte und Zeit kennt nicht jedes Dateisystem, die Kopie ist trotzdem vollständig
            pass
        os.replace(tmp, target)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    for old in backup_files(pid, kind)[:-keep()]:
        try:
            os.remove(os.path.join(folder, old))
        except OSError:
            pass


def backup_if_due(pid):
    """Vor dem Speichern: höchstens eine Sicherung pro Stunde und eine pro Tag."""
    now = datetime.now()
    backup_copy(pid, 'hourly', f'kontor-{now:%Y%m%d-%H}.json')
    backup_copy(pid, 'daily', f'kontor-{now:%Y%m%d}.json')


def backup_on_version_change():
    """Beim ersten Start einer neuen Version den Stand davor sichern, für jedes Profil."""
    marker = os.path.join(DATA_DIR, 'version.txt')
    try:
        with open(marker, encoding='utf-8') as f:
            last = f.read().strip()
    except OSError:
        last = ''
    if last == VERSION:
        return
    name = f'kontor-vor-{VERSION}-{datetime.now():%Y%m%d-%H%M%S}.json'
    for pid in PROFILES:
        if os.path.exists(data_file(pid)):
            backup_copy(pid, 'update', name)
    log(f'Version {last or "?"} -> {VERSION}, Sicherung {name}')
    with open(marker, 'w', encoding='utf-8') as f:
        f.write(VERSION)


def backup_overview(pid):
    out = {'dir': backup_dir(pid)}
    for kind in BACKUP_KINDS:
        files = backup_files(pid, kind)
        out[kind] = {'count': len(files), 'last': files[-1] if files else None}
    out['update']['files'] = backup_files(pid, 'update')
    return out


# ---------- Passwort ----------
# Gespeichert wird nur ein PBKDF2-SHA256-Hash mit Salz, nie das Passwort selbst.
# Format (auch für APP_PASSWORD_HASH): pbkdf2_sha256$<runden>$<salz hex>$<hash hex>

PBKDF2_ROUNDS = 600_000
HASH_FORMAT = re.compile(r'pbkdf2_sha256\$\d+\$(?:[0-9a-fA-F]{2})*\$[0-9a-f]{64}')
AUTH = {'hash': '', 'broken': False}    # aktueller Hash; leer = keine Anmeldung. broken: auth.json nicht lesbar, alles gesperrt
_AUTH_OK = set()             # Fingerabdrücke schon geprüfter Passwörter (PBKDF2 ist absichtlich langsam)
_AUTH_LOCK = threading.Lock()


def make_hash(pw, rounds=PBKDF2_ROUNDS):
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), salt, rounds)
    return f'pbkdf2_sha256${rounds}${salt.hex()}${dk.hex()}'


def check_hash(pw, stored):
    try:
        scheme, rounds, salt, want = stored.split('$')
        if scheme != 'pbkdf2_sha256':
            return False
        dk = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), bytes.fromhex(salt), int(rounds))
        return hmac.compare_digest(dk.hex(), want)
    except Exception:
        return False


def set_password_hash(h):
    # Leerer Hash: Anmeldung bewusst abgeschaltet, APP_PASSWORD schaltet sie beim Neustart nicht wieder ein
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = AUTH_FILE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'hash': h, 'changed': datetime.now().isoformat(timespec='seconds')}, f)
    os.replace(tmp, AUTH_FILE)
    try:
        os.chmod(AUTH_FILE, 0o600)
    except OSError:
        pass
    AUTH['hash'] = h            # erst nach dem Schreiben: Sonst gälte die Änderung nur bis zum Neustart
    _AUTH_OK.clear()


def load_auth():
    """Reihenfolge: in Kontor gespeicherter Hash > APP_PASSWORD_HASH > APP_PASSWORD (wird beim ersten Start gehasht)."""
    try:
        with open(AUTH_FILE, encoding='utf-8') as f:
            h = json.load(f)['hash']
        if not isinstance(h, str) or (h and not HASH_FORMAT.fullmatch(h)):
            raise ValueError('kein gültiger Eintrag')
        AUTH['hash'] = h
        if PASSWORD and not h:
            log('Hinweis: Die Anmeldung wurde in Kontor abgeschaltet, APP_PASSWORD wird ignoriert. Zum Einschalten in Kontor ein Passwort '
                'einrichten oder auth.json löschen und neu starten.')
        elif PASSWORD and not check_hash(PASSWORD, AUTH['hash']):
            log('Hinweis: APP_PASSWORD wird ignoriert, es gilt das in Kontor gespeicherte Passwort.')
        elif PASSWORD:
            log('Hinweis: Das Passwort ist als Hash gespeichert. Die Variable APP_PASSWORD kann jetzt leer bleiben.')
        return
    except FileNotFoundError:
        pass
    except Exception as e:
        # Nicht auf die Variablen ausweichen: Dort steht oft nichts mehr oder ein altes Passwort
        AUTH['broken'] = True
        log(f'auth.json nicht lesbar ({type(e).__name__}: {e}). Kontor bleibt gesperrt, bis die Datei repariert oder gelöscht ist.')
        return
    if PASSWORD_HASH:
        AUTH['hash'] = PASSWORD_HASH
        if PASSWORD:
            log('Hinweis: APP_PASSWORD wird ignoriert, APP_PASSWORD_HASH hat Vorrang. Soll APP_PASSWORD gelten, APP_PASSWORD_HASH leeren und neu starten.')
    elif PASSWORD:
        set_password_hash(make_hash(PASSWORD))
        log('Passwort aus APP_PASSWORD als Hash gespeichert. Die Variable kann jetzt in der Unraid-Vorlage geleert werden.')


def password_ok(pw, h=None):
    h = AUTH['hash'] if h is None else h
    if not h:
        return False
    fp = hashlib.sha256((h + '\0' + pw).encode('utf-8')).hexdigest()
    if fp in _AUTH_OK:
        return True
    if check_hash(pw, h):
        with _AUTH_LOCK:
            if len(_AUTH_OK) > 20:
                _AUTH_OK.clear()
            _AUTH_OK.add(fp)
        return True
    return False


# ---------- Zugriff aus anderen Netzen ----------
# „Heimnetz“ sind die eingetragenen Netze (Standard: 192.168.x.x und 172.16-31.x.x, dazu immer localhost).
# Unraid-WireGuard vergibt meist 10.253.0.x, das zählt dann als „von außen“.
ACCESS_MODES = {'full': 'voller Zugriff', 'read': 'nur lesen', 'off': 'gesperrt'}
DEFAULT_NETS = ['192.168.0.0/16', '172.16.0.0/12']
ACCESS = {'remote': 'full', 'nets': list(DEFAULT_NETS)}
ACCESS_STATE = {'broken': False}   # access.json vorhanden, aber nicht lesbar: von außen gesperrt, bis die Regeln neu gespeichert sind


def _net(n):
    try:
        return ipaddress.ip_network(str(n).strip(), strict=False)
    except ValueError:
        return None


def load_access():
    try:
        with open(ACCESS_FILE, encoding='utf-8-sig') as f:
            a = json.load(f)
        # Ein fehlender Eintrag gilt als Vorgabe, ein ungültiger sperrt von außen: lieber sperren als raten.
        # Die lesbaren Netze gelten auch dann: Die Vorgabe könnte ein größeres Heimnetz sein als das eingetragene.
        mode, nets = a.get('remote', ACCESS['remote']), a.get('nets', ACCESS['nets'])
        good = [str(_net(n)) for n in nets if _net(n)] if isinstance(nets, list) else []
        if good:
            ACCESS['nets'] = good
        if not isinstance(mode, str) or mode not in ACCESS_MODES:
            raise ValueError(f'unbekannte Einstellung {mode!r}')
        if not good or len(good) < len(nets):
            raise ValueError('ungültiges Heimnetz')
        ACCESS['remote'] = mode
    except FileNotFoundError:
        pass
    except Exception as e:
        ACCESS['remote'], ACCESS_STATE['broken'] = 'off', True
        log(f'access.json nicht lesbar ({type(e).__name__}: {e}). Zugriff von außen gesperrt, Heimnetz {", ".join(ACCESS["nets"])}, '
            'bis die Regeln in Kontor unter Einstellungen → Sicherheit neu gespeichert sind oder die Datei repariert ist. '
            'Ohne die Datei gelten die Vorgaben: von außen voller Zugriff.')


def save_access(remote, nets):
    tmp = ACCESS_FILE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'remote': remote, 'nets': nets}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, ACCESS_FILE)
    ACCESS['remote'], ACCESS['nets'] = remote, nets   # erst nach dem Schreiben: Sonst gälte die Änderung nur bis zum Neustart
    ACCESS_STATE['broken'] = False


def _addr(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return getattr(a, 'ipv4_mapped', None) or a


def is_public(ip):
    """Adresse aus dem Internet? Private Netze (192.168.x, 10.x, 172.16-31.x, 100.64.x, fd00::) sind es nicht, also auch kein VPN."""
    a = _addr(ip)
    return a is None or a.is_global


def is_home(ip, nets=None):
    a = _addr(ip)
    if a is None:
        return False
    if a.is_loopback:
        return True
    return any(a in n for n in map(_net, nets if nets is not None else ACCESS['nets']) if n and n.version == a.version)


# ---------- HTTP ----------

DISK_ERRORS = {errno.ENOSPC: 'Der Datenträger auf dem Server ist voll.', errno.EDQUOT: 'Der Datenträger auf dem Server ist voll.',
               errno.ENAMETOOLONG: 'Der Name ist zu lang.'}


def report_disk_errors(route):
    """Dateifehler (Datenträger voll, schreibgeschützt) als 500 mit Grund melden. Ohne Antwort hielte die App den Server für nicht erreichbar."""
    @functools.wraps(route)
    def run(self):
        try:
            return route(self)
        except (ConnectionError, TimeoutError):   # Gegenseite weg, niemand liest die Antwort
            raise
        except OSError as e:
            why = e.strerror or type(e).__name__
            log(f'{self.command} {urlparse(self.path).path}: ' + str(e).encode('ascii', 'backslashreplace').decode())   # Dateinamen: nicht an der Zeichenkodierung des Logs scheitern
            return self.send_json(500, {'error': DISK_ERRORS.get(e.errno, f'Dateifehler auf dem Server: {why}.')})
    return run


class Handler(BaseHTTPRequestHandler):
    server_version = 'Kontor/' + VERSION

    def log_message(self, fmt, *args):
        # Kein Logging von Anfragen: in Bodies stehen PINs und Kontodaten.
        pass

    # --- Hilfen ---
    def send_json(self, code, obj, headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def body_length(self):
        """Content-Length als Zahl ab 0 (die Obergrenze prüft der Aufrufer); ein negativer Wert ließe rfile.read bis zum Verbindungsende warten."""
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            raise ValueError('Ungültige Länge')
        if n < 0:
            raise ValueError('Ungültige Länge')
        return n

    def read_body(self, n):
        """Body lesen. Schickt der Client weniger als angekündigt, hielte rfile.read den Thread ewig: Zeitgrenze je
        Lesevorgang, nur hier. Antworten (große Archivdateien über langsame Leitungen) bleiben ohne Grenze."""
        if not n:
            return b''
        self.connection.settimeout(60)
        try:
            return self.rfile.read(n)
        finally:
            self.connection.settimeout(None)

    def read_json(self):
        n = self.body_length()
        if n > MAX_BODY:
            raise ValueError('Anfrage zu groß')
        raw = self.read_body(n)
        return json.loads(raw.decode('utf-8')) if raw else {}

    def home(self):
        return is_home(self.client_address[0])

    def deny(self, code, text):
        body = text.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def host_ok(self):
        """Nur unter bekannten Hostnamen antworten (DNS-Rebinding)"""
        if host_allowed(_hostname(self.headers.get('Host', ''))):
            return True
        self.deny(403, 'Kontor antwortet unter diesem Hostnamen nicht. Für eigene Namen (z. B. hinter einem '
                       'Reverse Proxy) den Namen in der Variable ALLOWED_HOSTS eintragen.')
        return False

    def same_origin(self, json_only):
        """Änderungen nur von Kontor selbst, nicht von fremden Webseiten (CSRF)"""
        site = (self.headers.get('Sec-Fetch-Site') or '').lower()
        origin = self.headers.get('Origin') or self.headers.get('Referer') or ''
        host = (self.headers.get('Host') or '').strip().lower()
        ok = site not in ('cross-site', 'same-site')
        if ok and origin:
            o = urlparse(origin)
            ok = origin != 'null' and bool(o.netloc) and (o.netloc.lower() == host or explicitly_allowed(_hostname(o.netloc)))
        if ok and json_only:
            ok = (self.headers.get('Content-Type') or '').split(';')[0].strip().lower() == 'application/json'
        if not ok:
            self.send_json(403, {'error': 'Anfrage abgelehnt: Sie kam nicht von Kontor selbst.'})
        return ok

    def mode(self):
        """full / read / off für diese Anfrage. Ohne Passwort bleibt das Internet draußen (Portfreigabe im Router);
        Heimnetz und VPN gelten wie eingestellt."""
        if self.home():
            return 'full'
        if self.no_password():
            return 'off'
        return ACCESS['remote']

    def no_password(self):
        """Gesperrt, weil die Anfrage aus dem Internet kommt und kein Passwort eingerichtet ist?"""
        return not AUTH['hash'] and not self.home() and is_public(self.client_address[0])

    def locked(self, code, text):
        """Gesperrt: der App als JSON, damit offene Tabs den Grund zeigen können, sonst als Text"""
        if self.path.startswith('/api/'):
            self.send_json(code, {'error': text})
        else:
            self.deny(code, text)
        return False

    def authorized(self):
        self.scope, self.pw = None, ''      # scope: Profil-ID bei Anmeldung mit Profilpasswort, sonst alle Profile
        if self.mode() == 'off':
            why = 'Kontor ist von außerhalb des Heimnetzes gesperrt.'
            if self.no_password() and not AUTH['broken']:
                why = ('Kontor ist aus dem Internet gesperrt, solange kein Passwort eingerichtet ist. Das geht im Heimnetz '
                       'unter Einstellungen → Sicherheit.')
            elif ACCESS_STATE['broken'] and not is_public(self.client_address[0]):   # Einzelheiten nicht ins Internet
                why = ('Kontor ist von außerhalb des Heimnetzes gesperrt, weil sich die Zugriffsregeln (access.json im Datenordner) nicht '
                       'richtig lesen lassen. Im Heimnetz unter Einstellungen → Sicherheit neu speichern, oder die Datei reparieren '
                       'und Kontor neu starten. Das Log nennt den Grund.')
            return self.locked(403, why)
        if AUTH['broken']:
            return self.locked(503, 'Kontor ist gesperrt: Die Passwortdatei auth.json im Datenordner lässt sich nicht lesen. Entweder die '
                               'Datei reparieren oder sie löschen und APP_PASSWORD neu setzen, dann Kontor neu starten. Ohne APP_PASSWORD '
                               'startet Kontor danach ohne Anmeldung. Die Finanzdaten sind davon nicht betroffen.')
        if not AUTH['hash']:
            return self.enter()
        h = self.headers.get('Authorization', '')
        if h.startswith('Basic '):
            try:
                user_pw = base64.b64decode(h[6:]).decode('utf-8')
                user, pw = user_pw.split(':', 1) if ':' in user_pw else ('', '')
                if password_ok(pw):
                    self.pw = pw
                    return self.enter()
                p = profile_by_login(user)
                if p and p['hash'] and password_ok(pw, p['hash']):
                    self.scope, self.pw = p['id'], pw
                    return self.enter()
            except Exception:
                pass
        self.send_response(401)
        self.send_header('WWW-Authenticate', 'Basic realm="Kontor", charset="UTF-8"')
        self.send_header('Content-Length', '0')
        self.end_headers()
        return False

    def enter(self):
        """Angemeldet: Profil dieser Anfrage festlegen"""
        pid = self.scope
        if not pid:
            # Nur das eigene Cookie lesen: SimpleCookie bricht an Cookies anderer Apps unter derselben Adresse ab, z. B. ui={"tab":1}
            found = re.findall(r'(?:^|;)\s*kontor_profile=([^;]*)', self.headers.get('Cookie') or '')
            pid = found[-1].strip() if found else MAIN
        self.pid = pid if pid in PROFILES else MAIN
        # Das Cookie teilen sich alle Tabs. Nennt die App ihr Profil selbst, gilt das, aber nur im Rahmen dieser Anmeldung.
        want = self.headers.get('X-Kontor-Profile') or (parse_qs(urlparse(self.path).query).get('profile') or [''])[0]
        self.stale = bool(want) and (want not in PROFILES or bool(self.scope) and want != self.scope)
        if want and not self.stale:
            self.pid = want
        drop.use(drop_dir(self.pid), pdir(self.pid))
        return True

    def wrong_profile(self):
        """Der Tab zeigt ein gelöschtes Profil, oder die Anmeldung gilt nicht dafür: ablehnen, statt im Rückfallprofil zu arbeiten"""
        if self.stale:
            try:
                self.read_body(min(self.body_length(), MAX_BODY))   # sonst sieht der Browser nur einen Verbindungsabbruch
            except (OSError, ValueError):
                pass
            self.send_json(403, {'error': 'Dieser Tab zeigt ein Profil, das es nicht mehr gibt oder für das diese Anmeldung nicht gilt. '
                                          'Bitte die Seite neu laden.', 'profile': self.pid})
        return self.stale

    def slot(self):
        """Fach im PIN-Tresor: je nachdem, mit welchem Passwort angemeldet wurde"""
        return 'profile' if self.scope else 'main'

    def common_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Frame-Options', 'DENY')

    def read_only(self, path):
        """Bei „nur lesen“ von außen: Änderungen ablehnen. Die Kursabfrage ändert nichts und bleibt erlaubt."""
        if self.mode() == 'read' and path != '/api/quotes':
            self.send_json(403, {'error': 'Zugriff von außerhalb des Heimnetzes: nur lesen. Änderungen sind gesperrt.', 'readOnly': True})
            return True
        return False

    def end_headers(self):
        self.common_headers()
        super().end_headers()

    # --- Routen ---
    def do_GET(self):
        path = urlparse(self.path).path
        if path != '/api/health' and not self.host_ok():
            return
        if path == '/api/health':
            # ohne Anmeldung, damit der Docker-Healthcheck funktioniert; verrät nichts über die Daten
            return self.send_json(200, {'ok': True, 'version': VERSION, 'fints': fints_session.available(),
                                        'productId': bool(fints_session.PRODUCT_ID), 'auth': bool(AUTH['hash']),
                                        'vault': vault.available()})
        if path == '/mcp':   # nur POST, ohne Server-Sent Events
            return self.send_json(405, {'error': 'Die MCP-Schnittstelle nimmt nur POST an.'}, {'Allow': 'POST'})
        if not self.authorized():
            return
        # /api/profiles antwortet immer: Darüber findet die App das Profil, das für sie gilt
        if path.startswith('/api/') and path != '/api/profiles' and self.wrong_profile():
            return
        if path == '/api/access':
            return self.send_json(200, {'ip': self.client_address[0], 'home': self.home(), 'mode': self.mode(),
                                        'remote': ACCESS['remote'], 'nets': ACCESS['nets'], 'auth': bool(AUTH['hash']),
                                        'broken': ACCESS_STATE['broken']})
        if path == '/api/data':
            try:
                with LOCK:
                    store = read_store(self.pid)
            except StoreBroken as e:
                return self.send_json(500, {'error': str(e)})
            return self.send_json(200, store)
        if path == '/api/backups':
            return self.send_json(200, backup_overview(self.pid))
        if path == '/api/mcp':
            return self.send_json(200, dict(mcp.status(self.pid), home=self.mcp_home()))
        if path == '/api/profiles':
            return self.send_json(200, self.profiles_info())
        if path == '/api/vault':
            return self.send_json(200, {'available': vault.available(), 'usable': bool(self.pw) and vault.available(),
                                        'items': vault.listing(pdir(self.pid), self.slot(), self.pw) if self.pw else []})
        if path.startswith('/api/fints/'):
            s = fints_session.get(path.rsplit('/', 1)[-1])
            return self.send_json(200, s.public()) if s else self.send_json(404, {'error': 'Abruf nicht gefunden oder abgelaufen.'})
        if path.startswith('/api/drop') or path.startswith('/api/archive'):
            return self.drop_get(path, parse_qs(urlparse(self.path).query))
        return self.serve_static(path)

    # --- Eingangsordner und Archiv ---
    def send_file(self, name, data, download):
        ctype = mimetypes.guess_type(name)[0] or 'application/octet-stream'
        if ctype not in INLINE_TYPES:
            ctype, download = 'application/octet-stream', True
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        if ctype.startswith('image/'):
            self.send_header('Content-Security-Policy', "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox")
        self.send_header('Content-Disposition', f"{'attachment' if download else 'inline'}; filename*=UTF-8''{quote(name)}")
        self.end_headers()
        self.wfile.write(data)

    def drop_get(self, path, q):
        arg = lambda k: (q.get(k) or [''])[0]
        try:
            if path == '/api/drop':
                if not drop.available():
                    return self.send_json(200, {'dir': drop.DROP_DIR, 'available': False, 'files': [], 'inbox': []})
                return self.send_json(200, dict(drop.listing(), available=True))
            if path == '/api/drop/file':
                return self.send_file(arg('name'), drop.read(arg('box'), arg('name')), arg('dl') == '1')
            if path == '/api/drop/pdf':
                return self.send_json(200, drop.pdf_info(arg('box'), arg('name')))
            if path == '/api/archive/file':
                name, data = drop.archive_read(arg('path'), arg('kind'))
                return self.send_file(name, data, arg('dl') == '1')
        except (FileNotFoundError, ValueError) as e:
            return self.send_json(404, {'error': str(e)})
        except Exception as e:
            return self.send_json(500, {'error': f'{type(e).__name__}: {e}'})
        return self.send_json(404, {'error': 'Nicht gefunden'})

    def drop_post(self, path, body):
        try:
            if path == '/api/drop/inbox':
                return self.send_json(200, {'name': drop.to_inbox(body.get('name'), body.get('reason'))})
            if path == '/api/drop/requeue':
                return self.send_json(200, {'name': drop.requeue(body.get('name'))})
            if path == '/api/drop/archive':
                return self.send_json(200, drop.archive(body.get('box'), body.get('name'), body.get('acct')))
            if path == '/api/drop/trash':
                drop.trash(body.get('box'), body.get('name'))
                return self.send_json(200, {'ok': True})
            if path == '/api/archive/delete':
                drop.archive_delete(body.get('path'), body.get('kind') or '')
                return self.send_json(200, {'ok': True})
        except (FileNotFoundError, ValueError) as e:   # vom System gemeldet (errno) steht der Serverpfad im Text
            return self.send_json(404, {'error': 'Datei oder Ordner nicht gefunden' if getattr(e, 'errno', None) else str(e)})
        except OSError:   # Meldung ohne Serverpfad: report_disk_errors
            raise
        except Exception as e:
            return self.send_json(500, {'error': f'{type(e).__name__}: {e}'})
        return self.send_json(404, {'error': 'Nicht gefunden'})

    @report_disk_errors
    def do_PUT(self):
        path = urlparse(self.path).path
        if not self.host_ok() or not self.same_origin(False) or not self.authorized() or self.read_only(path) or self.wrong_profile():
            return
        if path == '/api/archive/upload':
            q = parse_qs(urlparse(self.path).query)
            if not self.headers.get('Content-Length'):   # etwa stückweise übertragen (chunked): Der Inhalt ginge unbemerkt verloren
                return self.send_json(411, {'error': 'Die Längenangabe (Content-Length) fehlt, die Datei ist nicht abgelegt.'})
            try:
                n = self.body_length()
            except ValueError as e:
                return self.send_json(400, {'error': str(e)})
            if n > MAX_BODY:
                return self.send_json(413, {'error': 'Datei zu groß'})
            try:
                qa, data = lambda k: (q.get(k) or [''])[0], self.read_body(n)
                if len(data) < n:   # Verbindung abgebrochen: keine halbe Datei ablegen
                    return self.send_json(400, {'error': 'Die Übertragung wurde abgebrochen, die Datei ist nicht abgelegt.'})
                return self.send_json(200, drop.archive_upload(qa('acct'), qa('name'), data, qa('kind'), qa('year')))
            except ValueError as e:
                return self.send_json(400, {'error': str(e)})
        if path != '/api/data':
            return self.send_json(404, {'error': 'Nicht gefunden'})
        try:
            data = self.read_json()
        except Exception as e:
            return self.send_json(400, {'error': f'Ungültige Daten: {e}'})
        if not isinstance(data, dict) or data.get('version') != 1 or not isinstance(data.get('tx'), list):
            return self.send_json(400, {'error': 'Das sieht nicht nach Kontor-Daten aus.'})
        expected = self.headers.get('If-Match', '')
        with LOCK:
            try:
                store = read_store(self.pid)
            except StoreBroken as e:   # nicht überschreiben: die Datei soll für eine Rettung erhalten bleiben
                return self.send_json(500, {'error': str(e)})
            if expected != '' and str(store['rev']) != expected:
                return self.send_json(409, {'error': 'Auf dem Server liegt ein neuerer Stand.', 'rev': store['rev']})
            backup_if_due(self.pid)
            store = {'rev': store['rev'] + 1, 'saved': datetime.now().isoformat(timespec='seconds'), 'data': data}
            write_store(self.pid, store)
        return self.send_json(200, {'rev': store['rev'], 'saved': store['saved']})

    @report_disk_errors
    def do_POST(self):
        path = urlparse(self.path).path
        if path == '/mcp':
            return self.mcp_post()
        if not self.host_ok() or not self.same_origin(True) or not self.authorized() or self.read_only(path) or self.wrong_profile():
            return
        try:
            body = self.read_json()
        except Exception as e:
            return self.send_json(400, {'error': f'Ungültige Anfrage: {e}'})
        if path == '/api/access':
            return self.set_access(body if isinstance(body, dict) else {})
        if path == '/api/password':
            return self.set_password(body if isinstance(body, dict) else {})
        if path == '/api/profiles':
            return self.manage_profiles(body if isinstance(body, dict) else {})
        if path == '/api/mcp':
            return self.mcp_manage(body if isinstance(body, dict) else {})
        if path == '/api/vault/delete':
            b = body if isinstance(body, dict) else {}
            vault.delete(pdir(self.pid), self.slot(), *(str(b.get(k) or '').strip() for k in ('blz', 'login', 'customer')))
            return self.send_json(200, {'ok': True})
        if path.startswith('/api/drop/') or path.startswith('/api/archive/'):
            return self.drop_post(path, body if isinstance(body, dict) else {})
        if path == '/api/quotes':
            isins = body.get('isins') if isinstance(body, dict) else None
            if not isinstance(isins, list):
                return self.send_json(400, {'error': 'isins fehlt'})
            return self.send_json(200, {'quotes': quotes.quotes(isins)})
        if path == '/api/fints/start':
            if not fints_session.available():
                return self.send_json(503, {'error': 'Die FinTS-Bibliothek ist im Container nicht installiert.'})
            return self.fints_start(body if isinstance(body, dict) else {})
        if path.startswith('/api/fints/') and path.endswith('/answer'):
            sid = path.split('/')[3]
            s = fints_session.get(sid)
            if not s:
                return self.send_json(404, {'error': 'Abruf nicht gefunden oder abgelaufen.'})
            s.answer(body)
            return self.send_json(200, s.public())
        if path.startswith('/api/fints/') and path.endswith('/cancel'):
            s = fints_session.get(path.split('/')[3])
            if s:
                s.cancel()
            return self.send_json(200, {'ok': True})
        return self.send_json(404, {'error': 'Nicht gefunden'})

    def set_access(self, body):
        # Nur aus dem Heimnetz änderbar, sonst könnte man sich von außen selbst freischalten
        if self.scope:
            return self.send_json(403, {'error': 'Die Zugriffsregeln ändert nur, wer mit dem Kontor-Hauptpasswort angemeldet ist.'})
        if not self.home():
            return self.send_json(403, {'error': 'Die Zugriffsregeln lassen sich nur aus dem Heimnetz ändern.'})
        mode, nets = body.get('remote'), body.get('nets')
        if mode not in ACCESS_MODES:
            return self.send_json(400, {'error': 'Unbekannte Einstellung.'})
        if not isinstance(nets, list) or not [n for n in nets if str(n).strip()]:
            return self.send_json(400, {'error': 'Mindestens ein Heimnetz angeben, z. B. 192.168.0.0/24.'})
        nets = [n for n in nets if str(n).strip()]
        bad = [str(n) for n in nets if not _net(n)]
        if bad:
            return self.send_json(400, {'error': 'Kein gültiges Netz: ' + ', '.join(bad)})
        new = [str(_net(n)) for n in nets]
        ip = self.client_address[0]
        if not is_home(ip, new):
            return self.send_json(400, {'error': f'Deine Adresse {ip} läge danach außerhalb des Heimnetzes. Bitte das eigene Netz mit eintragen.'})
        try:
            with LOCK:
                save_access(mode, new)
        except OSError as e:
            log(f'access.json nicht beschreibbar: {e}')
            return self.send_json(500, {'error': 'Die Zugriffsregeln ließen sich nicht speichern, es bleibt beim bisherigen Stand. '
                                                 'Ist der Datenordner voll oder schreibgeschützt, oder ist access.json ein Ordner?'})
        log(f'Zugriff von außen: {ACCESS_MODES[mode]}, Heimnetz {", ".join(new)}')
        return self.send_json(200, {'ok': True, 'remote': mode, 'nets': new})

    # --- MCP ---
    def mcp_error(self, code, mid, text, headers=None):
        return self.send_json(code, {'jsonrpc': '2.0', 'id': mid, 'error': {'code': -32001, 'message': text}}, headers)

    def proxied(self):
        """Kam die Anfrage über einen Reverse Proxy? Dann ist die Absenderadresse die des Proxys (oft im Heimnetz, etwa
        172.19.0.x im Docker-Netz), auch wenn die Anfrage aus dem Internet stammt. Erkennbar an den Weiterleitungs-Headern
        oder an einem eigenen Domainnamen aus ALLOWED_HOSTS."""
        if any(self.headers.get(h) for h in ('X-Forwarded-For', 'X-Real-IP', 'Forwarded', 'X-Forwarded-Host', 'X-Forwarded-Proto')):
            return True
        return explicitly_allowed(_hostname(self.headers.get('Host', '')))

    def mcp_home(self):
        """MCP nur direkt aus dem Heimnetz, nie über einen Proxy"""
        return self.home() and not self.proxied()

    def mcp_post(self):
        """MCP für Claude & Co.: nur aus dem Heimnetz, nur lesen, eigener Schlüssel je Profil (mcp.py).
        Die Kontor-Anmeldung gilt hier nicht: Der Schlüssel öffnet genau ein Profil und kann nichts ändern."""
        if not self.host_ok():
            return
        if not self.mcp_home():   # auch nicht mit Schlüssel: Finanzdaten bleiben im Heimnetz
            return self.mcp_error(403, None, 'Die MCP-Schnittstelle von Kontor ist nur direkt aus dem Heimnetz erreichbar, '
                                             'nicht über einen Reverse Proxy.' if self.home() else
                                             'Die MCP-Schnittstelle von Kontor ist nur aus dem Heimnetz erreichbar.')
        if AUTH['broken']:
            return self.mcp_error(503, None, 'Kontor ist gesperrt, weil sich auth.json nicht lesen lässt. Das Log nennt den Grund.')
        origin = self.headers.get('Origin')   # Browser: nur Kontor selbst, keine fremde Webseite im Heimnetz
        if origin and (origin == 'null' or urlparse(origin).netloc.lower() != (self.headers.get('Host') or '').strip().lower()):
            return self.mcp_error(403, None, 'Anfrage von einer fremden Webseite abgelehnt.')
        h = self.headers.get('Authorization', '')
        pid = mcp.profile_of(h[7:].strip()) if h[:7].lower() == 'bearer ' else None
        if not pid or pid not in PROFILES:
            return self.mcp_error(401, None, 'Schlüssel fehlt oder ist ungültig. Einen Schlüssel erzeugst du in Kontor unter '
                                             'Einstellungen → Claude & KI (MCP).')
        if (self.headers.get('Content-Type') or '').split(';')[0].strip().lower() != 'application/json':
            return self.mcp_error(415, None, 'Bitte als application/json senden.')
        try:
            n = self.body_length()
            if n > 1024 * 1024:
                raise ValueError('Anfrage zu groß')
            msg = json.loads(self.read_body(n).decode('utf-8'))
        except (ValueError, UnicodeDecodeError) as e:
            return self.send_json(400, {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32700, 'message': f'Ungültiges JSON: {e}'}})

        def load_db():
            try:
                with LOCK:
                    return read_store(pid).get('data') or {}
            except StoreBroken as e:
                raise mcp.ToolError(str(e))
        name = PROFILES[pid]['name']
        if isinstance(msg, list):
            out = [r for r in (mcp.handle(m, load_db, name, VERSION) for m in msg) if r is not None]
        else:
            out = mcp.handle(msg, load_db, name, VERSION)
        if out is None or out == []:   # nur Benachrichtigungen
            self.send_response(202)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        return self.send_json(200, out)

    def mcp_manage(self, body):
        """Schlüssel für das geöffnete Profil erzeugen oder entfernen"""
        act = body.get('action')
        if act == 'create':
            if not self.mcp_home():
                return self.send_json(403, {'error': 'Einen Schlüssel für Claude & KI gibt es nur direkt im Heimnetz, nicht über einen Reverse Proxy.'})
            token = mcp.create(self.pid)
            log(f'MCP-Schlüssel für Profil „{PROFILES[self.pid]["name"]}“ erzeugt')
            return self.send_json(200, dict(mcp.status(self.pid), token=token))
        if act == 'delete':
            mcp.delete(self.pid)
            log(f'MCP-Schlüssel für Profil „{PROFILES[self.pid]["name"]}“ entfernt')
            return self.send_json(200, mcp.status(self.pid))
        return self.send_json(400, {'error': 'Unbekannte Aktion.'})

    def fints_start(self, body):
        """Abruf starten. PIN aus der Eingabe oder aus dem Tresor; auf Wunsch nach erfolgreicher Anmeldung
        verschlüsselt speichern. Lehnt die Bank eine gespeicherte PIN ab, wird sie gelöscht (sonst droht die Sperre)."""
        body = dict(body)
        remember, use_saved = bool(body.pop('remember', False)), bool(body.pop('useSaved', False))
        ident = tuple(str(body.get(k) or '').strip() for k in ('blz', 'login', 'customer'))
        folder, slot, pw, scope = pdir(self.pid), self.slot(), self.pw, self.scope
        pin = None
        if use_saved and not body.get('pin'):
            pin = vault.load(folder, slot, pw, *ident) if pw and vault.available() else None
            if pin is None:
                return self.send_json(400, {'error': 'Keine gespeicherte PIN gefunden. Bitte die PIN eingeben.', 'noSaved': True})
        if remember and body.get('pin'):
            if not pw:
                return self.send_json(400, {'error': 'Die PIN lässt sich nur speichern, wenn für Kontor ein Passwort eingerichtet ist: '
                                                     'Daraus wird der Schlüssel abgeleitet. Einstellungen → Sicherheit.'})
            if not vault.available():
                return self.send_json(400, {'error': 'Im Container fehlt die Bibliothek „cryptography“ zum Verschlüsseln.'})

        def valid():   # gilt das Passwort der Anmeldung am Ende des Abrufs noch?
            return password_ok(pw, PROFILES.get(scope, {}).get('hash', '') if scope else None)
        on_ok = (lambda p: vault.store(folder, slot, pw, *ident, p, valid)) if remember and body.get('pin') else None

        def on_fail(message, codes):
            if use_saved and (codes & {'9930', '9931', '9941', '9942'} or 'PIN' in message or 'Anmeldung abgelehnt' in message):
                vault.delete(folder, slot, *ident)
                return 'Die gespeicherte PIN wurde gelöscht. Bitte die PIN neu eingeben.'
            return ''
        try:
            s = fints_session.start(body, os.path.join(folder, 'fints'), pin=pin, on_ok=on_ok, on_fail=on_fail)
        except ValueError as e:
            return self.send_json(400, {'error': str(e)})
        return self.send_json(200, s.public())

    # --- Profile ---
    def profiles_info(self):
        lst = [{'id': p['id'], 'name': p['name'], 'color': p['color'], 'password': bool(p['hash'])}
               for p in PROFILES.values() if not self.scope or p['id'] == self.scope]
        return {'current': self.pid, 'scoped': bool(self.scope), 'profiles': lst,
                'drop': drop_dir(self.pid), 'auth': bool(AUTH['hash'])}

    def manage_profiles(self, body):
        if self.scope:
            return self.send_json(403, {'error': 'Profile verwaltet nur, wer mit dem Kontor-Hauptpasswort angemeldet ist.'})
        act, pid = body.get('action'), str(body.get('id') or '')
        name = str(body.get('name') or '').strip()[:40]
        with LOCK:
            if act == 'create':
                if not name:
                    return self.send_json(400, {'error': 'Bitte einen Namen eingeben.'})
                if any(p['name'].casefold() == name.casefold() for p in PROFILES.values()):
                    return self.send_json(400, {'error': f'Ein Profil „{name}“ gibt es schon.'})
                pid = new_profile_id(name)
                PROFILES[pid] = {'id': pid, 'name': name, 'color': _color(body.get('color'), COLORS[len(PROFILES) % len(COLORS)]), 'hash': ''}
                os.makedirs(pdir(pid), exist_ok=True)
                save_profiles()
                log(f'Profil „{name}“ angelegt ({pid})')
                return self.send_json(200, dict(self.profiles_info(), id=pid))
            p = PROFILES.get(pid)
            if not p:
                return self.send_json(404, {'error': 'Profil nicht gefunden.'})
            if act == 'update':
                if name and any(q['name'].casefold() == name.casefold() and q['id'] != pid for q in PROFILES.values()):
                    return self.send_json(400, {'error': f'Ein Profil „{name}“ gibt es schon.'})
                p['name'] = name or p['name']
                p['color'] = _color(body.get('color'), p['color'])
                save_profiles()
                return self.send_json(200, self.profiles_info())
            if act == 'password':
                if pid == MAIN:
                    return self.send_json(400, {'error': 'Das Hauptpasswort änderst du unter Sicherheit.'})
                new = str(body.get('password') or '')
                if new and not AUTH['hash']:
                    return self.send_json(400, {'error': 'Richte zuerst das Kontor-Passwort ein. Ohne es könnte ohnehin jeder alle Profile öffnen.'})
                if new and len(new) < 8:
                    return self.send_json(400, {'error': 'Das Passwort braucht mindestens 8 Zeichen.'})
                if new and password_ok(new):
                    return self.send_json(400, {'error': 'Bitte ein anderes Passwort als das Kontor-Hauptpasswort wählen.'})
                p['hash'] = make_hash(new) if new else ''
                _AUTH_OK.clear()
                vault.drop_slot(pdir(pid), 'profile')      # mit dem alten Profilpasswort gespeicherte PINs sind nicht mehr lesbar
                save_profiles()
                log(f'Passwort für Profil „{p["name"]}“ {"gesetzt" if new else "entfernt"}')
                return self.send_json(200, self.profiles_info())
            if act == 'delete':
                if pid == MAIN:
                    return self.send_json(400, {'error': 'Das Hauptprofil lässt sich nicht löschen.'})
                src = pdir(pid)
                if os.path.exists(src):
                    trash = os.path.join(DATA_DIR, 'papierkorb')
                    os.makedirs(trash, exist_ok=True)
                    shutil.move(src, os.path.join(trash, f'profil-{pid}-{datetime.now():%Y%m%d-%H%M%S}'))
                PROFILES.pop(pid)
                RETIRED.add(pid)
                mcp.delete(pid)
                save_profiles()
                log(f'Profil „{p["name"]}“ gelöscht, Daten im Papierkorb')
                return self.send_json(200, self.profiles_info())
        return self.send_json(400, {'error': 'Unbekannte Aktion.'})

    def set_password(self, body):
        old, new = str(body.get('old') or ''), str(body.get('new') or '')
        if self.scope:
            # Anmeldung mit Profilpasswort: nur das eigene Profilpasswort ändern
            p = PROFILES[self.scope]
            if not password_ok(old, p['hash']):
                return self.send_json(403, {'error': 'Das bisherige Passwort stimmt nicht.'})
            if len(new) < 8:
                return self.send_json(400, {'error': 'Das neue Passwort braucht mindestens 8 Zeichen.'})
            if password_ok(new):   # Hauptpasswort: öffnete alle Profile. Den Grund nicht nennen, sonst kennt er es
                return self.send_json(400, {'error': 'Dieses Passwort lässt sich nicht verwenden. Bitte ein anderes wählen.'})
            with LOCK:
                p['hash'] = make_hash(new)
                _AUTH_OK.clear()
                save_profiles()
            vault.rekey(pdir(self.scope), 'profile', old, new)
            log(f'Passwort für Profil „{p["name"]}“ geändert')
            return self.send_json(200, {'ok': True, 'auth': True})
        if AUTH['hash'] and not password_ok(old):
            return self.send_json(403, {'error': 'Das bisherige Passwort stimmt nicht.'})
        if new and len(new) < 8:
            return self.send_json(400, {'error': 'Das neue Passwort braucht mindestens 8 Zeichen.'})
        if not new and not self.home():
            return self.send_json(403, {'error': 'Die Anmeldung lässt sich nur aus dem Heimnetz abschalten.'})
        if new and any(password_ok(new, p['hash']) for p in list(PROFILES.values())):   # dessen Anmeldung öffnete sonst alle Profile. Den Grund nicht nennen
            return self.send_json(400, {'error': 'Bitte ein anderes Passwort wählen.'})
        try:
            set_password_hash(make_hash(new) if new else '')
        except OSError as e:
            log(f'auth.json nicht beschreibbar: {e}')
            return self.send_json(500, {'error': 'Das Passwort ließ sich nicht speichern, es bleibt beim bisherigen Stand. '
                                                 'Ist der Datenordner voll oder schreibgeschützt?'})
        for pid in list(PROFILES):
            try:
                vault.rekey(pdir(pid), 'main', old, new)
            except OSError as e:   # die Tresore der übrigen Profile trotzdem umschlüsseln
                log(f'PIN-Tresor von Profil {pid} nicht umgeschlüsselt: {e.strerror}')
        log('Passwort geändert' if new else 'Anmeldung abgeschaltet')
        return self.send_json(200, {'ok': True, 'auth': bool(new)})

    def serve_static(self, path):
        rel = unquote(path).lstrip('/') or 'index.html'
        if rel.endswith('/'):
            rel += 'index.html'
        full = os.path.abspath(os.path.join(APP_DIR, rel))
        if not (full == APP_DIR or full.startswith(APP_DIR + os.sep)) or not os.path.isfile(full):
            self.send_response(404)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        with open(full, 'rb') as f:
            body = f.read()
        ctype = mimetypes.guess_type(full)[0] or 'application/octet-stream'
        if ctype.startswith('text/') or ctype in ('application/javascript', 'application/json'):
            ctype += '; charset=utf-8'
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-cache')
        self.end_headers()
        self.wfile.write(body)


def main():
    if sys.argv[1:2] == ['hash']:
        import getpass
        pw = getpass.getpass('Passwort: ')
        if pw != getpass.getpass('Noch einmal: '):
            sys.exit('Die Eingaben stimmen nicht überein.')
        print(make_hash(pw))
        return
    os.makedirs(DATA_DIR, exist_ok=True)
    load_auth()
    if AUTH['hash'] and check_hash('bitte-aendern', AUTH['hash']):
        log('WARNUNG: Es gilt noch das Passwort „bitte-aendern“ aus der früheren docker-compose.yml, das jeder nachlesen kann. '
            'Bitte in Kontor unter Einstellungen → Sicherheit ändern.')
    load_access()
    load_profiles()
    mcp.init(DATA_DIR)
    if not os.path.exists(data_file(MAIN)) and os.path.exists(OLD_DATA_FILE):
        os.replace(OLD_DATA_FILE, data_file(MAIN))
        log('Datendatei finanzmanager.json in kontor.json umbenannt')
    backup_on_version_change()
    if not os.path.isfile(os.path.join(APP_DIR, 'index.html')):
        log(f'index.html nicht gefunden in {APP_DIR}')
        sys.exit(1)
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    srv.daemon_threads = True
    log(f'Kontor {VERSION} auf Port {PORT}, Daten in {DATA_DIR}, '
        f'Anmeldung {"GESPERRT (auth.json nicht lesbar)" if AUTH["broken"] else "an" if AUTH["hash"] else "AUS"}, von außen {ACCESS_MODES[ACCESS["remote"]]}{" (aus dem Internet gesperrt)" if not AUTH["hash"] and ACCESS["remote"] != "off" else ""}, FinTS {"bereit" if fints_session.available() else "nicht installiert"}'
        f'{"" if fints_session.PRODUCT_ID else " (ohne Produkt-ID)"}')
    drop.setup(DATA_DIR)
    log(f'Eingangsordner {drop.DROP_DIR} {"bereit" if drop.available() else "FEHLT oder nicht beschreibbar"}')
    if len(PROFILES) > 1:
        log('Profile: ' + ', '.join(f'{p["name"]} ({p["id"]})' for p in PROFILES.values()))
    keys = [p['name'] for p in PROFILES.values() if mcp.status(p['id'])['active']]
    if keys:
        log(f'MCP-Schnittstelle (nur Heimnetz, nur lesen) für: {", ".join(keys)}')
    if not vault.available():
        log('Hinweis: Bibliothek cryptography fehlt, PINs lassen sich nicht speichern')
    threading.Thread(target=fints_session.janitor, daemon=True).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
