"""Tresor für FinTS-PINs: verschlüsselt gespeichert, nie im Klartext.

Je Profil eine Datei tresor.json im Datenordner des Profils. Darin je Anmeldung ein eigenes Fach:
  main     für das Kontor-Hauptpasswort
  profile  für das Passwort des Profils (wenn sich jemand nur für dieses Profil anmeldet)

Der Schlüssel eines Fachs wird bei Bedarf aus dem Passwort abgeleitet (PBKDF2-SHA256, 600.000 Runden) und
nie gespeichert. Auf dem Server liegt also nichts, womit sich die PINs ohne das Passwort lesen ließen; auch
eine Sicherung des Datenordners enthält sie nur verschlüsselt. Verschlüsselt wird mit AES-256-GCM, die
Zugangsdaten (BLZ, Anmeldename) sind als zusätzliche Daten an den Geheimtext gebunden.

Ändert sich das Passwort, wird das Fach umgeschlüsselt. Ist das alte Passwort nicht bekannt (vergessen,
auth.json gelöscht), lässt sich das Fach nicht mehr öffnen und wird beim nächsten Speichern ersetzt.
"""
import hashlib
import json
import os
import threading
from datetime import datetime

ROUNDS = 600_000
FILE = 'tresor.json'
CHECK = b'kontor-tresor'
LOCK = threading.Lock()


def available():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
        return True
    except Exception:
        return False


def item_key(blz, login, customer=''):
    return hashlib.sha256(f'{blz}|{login}|{customer}'.encode('utf-8')).hexdigest()[:24]


def _path(folder):
    return os.path.join(folder, FILE)


def _read(folder):
    p = _path(folder)
    try:
        with open(p, encoding='utf-8') as f:
            d = json.load(f)
        # Nur kaputte Fächer und Einträge auslassen, die übrigen PINs bleiben lesbar
        d['slots'] = {n: dict(s, items={k: i for k, i in s.get('items', {}).items() if isinstance(i, dict)})
                      for n, s in d['slots'].items() if isinstance(s, dict) and isinstance(s.get('items', {}), dict)}
        return d
    except FileNotFoundError:
        return {'v': 1, 'slots': {}}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):   # kein JSON oder anders aufgebaut
        pass
    # Beschädigt: beiseitelegen und leer weitermachen, sonst scheitern PIN-Liste, Abruf und Passwortwechsel
    aside = f'{p}.defekt-{datetime.now():%Y%m%d-%H%M%S}'
    try:
        os.replace(p, aside)
        print(f'PIN-Tresor {p} nicht lesbar, abgelegt als {os.path.basename(aside)}. Gespeicherte PINs bitte neu eingeben.', flush=True)
    except OSError as e:
        print(f'PIN-Tresor {p} nicht lesbar und nicht umzubenennen: {e.strerror}', flush=True)
    return {'v': 1, 'slots': {}}


def _write(folder, d):
    os.makedirs(folder, exist_ok=True)
    p = _path(folder)
    if not any(s.get('items') for s in d['slots'].values()):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
        return
    tmp = p + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(d, f, indent=1)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)


def _key(pw, salt):
    return hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), salt, ROUNDS, 32)


def _aes(key):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key)


def _seal(key, data, aad):
    n = os.urandom(12)
    return {'n': n.hex(), 'c': _aes(key).encrypt(n, data, aad).hex()}


def _open_box(key, box, aad):
    return _aes(key).decrypt(bytes.fromhex(box['n']), bytes.fromhex(box['c']), aad)


def _unlock(slot, pw):
    """Schlüssel des Fachs, oder None, wenn das Passwort nicht passt"""
    if not slot or not pw:
        return None
    try:
        key = _key(pw, bytes.fromhex(slot['salt']))
        if _open_box(key, slot['check'], b'check') == CHECK:
            return key
    except Exception:
        pass
    return None


def _new_slot(pw):
    salt = os.urandom(16)
    key = _key(pw, salt)
    return {'salt': salt.hex(), 'rounds': ROUNDS, 'check': _seal(key, CHECK, b'check'), 'items': {}}, key


def _aad(k, item):
    return f"{k}|{item.get('blz', '')}|{item.get('login', '')}|{item.get('customer', '')}".encode('utf-8')


def listing(folder, slot, pw):
    """Gespeicherte Zugänge dieses Fachs (ohne PINs). Lässt sich das Fach nicht öffnen: leer."""
    with LOCK:
        s = _read(folder)['slots'].get(slot)
    if not s or not s.get('items') or _unlock(s, pw) is None:
        return []
    return [{'blz': i.get('blz', ''), 'login': i.get('login', ''), 'customer': i.get('customer', ''), 'saved': i.get('saved', '')}
            for i in s['items'].values()]


def store(folder, slot, pw, blz, login, customer, pin, valid=lambda: True):
    """valid: Gilt pw noch? Wurde das Passwort während des Abrufs geändert, ist das Fach schon umgeschlüsselt und würde sonst ersetzt."""
    if not pw:
        raise ValueError('Ohne Kontor-Passwort kann die PIN nicht verschlüsselt werden.')
    k = item_key(blz, login, customer)
    with LOCK:
        if not valid():
            raise ValueError('Das Kontor-Passwort wurde inzwischen geändert.')
        d = _read(folder)
        s = d['slots'].get(slot)
        key = _unlock(s, pw)
        if key is None:          # neu, oder mit einem nicht mehr bekannten Passwort angelegt: ersetzen
            s, key = _new_slot(pw)
            d['slots'][slot] = s
        item = {'blz': blz, 'login': login, 'customer': customer, 'saved': datetime.now().isoformat(timespec='seconds')}
        item['pin'] = _seal(key, pin.encode('utf-8'), _aad(k, item))
        s['items'][k] = item
        _write(folder, d)


def load(folder, slot, pw, blz, login, customer):
    k = item_key(blz, login, customer)
    with LOCK:
        s = _read(folder)['slots'].get(slot)
    item = (s or {}).get('items', {}).get(k)
    if not item:
        return None
    key = _unlock(s, pw)
    if key is None:
        return None
    try:
        return _open_box(key, item['pin'], _aad(k, item)).decode('utf-8')
    except Exception:
        return None


def delete(folder, slot, blz, login, customer):
    k = item_key(blz, login, customer)
    with LOCK:
        d = _read(folder)
        s = d['slots'].get(slot)
        if s and s.get('items', {}).pop(k, None) is not None:
            _write(folder, d)
            return True
    return False


def rekey(folder, slot, old, new):
    """Fach nach einer Passwortänderung umschlüsseln. Ohne neues Passwort (Anmeldung abgeschaltet) oder wenn das
    alte nicht passt, wird das Fach geleert: lieber die PIN neu eingeben als sie unverschlüsselt liegen lassen."""
    with LOCK:
        d = _read(folder)
        s = d['slots'].get(slot)
        if not s:
            return
        key = _unlock(s, old)
        if key is None or not new:
            d['slots'].pop(slot, None)
            _write(folder, d)
            return
        ns, nkey = _new_slot(new)
        for k, item in s.get('items', {}).items():
            try:
                pin = _open_box(key, item['pin'], _aad(k, item))
            except Exception:
                continue
            it = {x: item[x] for x in ('blz', 'login', 'customer', 'saved') if x in item}
            it['pin'] = _seal(nkey, pin, _aad(k, it))
            ns['items'][k] = it
        d['slots'][slot] = ns
        _write(folder, d)


def drop_slot(folder, slot):
    with LOCK:
        d = _read(folder)
        if d['slots'].pop(slot, None) is not None:
            _write(folder, d)
