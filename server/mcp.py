"""MCP-Schnittstelle: Claude und andere KI-Assistenten lesen die Daten eines Profils.

Nur lesen, nur aus dem Heimnetz (prüft app.py), Anmeldung mit einem eigenen Schlüssel je Profil
(Authorization: Bearer <Schlüssel>). Die Schlüssel liegen als SHA-256 in DATA_DIR/mcp.json, der Schlüssel selbst
wird nur einmal beim Erzeugen angezeigt.

Protokoll: Model Context Protocol, Transport „Streamable HTTP“ ohne Sitzungen und ohne Server-Sent Events.
Jede Anfrage ist ein JSON-RPC-Aufruf per POST an /mcp, die Antwort kommt als JSON.

Die Werte rechnet der Server selbst aus kontor.json. Was die App aufwendiger rechnet (Kurswerte im Depot,
Tilgungspläne, Zinsanteil von Kreditraten), steht hier nicht oder vereinfacht, die Beschreibung der Werkzeuge sagt es.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from datetime import date, datetime

PROTOCOLS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']
_FILE = {'path': ''}
_LOCK = threading.Lock()

ACCT_TYPES = {'Bank': 'Girokonto', 'CCard': 'Kreditkarte', 'Cash': 'Bargeld', 'Oth T': 'Tagesgeld', 'Save': 'Sparkonto',
              'Pens': 'Rentenkonto', 'Oth A': 'Vermögen', 'Oth L': 'Verbindlichkeit', 'Oth D': 'Sonstiges', 'Port': 'Depot',
              'Invst': 'Depot'}
SAVE_TYPES = {'Port', 'Invst', 'Oth T', 'Save', 'Pens', 'Oth A'}
XFER_ONLY = re.compile(r'umbuch|übertrag|uebertrag|transfer', re.I)
SAVE_CAT = 'Sparen'
INTERVALS = {'weekly': ('wöchentlich', 52 / 12), 'monthly': ('monatlich', 1), 'bimonthly': ('alle 2 Monate', 1 / 2),
             'quarterly': ('vierteljährlich', 1 / 3), 'halfyear': ('halbjährlich', 1 / 6), 'yearly': ('jährlich', 1 / 12)}


# ---------- Schlüssel ----------

def init(data_dir):
    _FILE['path'] = os.path.join(data_dir, 'mcp.json')


def _load():
    try:
        with open(_FILE['path'], encoding='utf-8') as f:
            j = json.load(f)
        t = j.get('tokens')
        return t if isinstance(t, dict) else {}
    except FileNotFoundError:
        return {}
    except Exception:
        return {}   # unlesbar: kein Schlüssel gilt, die App bietet einen neuen an


def _save(tokens):
    tmp = _FILE['path'] + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'tokens': tokens}, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, _FILE['path'])


def _digest(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def status(pid):
    e = _load().get(pid)
    return {'active': bool(e), 'created': e.get('created', '') if isinstance(e, dict) else ''}


def create(pid):
    """Neuer Schlüssel für das Profil, ein alter gilt danach nicht mehr"""
    token = 'kontor_' + secrets.token_urlsafe(32)
    with _LOCK:
        t = _load()
        t[pid] = {'hash': _digest(token), 'created': datetime.now().isoformat(timespec='seconds')}
        _save(t)
    return token


def delete(pid):
    with _LOCK:
        t = _load()
        if t.pop(pid, None) is not None:
            _save(t)


def profile_of(token):
    """Profil zum Schlüssel oder None"""
    if not token:
        return None
    d = _digest(token)
    for pid, e in _load().items():
        if isinstance(e, dict) and hmac.compare_digest(str(e.get('hash', '')), d):
            return pid
    return None


# ---------- Hilfen ----------

class ToolError(Exception):
    """Fehler, den das Modell lesen und korrigieren kann (falsche Angabe), kein Protokollfehler"""


def _today():
    return date.today().isoformat()


def _eur(c):
    return round((c or 0) / 100, 2)


def _day(s, end=False, name='Datum'):
    """JJJJ-MM-TT, JJJJ-MM oder JJJJ. end: letzter Tag des Monats oder Jahres"""
    s = str(s or '').strip()
    if not s:
        return None
    m = re.fullmatch(r'(\d{4})(?:-(\d{2}))?(?:-(\d{2}))?', s)
    try:
        if not m or (m.group(3) and not m.group(2)):
            raise ValueError
        y, mo, d = int(m.group(1)), m.group(2), m.group(3)
        if d:
            return date(y, int(mo), int(d)).isoformat()
        if mo:
            mo = int(mo)
            if not end:
                return date(y, mo, 1).isoformat()
            nxt = date(y + (mo == 12), mo % 12 + 1, 1)
            return date.fromordinal(nxt.toordinal() - 1).isoformat()
        return f'{y}-12-31' if end else f'{y}-01-01'
    except ValueError:
        raise ToolError(f'{name} „{s}“ ist kein gültiges Datum. Bitte JJJJ-MM-TT, JJJJ-MM oder JJJJ angeben.')


def _cents(v, name):
    if v is None or v == '':
        return None
    try:
        return round(float(v) * 100)
    except (TypeError, ValueError):
        raise ToolError(f'{name} muss eine Zahl in Euro sein, z. B. 12.5.')


def _in_cat(cat, want):
    """Kategorie gleich want oder eine Unterkategorie davon (Trenner „:“), ohne Groß-/Kleinschreibung"""
    c, w = (cat or '').casefold(), want.casefold()
    return c == w or c.startswith(w + ':')


class Ctx:
    def __init__(self, db):
        db = db if isinstance(db, dict) else {}
        self.accounts = db.get('accounts') if isinstance(db.get('accounts'), dict) else {}
        self.tx = [t for t in db.get('tx') or [] if isinstance(t, dict) and isinstance(t.get('date'), str)]
        self.categories = db.get('categories') if isinstance(db.get('categories'), dict) else {}
        self.contracts = [c for c in db.get('contracts') or [] if isinstance(c, dict)]
        self.loans = [x for x in db.get('loans') or [] if isinstance(x, dict)]
        self.institutes = db.get('institutes') if isinstance(db.get('institutes'), dict) else {}
        self.loan_accts = {x.get('acct') for x in self.loans if x.get('acct')}

    def acct(self, name):
        if not name:
            return None
        if name in self.accounts:
            return name
        hit = [n for n in self.accounts if n.casefold() == str(name).casefold()]
        if hit:
            return hit[0]
        raise ToolError(f'Das Konto „{name}“ gibt es nicht. Vorhanden: {", ".join(sorted(self.accounts)) or "keine"}.')

    def balance(self, name, upto):
        a = self.accounts.get(name) or {}
        return (a.get('opening') or 0) + sum(t.get('amount') or 0 for t in self.tx if t.get('acct') == name and t['date'] <= upto)

    def is_loan(self, name):
        return name in self.loan_accts or (self.accounts.get(name) or {}).get('type') == 'Oth L'

    def is_save(self, name):
        a = self.accounts.get(name)
        return bool(a) and a.get('type') in SAVE_TYPES and name not in self.loan_accts

    def is_spend(self, name):
        return name in self.accounts and not self.is_save(name) and not self.is_loan(name)

    def active(self, name):
        a = self.accounts.get(name)
        return bool(a) and not a.get('inactive')

    def parts(self, t):
        """Teile einer Buchung nach Art wie in der Übersicht der App (vereinfacht): in, out, gespart, getilgt.
        Umbuchungen zwischen eigenen Konten zählen nicht, außer vom Alltagskonto aufs Spar- oder Kreditkonto."""
        a, spend = t.get('acct'), self.is_spend(t.get('acct'))
        src = [{'transfer': s.get('transfer'), 'cat': s.get('category') or '', 'amount': s.get('amount') or 0}
               for s in t.get('splits') or [] if isinstance(s, dict)] if t.get('splits') else \
              [{'transfer': t.get('transfer'), 'cat': t.get('category') or '', 'amount': t.get('amount') or 0}]
        out = []
        for q in src:
            b = q['transfer']
            if b:
                if b == a or not spend:
                    continue
                if self.is_save(b):
                    out.append(('gespart', q['amount'], q['cat'] or SAVE_CAT))
                elif self.is_loan(b):
                    out.append(('getilgt', q['amount'], q['cat'] or b))
                continue
            if q['cat'] and XFER_ONLY.search(q['cat']):
                continue
            if spend and _in_cat(q['cat'], SAVE_CAT):
                out.append(('gespart', q['amount'], q['cat']))
                continue
            out.append(('einnahmen' if q['amount'] >= 0 else 'ausgaben', q['amount'], q['cat']))
        return out


def _tx_view(ctx, t):
    v = {'datum': t['date'], 'konto': t.get('acct'), 'betrag': _eur(t.get('amount')), 'empfaenger': t.get('payee') or '',
         'verwendungszweck': t.get('memo') or ''}
    if t.get('splits'):
        v['aufteilung'] = [{'kategorie': s.get('category') or '', 'betrag': _eur(s.get('amount')),
                            **({'umbuchung_auf': s['transfer']} if s.get('transfer') else {}),
                            **({'notiz': s['memo']} if s.get('memo') else {})} for s in t['splits'] if isinstance(s, dict)]
    elif t.get('transfer'):
        v['umbuchung_auf'] = t['transfer']
    else:
        v['kategorie'] = t.get('category') or ''
    if t.get('tags'):
        v['tags'] = t['tags']
    if t.get('number'):
        v['nummer'] = t['number']
    return v


def _cats_of(t):
    return [s.get('category') or '' for s in t.get('splits') or [] if isinstance(s, dict)] if t.get('splits') else [t.get('category') or '']


def _text(t):
    parts = [t.get('payee'), t.get('payeeOrig'), t.get('memo'), t.get('category'), t.get('number')]
    parts += [x for s in t.get('splits') or [] if isinstance(s, dict) for x in (s.get('category'), s.get('memo'))]
    return ' '.join(str(x) for x in parts if x).casefold()


def _filter(ctx, a):
    """Buchungen nach den gemeinsamen Angaben von buchungen_suchen und summen"""
    von, bis = _day(a.get('von'), name='von'), _day(a.get('bis'), True, 'bis')
    konto = ctx.acct(a.get('konto'))
    kat = str(a.get('kategorie') or '').strip()
    text = str(a.get('text') or '').strip().casefold()
    tag = str(a.get('tag') or '').strip().casefold()
    out = []
    for t in ctx.tx:
        if von and t['date'] < von or bis and t['date'] > bis:
            continue
        if konto and t.get('acct') != konto:
            continue
        if not konto and not a.get('inaktive_konten') and not ctx.active(t.get('acct')):
            continue
        if kat and not any(_in_cat(c, kat) for c in _cats_of(t)):
            continue
        if text and text not in _text(t):
            continue
        if tag and not any(str(g).casefold() == tag for g in t.get('tags') or []):
            continue
        out.append(t)
    return out


# ---------- Werkzeuge ----------

def t_konten(ctx, a):
    stichtag = _day(a.get('stichtag'), True, 'stichtag') or _today()
    rows = []
    for name, acc in sorted(ctx.accounts.items(), key=lambda x: (bool(x[1].get('inactive')), x[0].casefold())):
        if not isinstance(acc, dict) or (acc.get('inactive') and not a.get('inaktive_konten')):
            continue
        last = max((t['date'] for t in ctx.tx if t.get('acct') == name and t['date'] <= stichtag), default='')
        inst = ctx.institutes.get(acc.get('institute') or '') or {}
        r = {'name': name, 'art': ACCT_TYPES.get(acc.get('type'), acc.get('type') or ''), 'saldo': _eur(ctx.balance(name, stichtag)),
             'letzte_buchung': last}
        if inst.get('name'):
            r['institut'] = inst['name']
        if acc.get('inactive'):
            r['inaktiv'] = True
        b = acc.get('bank')
        if isinstance(b, dict) and b.get('amount') is not None:
            r['stand_laut_bank'] = {'betrag': _eur(b['amount']), 'datum': b.get('date', '')}
        if acc.get('type') in ('Port', 'Invst'):
            r['hinweis'] = 'Saldo der Buchungen, nicht der Kurswert der Wertpapiere'
        if name in ctx.loan_accts:
            r['hinweis'] = 'Kreditkonto, Details im Werkzeug kredite'
        rows.append(r)
    return {'stichtag': stichtag, 'konten': rows}


def t_kategorien(ctx, a):
    n = {}
    for t in ctx.tx:
        for c in _cats_of(t):
            if c:
                n[c] = n.get(c, 0) + 1
    names = set(ctx.categories) | set(n)
    return {'kategorien': [{'name': c, 'art': 'Einnahme' if (ctx.categories.get(c) or {}).get('income') else 'Ausgabe',
                            'buchungen': n.get(c, 0)} for c in sorted(names, key=str.casefold)],
            'hinweis': 'Unterkategorien sind mit „:“ abgetrennt, z. B. „Auto:Benzin“.'}


def t_buchungen(ctx, a):
    lst = _filter(ctx, a)
    lo, hi = _cents(a.get('betrag_min'), 'betrag_min'), _cents(a.get('betrag_max'), 'betrag_max')
    art = a.get('art') or 'alle'
    if art == 'einnahmen':
        lst = [t for t in lst if (t.get('amount') or 0) > 0]
    elif art == 'ausgaben':
        lst = [t for t in lst if (t.get('amount') or 0) < 0]
    if lo is not None:
        lst = [t for t in lst if abs(t.get('amount') or 0) >= abs(lo)]
    if hi is not None:
        lst = [t for t in lst if abs(t.get('amount') or 0) <= abs(hi)]
    lst.sort(key=lambda t: (t['date'], t.get('id') or 0), reverse=a.get('sortierung') != 'aelteste_zuerst')
    try:
        limit = max(1, min(500, int(a.get('limit') or 50)))
    except (TypeError, ValueError):
        raise ToolError('limit muss eine Zahl zwischen 1 und 500 sein.')
    return {'gefunden': len(lst), 'summe': _eur(sum(t.get('amount') or 0 for t in lst)), 'angezeigt': min(limit, len(lst)),
            'buchungen': [_tx_view(ctx, t) for t in lst[:limit]]}


def _group_key(how, t, cat):
    if how == 'kategorie':
        return cat or '(ohne Kategorie)'
    if how == 'oberkategorie':
        return (cat or '(ohne Kategorie)').split(':')[0]
    if how == 'monat':
        return t['date'][:7]
    if how == 'jahr':
        return t['date'][:4]
    if how == 'konto':
        return t.get('acct') or ''
    if how == 'empfaenger':
        return t.get('payee') or t.get('memo') or '(ohne Empfänger)'
    return 'gesamt'


def t_summen(ctx, a):
    how = a.get('gruppierung') or 'kategorie'
    kat = str(a.get('kategorie') or '').strip()
    groups = {}
    for t in _filter(ctx, dict(a, kategorie='')):
        for kind, amount, cat in ctx.parts(t):
            if kat and not _in_cat(cat, kat):
                continue
            g = groups.setdefault(_group_key(how, t, cat), {'einnahmen': 0, 'ausgaben': 0, 'gespart': 0, 'getilgt': 0, 'buchungen': set()})
            g[kind] += amount
            g['buchungen'].add(t.get('id'))
    art = a.get('art') or 'alle'
    rows = []
    for k, g in groups.items():
        r = {'gruppe': k, 'einnahmen': _eur(g['einnahmen']), 'ausgaben': _eur(-g['ausgaben']), 'gespart': _eur(-g['gespart']),
             'getilgt': _eur(-g['getilgt']), 'saldo': _eur(g['einnahmen'] + g['ausgaben']), 'buchungen': len(g['buchungen'])}
        if art == 'einnahmen' and not g['einnahmen'] or art == 'ausgaben' and not g['ausgaben']:
            continue
        rows.append(r)
    key = {'einnahmen': lambda r: -r['einnahmen'], 'ausgaben': lambda r: -r['ausgaben']}.get(art)
    rows.sort(key=key or ((lambda r: r['gruppe']) if how in ('monat', 'jahr') else (lambda r: -(r['einnahmen'] + r['ausgaben']))))
    tot = {k: round(sum(r[k] for r in rows), 2) for k in ('einnahmen', 'ausgaben', 'gespart', 'getilgt', 'saldo')}
    return {'zeitraum': {'von': _day(a.get('von'), name='von') or 'Anfang', 'bis': _day(a.get('bis'), True, 'bis') or 'Ende'},
            'gruppierung': how, 'gesamt': tot, 'gruppen': rows,
            'hinweis': 'Ausgaben, Gespart und Getilgt als positive Beträge. Umbuchungen zwischen eigenen Konten zählen nicht. '
                       'Kreditraten zählen voll als Getilgt, ihr Zinsanteil wird hier nicht geschätzt.'}


def t_vertraege(ctx, a):
    today, rows = _today(), []
    for c in ctx.contracts:
        ended = bool(c.get('expired')) or bool(c.get('endedAt')) and c['endedAt'] <= today
        if ended and not a.get('beendete'):
            continue
        iv, per_month = INTERVALS.get(c.get('interval'), (c.get('interval') or '', None))
        r = {'name': c.get('name') or '', 'betrag': _eur(c.get('amount')), 'intervall': iv, 'kategorie': c.get('category') or '',
             'konto': c.get('acct') or '', 'beginn': c.get('start') or '', 'status': 'beendet' if ended else 'läuft'}
        if per_month is not None:
            r['pro_monat'] = _eur((c.get('amount') or 0) * per_month)
        if c.get('termMonths'):
            r['laufzeit_monate'] = c['termMonths']
        if c.get('renewMonths'):
            r['verlaengerung_monate'] = c['renewMonths']
        if c.get('noticeValue'):
            one, many = {'weeks': ('Woche', 'Wochen'), 'days': ('Tag', 'Tage')}.get(c.get('noticeUnit'), ('Monat', 'Monate'))
            r['kuendigungsfrist'] = f"{c['noticeValue']} {one if c['noticeValue'] == 1 else many}"
        if c.get('endedAt'):
            r['gekuendigt_zum'] = c['endedAt']
        for k, n in (('number', 'vertragsnummer'), ('note', 'notiz'), ('contact', 'kontakt')):
            if c.get(k):
                r[n] = c[k]
        m = str(c.get('match') or '').casefold()
        if m:
            pays = sorted((t for t in ctx.tx if (t.get('amount') or 0) < 0 and not t.get('transfer') and (not c.get('acct') or t.get('acct') == c['acct'])
                           and m in ' '.join(str(t.get(k) or '') for k in ('payee', 'payeeOrig', 'memo')).casefold()), key=lambda t: t['date'])
            r['zahlungen_gefunden'] = len(pays)
            if pays:
                r['letzte_zahlung'] = {'datum': pays[-1]['date'], 'betrag': _eur(-pays[-1]['amount'])}
        rows.append(r)
    running = [r for r in rows if r['status'] == 'läuft' and 'pro_monat' in r]
    return {'vertraege': rows, 'laufende_kosten_pro_monat': round(sum(r['pro_monat'] for r in running), 2)}


def t_kredite(ctx, a):
    today, rows = _today(), []
    for x in ctx.loans:
        r = {'name': x.get('name') or '', 'richtung': 'mir geschuldet' if x.get('direction') == 'claim' else 'Schuld',
             'art': {'annuity': 'Annuitätendarlehen', 'private': 'privat'}.get(x.get('kind'), x.get('kind') or ''),
             'kreditgeber': x.get('lender') or '', 'betrag': _eur(x.get('principal')), 'zinssatz_prozent': x.get('rate') or 0,
             'rate': _eur(x.get('payment')), 'intervall': INTERVALS.get(x.get('interval'), (x.get('interval') or '',))[0],
             'beginn': x.get('start') or ''}
        if x.get('fixedUntil'):
            r['zinsbindung_bis'] = x['fixedUntil']
        if x.get('balance') is not None and x.get('balanceDate'):
            r['restschuld_laut_bank'] = {'betrag': _eur(x['balance']), 'datum': x['balanceDate']}
        if x.get('acct') and x['acct'] in ctx.accounts:
            r['kreditkonto'] = x['acct']
            r['saldo_kreditkonto'] = _eur(ctx.balance(x['acct'], today))
        if x.get('note'):
            r['notiz'] = x['note']
        rows.append(r)
    return {'kredite': rows, 'hinweis': 'Tilgungsplan und heutige Restschuld nach Plan rechnet nur die App (Kredite & Schulden).'}


_DATES = {'von': {'type': 'string', 'description': 'Ab diesem Tag (JJJJ-MM-TT, JJJJ-MM oder JJJJ)'},
          'bis': {'type': 'string', 'description': 'Bis einschließlich (JJJJ-MM-TT, JJJJ-MM oder JJJJ)'}}
_FILTERS = dict(_DATES,
                konto={'type': 'string', 'description': 'Nur dieses Konto (Name wie im Werkzeug konten)'},
                kategorie={'type': 'string', 'description': 'Nur diese Kategorie samt Unterkategorien, z. B. „Auto“ oder „Auto:Benzin“'},
                text={'type': 'string', 'description': 'Text in Empfänger, Verwendungszweck, Kategorie oder Nummer (ohne Groß-/Kleinschreibung)'},
                tag={'type': 'string', 'description': 'Nur Buchungen mit diesem Tag'},
                inaktive_konten={'type': 'boolean', 'description': 'Auch Konten, die als inaktiv markiert sind (Standard: nein)'})
_RO = {'readOnlyHint': True, 'openWorldHint': False}

TOOLS = [
    ('konten', t_konten, 'Konten mit Kontostand',
     'Alle Konten mit Art (Girokonto, Sparkonto, Depot, Kreditkarte …), Kontostand am Stichtag, letzter Buchung und dem letzten '
     'Stand laut Bank. Beträge in Euro.',
     {'stichtag': {'type': 'string', 'description': 'Kontostand an diesem Tag (Standard: heute)'},
      'inaktive_konten': {'type': 'boolean', 'description': 'Auch inaktive Konten zeigen (Standard: nein)'}}),
    ('kategorien', t_kategorien, 'Kategorien',
     'Alle Kategorien mit Art (Einnahme/Ausgabe) und Anzahl der Buchungen. Hilft, die genauen Namen für andere Werkzeuge zu finden.', {}),
    ('buchungen_suchen', t_buchungen, 'Buchungen suchen',
     'Einzelne Buchungen suchen, neueste zuerst. Liefert Anzahl und Summe aller Treffer und die ersten „limit“ Buchungen. '
     'Beträge in Euro, Ausgaben negativ. Für Summen über viele Buchungen besser das Werkzeug summen nehmen.',
     dict(_FILTERS,
          art={'type': 'string', 'enum': ['alle', 'einnahmen', 'ausgaben'], 'description': 'Nur Gutschriften oder nur Belastungen'},
          betrag_min={'type': 'number', 'description': 'Mindestbetrag in Euro, ohne Vorzeichen'},
          betrag_max={'type': 'number', 'description': 'Höchstbetrag in Euro, ohne Vorzeichen'},
          sortierung={'type': 'string', 'enum': ['neueste_zuerst', 'aelteste_zuerst']},
          limit={'type': 'integer', 'minimum': 1, 'maximum': 500, 'description': 'Höchstens so viele Buchungen zeigen (Standard 50)'})),
    ('summen', t_summen, 'Summen nach Kategorie, Monat …',
     'Einnahmen, Ausgaben, Gespartes und Getilgtes summiert, gruppiert nach Kategorie, Oberkategorie, Monat, Jahr, Konto oder '
     'Empfänger. Rechnet wie die Übersicht der App: Umbuchungen zwischen eigenen Konten zählen nicht, Überweisungen aufs '
     'Spar- oder Depotkonto zählen als Gespart. Antwort auf Fragen wie „Wofür habe ich 2026 am meisten ausgegeben?“.',
     dict(_FILTERS,
          gruppierung={'type': 'string', 'enum': ['kategorie', 'oberkategorie', 'monat', 'jahr', 'konto', 'empfaenger', 'gesamt'],
                       'description': 'Standard: kategorie'},
          art={'type': 'string', 'enum': ['alle', 'einnahmen', 'ausgaben'], 'description': 'Nur Gruppen mit Einnahmen bzw. Ausgaben, danach sortiert'})),
    ('vertraege', t_vertraege, 'Verträge und Abos',
     'Verträge und Abos mit Betrag, Intervall, Kosten pro Monat, Laufzeit, Kündigungsfrist und der letzten gefundenen Zahlung.',
     {'beendete': {'type': 'boolean', 'description': 'Auch gekündigte und abgelaufene Verträge (Standard: nein)'}}),
    ('kredite', t_kredite, 'Kredite und Schulden',
     'Kredite, Darlehen und privat verliehenes Geld mit Betrag, Zinssatz, Rate, Zinsbindung und Restschuld laut Bank.', {}),
]
_BY_NAME = {t[0]: t for t in TOOLS}


def tool_list():
    return [{'name': n, 'title': title, 'description': desc, 'annotations': dict(_RO, title=title),
             'inputSchema': {'type': 'object', 'properties': props, 'additionalProperties': False}}
            for n, _, title, desc, props in TOOLS]


# ---------- Protokoll ----------

def _err(mid, code, msg):
    return {'jsonrpc': '2.0', 'id': mid, 'error': {'code': code, 'message': msg}}


def handle(msg, load_db, profile_name, version):
    """Eine JSON-RPC-Nachricht beantworten. None bei Benachrichtigungen (keine Antwort)."""
    if not isinstance(msg, dict) or msg.get('jsonrpc') != '2.0' or not isinstance(msg.get('method'), str):
        return _err(msg.get('id') if isinstance(msg, dict) else None, -32600, 'Ungültige Anfrage')
    method, mid, params = msg['method'], msg.get('id'), msg.get('params') or {}
    if 'id' not in msg:
        return None   # notifications/initialized, notifications/cancelled …
    if not isinstance(params, dict):
        return _err(mid, -32602, 'params muss ein Objekt sein')
    if method == 'initialize':
        want = params.get('protocolVersion')
        return {'jsonrpc': '2.0', 'id': mid, 'result': {
            'protocolVersion': want if want in PROTOCOLS else PROTOCOLS[0],
            'capabilities': {'tools': {'listChanged': False}},
            'serverInfo': {'name': 'kontor', 'title': 'Kontor', 'version': version},
            'instructions': f'Finanzdaten aus Kontor, Profil „{profile_name}“. Nur lesen. Beträge in Euro, Datum JJJJ-MM-TT. '
                            'Für Fragen nach Ausgaben oder Einnahmen in einem Zeitraum das Werkzeug summen nutzen, für einzelne '
                            'Buchungen buchungen_suchen. Kategorienamen liefert kategorien, Kontonamen konten.'}}
    if method == 'ping':
        return {'jsonrpc': '2.0', 'id': mid, 'result': {}}
    if method == 'tools/list':
        return {'jsonrpc': '2.0', 'id': mid, 'result': {'tools': tool_list()}}
    if method == 'tools/call':
        tool = _BY_NAME.get(params.get('name'))
        if not tool:
            return _err(mid, -32602, f'Unbekanntes Werkzeug: {params.get("name")}')
        args = params.get('arguments') or {}
        if not isinstance(args, dict):
            return _err(mid, -32602, 'arguments muss ein Objekt sein')
        unknown = set(args) - set(tool[4])
        try:
            if unknown:
                raise ToolError(f'Unbekannte Angabe: {", ".join(sorted(unknown))}. Möglich: {", ".join(tool[4]) or "keine"}.')
            res = tool[1](Ctx(load_db()), args)
            return {'jsonrpc': '2.0', 'id': mid, 'result': {
                'content': [{'type': 'text', 'text': json.dumps(res, ensure_ascii=False, separators=(',', ':'))}]}}
        except ToolError as e:
            return {'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': str(e)}], 'isError': True}}
    if method in ('resources/list', 'prompts/list'):
        return {'jsonrpc': '2.0', 'id': mid, 'result': {method.split('/')[0]: []}}
    return _err(mid, -32601, f'Methode nicht unterstützt: {method}')
