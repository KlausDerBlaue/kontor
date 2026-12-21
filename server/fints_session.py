"""FinTS-Abruf in einem eigenen Thread, damit die App zwischendurch nach TAN oder Verfahren fragen kann.

Ablauf: start() legt eine Sitzung an und startet den Thread. Der Thread meldet über state, was er braucht:
  running   arbeitet (message sagt woran)
  choose    mehrere TAN-Verfahren, die App schickt {"mechanism": code}
  medium    mehrere TAN-Medien (z. B. Handys), die App schickt {"medium": index}
  tan       TAN nötig; bei decoupled (App-Freigabe) schickt die App {"confirm": true}, sonst {"tan": "123456"}
  done      fertig, result enthält Konten, Salden und Umsätze
  error     message enthält den Grund
Die PIN lebt nur im Thread und im python-fints-Client und wird nie geloggt. Speichern kann sie nur der Aufrufer
(on_ok, verschlüsselt im Tresor, siehe vault.py), und zwar erst, wenn die Anmeldung geklappt hat.
Gespeichert wird je Zugang nur der Client-Zustand (System-ID, gewähltes TAN-Verfahren), damit die Bank
das Gerät wiedererkennt und nicht bei jedem Abruf eine neue TAN verlangt.
"""
import base64
import hashlib
import logging
import os
import re
import sys
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta
from decimal import Decimal

PRODUCT_ID = os.environ.get('FINTS_PRODUCT_ID', '').strip()
WAIT_SECONDS = 300          # so lange wartet ein Abruf auf TAN oder Auswahl
KEEP_SECONDS = 15 * 60      # danach wird eine Sitzung aufgeräumt
BANK_SECONDS = 60           # so lange darf die Bank auf eine Anfrage schweigen

SESSIONS = {}
LOCK = threading.Lock()

# Antwortcodes der Bank (z. B. „9800 Dialog ungültig“) ins Container-Log schreiben und je Abruf sammeln,
# damit Fehlermeldungen den eigentlichen Grund nennen. Nur INFO und höher: dort stehen Codes und Texte der Bank,
# keine Nachrichteninhalte (die gibt python-fints erst auf DEBUG aus).
_BANK_MSGS = {}   # Thread-ID -> Liste der Meldungen


class _BankLog(logging.Handler):
    def emit(self, record):
        try:
            msg = record.getMessage()
        except Exception:
            return
        lst = _BANK_MSGS.get(record.thread)
        if lst is not None and 'response' in msg.lower():
            lst.append(re.sub(r'^\w+ response:\s*', '', msg).strip())


_flog = logging.getLogger('fints')
_flog.setLevel(logging.INFO)
_flog.propagate = False
_out = logging.StreamHandler(sys.stdout)
_out.setFormatter(logging.Formatter('%(asctime)s FinTS %(message)s', '%Y-%m-%d %H:%M:%S'))
_flog.addHandler(_out)
_flog.addHandler(_BankLog())


def available():
    try:
        import fints.client  # noqa: F401
        return True
    except Exception:
        return False


def get(sid):
    with LOCK:
        return SESSIONS.get(sid)


def janitor():
    while True:
        time.sleep(60)
        now = time.time()
        with LOCK:
            for sid in [k for k, s in SESSIONS.items() if now - s.updated > KEEP_SECONDS]:
                SESSIONS.pop(sid, None)


class Cancelled(Exception):
    pass


class Session:
    def __init__(self, mode):
        self.id = uuid.uuid4().hex
        self.mode = mode
        self.state = 'running'
        self.message = 'Verbinde mit der Bank …'
        self.ask = None          # Daten für choose / medium / tan
        self.result = None
        self.updated = time.time()
        self._event = threading.Event()
        self._reply = None
        self._cancel = False
        self.q = 0             # Nummer der aktuellen Frage; Antworten müssen sie mitschicken
        self.on_ok = None      # nach Erfolg aufrufen (z. B. PIN verschlüsselt speichern)
        self.on_fail = None    # bei Fehler: (Meldung, Antwortcodes der Bank) -> Zusatztext
        self.pin_saved = False

    def public(self):
        return {'id': self.id, 'mode': self.mode, 'state': self.state, 'message': self.message,
                'ask': self.ask, 'result': self.result, 'updated': self.updated, 'pinSaved': self.pin_saved}

    def step(self, message):
        self.state, self.message, self.ask = 'running', message, None
        self.updated = time.time()
        if self._cancel:
            raise Cancelled()

    def wait(self, state, message, ask):
        """Wartet auf eine Antwort der App und gibt sie zurück."""
        self._reply = None
        self._event.clear()
        self.q += 1
        self.state, self.message, self.ask = state, message, dict(ask, q=self.q)
        self.updated = time.time()
        if not self._event.wait(WAIT_SECONDS):
            raise TimeoutError('Keine Antwort innerhalb von 5 Minuten, der Abruf wurde abgebrochen.')
        if self._cancel:
            raise Cancelled()
        self.step('Weiter …')
        return self._reply or {}

    def answer(self, reply):
        # Nur annehmen, wenn wirklich gefragt wurde; sofort auf „running“, damit die App
        # nicht die alte Frage noch einmal anzeigt und ein zweiter Klick verloren geht.
        if self.state not in ('choose', 'medium', 'tan') or self._event.is_set() or reply.get('q') != self.q:
            return
        self._reply = reply
        self.state, self.message, self.ask = 'running', 'Weiter …', None
        self.updated = time.time()
        self._event.set()

    def cancel(self):
        self._cancel = True
        self._event.set()


def start(body, state_dir, pin=None, on_ok=None, on_fail=None):
    """pin: aus dem Tresor (sonst aus body); on_ok(pin) nach erfolgreicher Anmeldung; on_fail(meldung, codes)"""
    mode = body.get('mode') or 'fetch'
    if mode not in ('test', 'fetch'):
        raise ValueError('Unbekannter Modus.')
    cfg = {k: str(body.get(k) or '').strip() for k in ('blz', 'url', 'login', 'customer', 'mechanism', 'since')}
    cfg['gaps'] = [g for g in body.get('gaps') or [] if isinstance(g, dict)] if isinstance(body.get('gaps'), list) else []
    pin = pin if pin is not None else str(body.get('pin') or '')
    if not re.fullmatch(r'\d{8}', cfg['blz']):
        raise ValueError('Die Bankleitzahl hat 8 Ziffern.')
    if not cfg['url'].startswith('https://'):
        raise ValueError('Die FinTS-Adresse muss mit https:// beginnen.')
    if not cfg['login'] or not pin:
        raise ValueError('Anmeldename und PIN fehlen.')
    if not PRODUCT_ID:
        # python-fints 4 verlangt sie zwingend, und die Banken lehnen ohne sie ab
        raise ValueError('Im Container ist keine FinTS-Produkt-ID eingetragen (FINTS_PRODUCT_ID). '
                         'Ohne die Registrierung bei der Deutschen Kreditwirtschaft ist kein Abruf möglich.')
    s = Session(mode)
    if on_ok:
        s.on_ok = lambda p=pin: on_ok(p)
    s.on_fail = on_fail
    with LOCK:
        SESSIONS[s.id] = s
    threading.Thread(target=run, args=(s, cfg, pin, state_dir), daemon=True).start()
    return s


def _state_file(state_dir, cfg):
    h = hashlib.sha256(f"{cfg['blz']}|{cfg['login']}|{cfg['customer']}".encode('utf-8')).hexdigest()[:24]
    return os.path.join(state_dir, h + '.bin')


def _mech_list(client):
    out = []
    for code, m in (client.get_tan_mechanisms() or {}).items():
        if str(code) == '999':
            continue  # Ein-Schritt-Verfahren ohne TAN, nicht mehr zulässig
        name = getattr(m, 'name', '') or str(code)
        out.append({'code': str(code), 'name': name, 'decoupled': bool(getattr(m, 'decoupled_max_poll_number', None))})
    return out


def _handle_tan(s, client, res):
    from fints.client import NeedTANResponse
    while isinstance(res, NeedTANResponse):
        ask = {'challenge': (res.challenge or '').strip(), 'decoupled': bool(getattr(res, 'decoupled', False))}
        html = getattr(res, 'challenge_html', None)
        if html:
            ask['challenge'] = re.sub(r'<br\s*/?>', '\n', str(html))
            ask['challenge'] = re.sub(r'<[^>]+>', '', ask['challenge']).strip()
        matrix = getattr(res, 'challenge_matrix', None)
        if matrix:
            mime, data = matrix
            ask['image'] = f'data:{mime};base64,{base64.b64encode(data).decode("ascii")}'
        if getattr(res, 'challenge_hhduc', None):
            ask['flicker'] = True
        reply = s.wait('tan', 'Die Bank möchte eine Freigabe.', ask)
        res = client.send_tan(res, '' if ask['decoupled'] else str(reply.get('tan') or '').strip())
    return res


def _acct_since(gaps, iban, number, since):
    """Beginn für ein Konto: eigenes Datum, wenn dort Umsätze fehlen (gaps aus der App), sonst das gemeinsame"""
    def norm(v):
        return re.sub(r'\s', '', str(v or '')).upper()
    for g in gaps:
        num = norm(g.get('number')).lstrip('0')
        if (norm(g.get('iban')) and norm(g.get('iban')) == norm(iban)) or (not norm(g.get('iban')) and num and num == norm(number).lstrip('0')):
            try:
                return min(date.today(), date.fromisoformat(str(g.get('since') or '')))
            except ValueError:
                continue
    return since


def _money(amount_obj):
    """python-fints/mt940 Amount oder Decimal -> Cent"""
    v = getattr(amount_obj, 'amount', amount_obj)
    return int((v * 100).to_integral_value()) if v is not None else None


# Länge der IBAN je Land (SEPA-Raum). Nur damit lässt sich eine IBAN vom direkt angehängten Namen trennen.
IBAN_LEN = {'AD': 24, 'AT': 20, 'BE': 16, 'BG': 22, 'CH': 21, 'CY': 28, 'CZ': 24, 'DE': 22, 'DK': 18, 'EE': 20, 'ES': 24, 'FI': 18,
            'FR': 27, 'GB': 22, 'GI': 23, 'GR': 27, 'HR': 21, 'HU': 28, 'IE': 22, 'IS': 26, 'IT': 27, 'LI': 21, 'LT': 20, 'LU': 20,
            'LV': 21, 'MC': 27, 'MT': 31, 'NL': 18, 'NO': 15, 'PL': 28, 'PT': 25, 'RO': 24, 'SE': 24, 'SI': 19, 'SK': 24, 'SM': 27}


def _iban_ok(s):
    return int(''.join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


def _payee_iban(payee, iban):
    """Manche Banken liefern bei Daueraufträgen und Echtzeitüberweisungen die IBAN der Gegenseite direkt vor dem Namen im
    Namensfeld („DE89…Erika Muster“). Eine gültige IBAN am Anfang wird abgetrennt. -> (Name, IBAN)"""
    while True:   # manche liefern sie doppelt
        n = IBAN_LEN.get(payee[:2])
        head, rest = payee[:n or 0], payee[n or 0:].strip()
        if not (n and rest and re.fullmatch(r'[A-Z]{2}\d{2}[A-Z0-9]+', head) and _iban_ok(head)):
            return payee, iban
        payee, iban = rest, iban or head


def _tx_row(t):
    d = t.data
    day = d.get('date') or d.get('entry_date')
    amount = _money(d.get('amount'))
    if amount and d.get('status') == 'RC':   # Storno einer Gutschrift: Das Geld geht wieder ab, mt940 lässt den Betrag positiv
        amount = -abs(amount)
    payee = (d.get('applicant_name') or '').strip()
    purpose = d.get('purpose') or ''
    if isinstance(purpose, (list, tuple)):
        purpose = ' '.join(purpose)
    posting = (d.get('posting_text') or '').strip()
    payee, iban = _payee_iban(payee, (d.get('applicant_iban') or '').replace(' ', ''))
    memo = ' · '.join(x for x in [re.sub(r'\s+', ' ', purpose).strip(), posting if posting and posting != payee else ''] if x)
    return {
        'date': day.isoformat() if hasattr(day, 'isoformat') else str(day),
        'amount': amount,
        'payee': payee or posting,
        'memo': memo,
        'iban': iban,
        'ref': (d.get('end_to_end_reference') or d.get('customer_reference') or '').strip(),
    }


def _camt_rows(docs):
    """Gebuchte Umsätze aus camt.052-XML (HKCAZ), gleiche Felder wie _tx_row"""
    rows = []
    for doc in docs or []:
        if isinstance(doc, str):
            doc = doc.encode('utf-8')
        try:
            root = ET.fromstring(doc)
        except ET.ParseError:
            continue
        # Namensräume entfernen, damit die Pfade lesbar bleiben
        for el in root.iter():
            if isinstance(el.tag, str) and '}' in el.tag:
                el.tag = el.tag.split('}', 1)[1]

        def txt(node, path):
            if node is None:
                return ''
            el = node.find(path)
            return (el.text or '').strip() if el is not None and el.text else ''

        for n in root.iter('Ntry'):
            sts = txt(n, 'Sts') or txt(n, 'Sts/Cd')
            if sts and sts != 'BOOK':
                continue
            amt = n.find('Amt')
            try:
                cents = int((Decimal(amt.text.strip()) * 100).to_integral_value())
            except Exception:
                continue
            debit = txt(n, 'CdtDbtInd') == 'DBIT'
            if txt(n, 'RvslInd') == 'true':
                debit = not debit
            if debit:
                cents = -cents
            day = txt(n, 'BookgDt/Dt') or txt(n, 'BookgDt/DtTm')[:10] or txt(n, 'ValDt/Dt')
            tx = n.find('NtryDtls/TxDtls')
            # Gegenpartei: bei Abbuchung der Empfänger, bei Gutschrift der Zahler
            side = 'Cdtr' if debit else 'Dbtr'
            payee = (txt(tx, f'RltdPties/{side}/Nm') or txt(tx, f'RltdPties/{side}/Pty/Nm')
                     or txt(tx, f'RltdPties/Ultmt{side}/Nm') or txt(tx, f'RltdPties/Ultmt{side}/Pty/Nm'))
            iban = txt(tx, f'RltdPties/{side}Acct/Id/IBAN')
            purpose = ' '.join(e.text.strip() for e in (tx.findall('RmtInf/Ustrd') if tx is not None else [])
                               if e.text and e.text.strip())
            posting = txt(n, 'AddtlNtryInf') or txt(tx, 'AddtlTxInf')
            ref = txt(tx, 'Refs/EndToEndId')
            if ref.upper() == 'NOTPROVIDED':
                ref = ''
            purpose = re.sub(r'\s+', ' ', purpose).strip()
            payee, iban = _payee_iban(payee, iban.replace(' ', ''))
            memo = ' · '.join(x for x in [purpose, posting if posting and posting != payee else ''] if x)
            rows.append({'date': day, 'amount': cents, 'payee': payee or posting, 'memo': memo,
                         'iban': iban, 'ref': ref})
    return rows


_CAMT_URN = 'urn:iso:std:iso:20022:tech:xsd:camt.052.001.'


def _camt_versions(client):
    """camt.052-Versionen, die die Bank in HICAZS anbietet (neueste zuerst). python-fints fragt fest 001.02 an,
    Atruvia-Banken lehnen das mit 9010 „camt-Nachricht nicht zugelassen“ ab."""
    found = set()
    try:
        for seg in client.bpd.find_segments('HICAZS'):
            found.update(re.findall(r'camt\.052\.001\.(\d{2})', repr(seg)))
    except Exception:
        pass
    return [_CAMT_URN + v for v in sorted(found, reverse=True)] or [_CAMT_URN + '08', _CAMT_URN + '02']


def _get_camt(client, acc, start, end):
    """wie FinTS3Client.get_transactions_xml, aber mit den camt-Versionen der Bank"""
    from fints.client import FinTS3Client
    from fints.formals import SupportedMessageTypes
    from fints.segments.statement import HKCAZ1
    versions = _camt_versions(client)
    _flog.info('FinTS: Abruf als camt (HKCAZ), Versionen %s', ', '.join(v.rsplit(':', 1)[-1] for v in versions))
    with client._get_dialog() as dialog:
        hkcaz = client._find_highest_supported_command(HKCAZ1)
        return client._fetch_with_touchdowns(
            dialog,
            lambda touchdown: hkcaz(
                account=hkcaz._fields['account'].type.from_sepa_account(acc),
                all_accounts=False,
                date_start=start,
                date_end=end,
                touchdown_point=touchdown,
                supported_camt_messages=SupportedMessageTypes(versions),
            ),
            FinTS3Client._response_handler_get_transactions_xml,
            'HICAZ',
        )


def _no_mt940(e):
    """Bank bietet keine Umsätze als MT940 (HKKAZ) an, nur camt (HKCAZ), z. B. Atruvia-Banken"""
    return 'HIKAZS' in str(e)


def _bank_text(msgs, codes=('9', '3')):
    """Fehler- und Hinweismeldungen der Bank, ohne Doppelte, für die Anzeige"""
    out = []
    for m in msgs:
        if m[:1] in codes and m not in out:
            out.append(m)
    return '; '.join(out[-4:])


def _dialog_broken(e, msgs):
    t = str(e)
    if any('camt' in m for m in msgs):
        return False
    return any(m.startswith(('9800', '9010', '9999')) for m in msgs) or 'did not contain a response' in t or 'dialog' in t.lower()


def _log_internal(client):
    """python-fints verschluckt die Antworten bei internen Schritten (System-ID holen, Dialog öffnen).
    Lehnt die Bank dort ab, bleibt nur „Could not find system_id“. Diese Antworten zusätzlich loggen."""
    from fints.segments.dialog import HIRMG2, HIRMS2
    orig = client.process_response_message

    def wrapped(dialog, message, internal_send=True):
        if internal_send:
            try:
                for seg in list(message.find_segments(HIRMG2)) + list(message.find_segments(HIRMS2)):
                    for r in seg.responses:
                        lvl = logging.INFO if r.code[:1] in ('0', '1') else logging.WARNING
                        _flog.log(lvl, 'Init response: %s - %s', r.code, r.text)
            except Exception:
                pass
        return orig(dialog, message, internal_send=internal_send)
    client.process_response_message = wrapped


def _limit_wait(client):
    """python-fints wartet ohne Grenze auf die Bank. Schweigt sie, endet die Anfrage nach BANK_SECONDS, und jede weitere dieses Abrufs
    (übrige Konten, Abmelden) scheitert sofort, statt wieder so lange zu warten. Das Warten auf die TAN betrifft das nicht."""
    import requests
    from fints.exceptions import FinTSConnectionError
    session = getattr(getattr(client, 'connection', None), 'session', None)
    if session is None:
        return
    orig, silent = session.request, []

    def request(*args, **kwargs):
        if not silent:
            try:
                return orig(*args, **dict(kwargs, timeout=BANK_SECONDS))
            except requests.RequestException as e:
                # Bricht die Antwort mittendrin ab, meldet requests das als ConnectionError „Read timed out“
                if not isinstance(e, requests.Timeout) and 'timed out' not in str(e):
                    raise
                silent.append(True)
        raise FinTSConnectionError(f'Die Bank hat {BANK_SECONDS} Sekunden lang nicht geantwortet.')
    session.request = request


def _open(s, client):
    client.__enter__()
    if client.init_tan_response:
        _handle_tan(s, client, client.init_tan_response)


def _close(client):
    try:
        client.__exit__(None, None, None)
    except Exception:
        client._standing_dialog = None


def run(s, cfg, pin, state_dir):
    client = None
    msgs = _BANK_MSGS[threading.get_ident()] = []
    try:
        from fints.client import FinTS3PinTanClient, NeedTANResponse
        os.makedirs(state_dir, exist_ok=True)
        sf = _state_file(state_dir, cfg)
        blob = None
        if os.path.exists(sf):
            with open(sf, 'rb') as f:
                blob = f.read()
        kwargs = {'customer_id': cfg['customer'] or None, 'product_id': PRODUCT_ID}
        if blob:
            kwargs['from_data'] = blob
        try:
            client = FinTS3PinTanClient(cfg['blz'], cfg['login'], pin, cfg['url'], **kwargs)
        except Exception as e:
            if not kwargs.pop('from_data', None):
                raise
            _flog.warning('Gespeicherter Zustand nicht lesbar (%s), Anmeldung wie beim ersten Mal', type(e).__name__)
            client = FinTS3PinTanClient(cfg['blz'], cfg['login'], pin, cfg['url'], **kwargs)
        pin = None
        _limit_wait(client)
        _log_internal(client)

        # TAN-Verfahren: gemerktes, vorgegebenes, einziges, oder die App fragt
        s.step('Frage TAN-Verfahren ab …')
        if not client.get_current_tan_mechanism():
            client.fetch_tan_mechanisms()
            mechs = _mech_list(client)
            pick = next((m for m in mechs if m['code'] == cfg['mechanism']), None)
            if not pick and len(mechs) == 1:
                pick = mechs[0]
            if not pick and mechs:
                reply = s.wait('choose', 'Welches TAN-Verfahren nutzt du?', {'mechanisms': mechs})
                pick = next((m for m in mechs if m['code'] == str(reply.get('mechanism'))), mechs[0])
            if pick:
                client.set_tan_mechanism(pick['code'])
        if client.is_tan_media_required() and not client.selected_tan_medium:
            media = client.get_tan_media()[1]
            if len(media) == 1:
                client.set_tan_medium(media[0])
            elif media:
                names = [getattr(m, 'tan_medium_name', None) or str(i + 1) for i, m in enumerate(media)]
                reply = s.wait('medium', 'Welches Gerät soll die TAN bekommen?', {'media': names})
                i = int(reply.get('medium') or 0)
                client.set_tan_medium(media[i if 0 <= i < len(media) else 0])

        result = {'mechanism': str(client.get_current_tan_mechanism() or ''), 'accounts': []}
        _open(s, client)
        try:
            s.step('Lese Konten …')
            accounts = _handle_tan(s, client, client.get_sepa_accounts())
            since = None
            if cfg['since']:
                try:
                    since = date.fromisoformat(cfg['since'])
                except ValueError:
                    since = None
            since = since or (date.today() - timedelta(days=90))

            def fetch(acc, row, start):
                s.step(f'Saldo {row["iban"] or row["number"]} …')
                bal = _handle_tan(s, client, client.get_balance(acc))
                if bal is not None:
                    bd = getattr(bal, 'date', None)
                    row['balance'] = {'amount': _money(getattr(bal, 'amount', None)),
                                      'date': bd.isoformat() if hasattr(bd, 'isoformat') else date.today().isoformat()}
                s.step(f'Umsätze {row["iban"] or row["number"]} seit {start:%d.%m.%Y} …')
                try:
                    txs = _handle_tan(s, client, client.get_transactions(acc, start, date.today()))
                    row['tx'] = [_tx_row(t) for t in (txs or [])]
                except Exception as e:
                    if not _no_mt940(e):
                        raise
                    res = _handle_tan(s, client, _get_camt(client, acc, start, date.today()))
                    booked = res[0] if isinstance(res, (tuple, list)) and res else []
                    row['tx'] = _camt_rows(booked)

            def fetch_twice(acc, row, start):
                for attempt in (1, 2):
                    n0 = len(msgs)
                    try:
                        fetch(acc, row, start)
                        row['since'], row['error'] = start.isoformat(), None  # der erste Versuch kann gescheitert sein
                        break
                    except (Cancelled, TimeoutError):
                        raise
                    except Exception as e:
                        new = msgs[n0:]
                        row['error'] = _friendly(e, new)
                        # Hat die Bank die Sitzung für ungültig erklärt, einmal neu verbinden und wiederholen
                        if attempt == 1 and _dialog_broken(e, new):
                            s.step('Die Bank hat die Sitzung beendet, verbinde neu …')
                            _close(client)
                            try:
                                _open(s, client)
                            except Exception as e2:
                                if 'nicht geantwortet' not in str(e2):
                                    raise
                                row['error'] = str(e2)   # Bank schweigt: schon geholte Konten behalten
                                break

            far, late = date.today() - timedelta(days=90), []
            for acc in accounts:
                row = {'iban': getattr(acc, 'iban', '') or '', 'number': getattr(acc, 'accountnumber', '') or '',
                       'bic': getattr(acc, 'bic', '') or '', 'balance': None, 'tx': [], 'error': None}
                if s.mode == 'fetch':
                    start = _acct_since(cfg['gaps'], row['iban'], row['number'], since)
                    row['since'] = start.isoformat()  # die App merkt sich, was noch fehlt
                    fetch_twice(acc, row, start)
                    if row['error'] and start < far:
                        late.append((acc, row))
                result['accounts'].append(row)
            # Viele Banken liefern höchstens 90 Tage: gescheiterte Konten mit längerem Zeitraum am Ende noch einmal kürzer.
            # Scheitert auch das, bleibt alles andere erhalten.
            try:
                for acc, row in late:
                    fetch_twice(acc, row, far)
            except Cancelled:
                raise
            except Exception as e:
                _flog.warning('Abruf ab 90 Tagen abgebrochen: %s', type(e).__name__)
        finally:
            _close(client)
        # Zustand ohne PIN merken (System-ID, TAN-Verfahren), damit die Bank das Gerät wiedererkennt
        try:
            with open(sf, 'wb') as f:
                f.write(client.deconstruct(including_private=True))
        except Exception:
            pass
        if s.on_ok:
            try:
                s.on_ok()
                s.pin_saved = True
            except Exception as e:
                _flog.warning('PIN nicht gespeichert: %s', type(e).__name__)
        s.result = result
        s.state, s.message, s.ask = 'done', 'Fertig.', None
    except Cancelled:
        s.state, s.message, s.ask = 'error', 'Abgebrochen.', None
    except Exception as e:
        message = _friendly(e, msgs)
        if s.on_fail:
            try:
                extra = s.on_fail(message, {m[:4] for m in msgs})
                message = f'{message} {extra}'.strip() if extra else message
            except Exception:
                pass
        s.state, s.message, s.ask = 'error', message, None
    finally:
        s.on_ok = s.on_fail = None
        _BANK_MSGS.pop(threading.get_ident(), None)
        pin = None
        client = None
        s.updated = time.time()


def _friendly(e, msgs=()):
    name, text = type(e).__name__, str(e)
    bank = _bank_text(msgs)
    if 'nicht geantwortet' in text:
        return text
    if 'system_id' in text:
        return ('Die Bank hat die Anmeldung abgelehnt' + (f'. Meldung der Bank: {bank[:400]}' if bank else
                ' (keine Begründung). Häufige Gründe: falscher Anmeldename (VR-NetKey oder Alias), falsche PIN, '
                'gesperrter Online-Zugang oder die FinTS-Produkt-ID ist bei dieser Bank noch nicht freigeschaltet.'))
    if 'did not contain a response' in text and bank:
        return f'Die Bank hat den Abruf abgelehnt. Meldung der Bank: {bank[:400]}'
    if 'PIN' in name or re.search(r'\bPIN\b.*(falsch|ungültig|wrong)', text, re.I):
        return 'Die Bank hat die PIN abgelehnt. Bitte prüfen. Achtung: nach mehreren Fehlversuchen sperrt die Bank den Zugang.'
    if isinstance(e, TimeoutError):
        return text
    if 'product' in text.lower() and 'regist' in text.lower():
        return 'Die Bank verlangt eine registrierte Produkt-ID (FINTS_PRODUCT_ID im Container eintragen).'
    if 'ConnectionError' in name or 'Timeout' in name or 'SSL' in name:
        return 'Die Bank war nicht erreichbar. Stimmt die FinTS-Adresse?'
    extra = f' Meldung der Bank: {bank[:300]}' if bank else ''
    return (f'Die Bank hat den Abruf abgelehnt: {text[:300]}' if text else f'Fehler beim Abruf ({name}).') + extra
