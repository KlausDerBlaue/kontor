"""Brücke für die Claude-Desktop-App zur MCP-Schnittstelle von Kontor.

Claude Desktop startet lokale MCP-Server als Programm und spricht mit ihnen über stdin/stdout. Dieses Skript reicht
jede Nachricht per HTTP an Kontor weiter (POST /mcp) und gibt die Antwort zurück. Nur Python-Standardbibliothek.

Aufruf:  py kontor-mcp.py http://192.168.0.2:8091/mcp
Schlüssel in der Umgebungsvariable KONTOR_MCP_TOKEN (Kontor → Einstellungen → Claude & KI).

Eintrag in claude_desktop_config.json (Claude → Einstellungen → Entwickler → Konfiguration bearbeiten):
  "mcpServers": {
    "kontor": {
      "command": "py",
      "args": ["C:\\\\Pfad\\\\zu\\\\kontor-mcp.py", "http://192.168.0.2:8091/mcp"],
      "env": {"KONTOR_MCP_TOKEN": "kontor_..."}
    }
  }
"""
import json
import os
import sys
import urllib.error
import urllib.request


def reply_error(mid, text):
    if mid is not None:
        out({'jsonrpc': '2.0', 'id': mid, 'error': {'code': -32001, 'message': text}})


def out(obj):
    sys.stdout.buffer.write(json.dumps(obj, ensure_ascii=False).encode('utf-8') + b'\n')
    sys.stdout.buffer.flush()


def main():
    if len(sys.argv) < 2:
        sys.exit('Aufruf: kontor-mcp.py <Adresse von Kontor>/mcp, Schlüssel in KONTOR_MCP_TOKEN')
    url, token = sys.argv[1], os.environ.get('KONTOR_MCP_TOKEN', '').strip()
    if not url.rstrip('/').endswith('/mcp'):
        url = url.rstrip('/') + '/mcp'
    for line in sys.stdin.buffer:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        mid = msg.get('id') if isinstance(msg, dict) else None
        req = urllib.request.Request(url, data=line, method='POST', headers={
            'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream',
            'Authorization': 'Bearer ' + token})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                body = r.read()
        except urllib.error.HTTPError as e:
            try:
                err = json.loads(e.read()).get('error')
                text = (err.get('message') if isinstance(err, dict) else str(err or '')) or f'HTTP {e.code}'
            except Exception:
                text = f'HTTP {e.code}'
            reply_error(mid, f'Kontor: {text}')
            continue
        except Exception as e:
            reply_error(mid, f'Kontor unter {url} nicht erreichbar: {e}')
            continue
        if body.strip():
            out(json.loads(body))


if __name__ == '__main__':
    main()
