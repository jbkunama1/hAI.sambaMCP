'''hAI.sambaMCP - MCP server to work with many SMB/CIFS (Samba) shares via aliases.

- MCP (streamable-http) on SAMBA_MCP_PORT (default 8040), endpoint /mcp,
  protected by Bearer token SAMBA_MCP_API_KEY (required).
- GET /health on the MCP port (no auth).
- Admin web page on SAMBA_ADMIN_PORT (default 8041) that edits aliases in a JSON file.
- Alias = friendly name -> {server, share, username, password, domain, port, readonly}.
'''

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import stat as statmod
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import functools

import smbclient
import smbclient.shutil
from mcp.server.fastmcp import FastMCP

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
log = logging.getLogger('samba-mcp')

MAX_ALIASES = 30
NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$')

MCP_PORT = int(os.getenv('SAMBA_MCP_PORT', '8040'))
ADMIN_PORT = int(os.getenv('SAMBA_ADMIN_PORT', '8041'))
ADMIN_PASSWORD = os.getenv('SAMBA_ADMIN_PASSWORD', '').strip()
if ADMIN_PASSWORD in ('CHANGE_ME_ADMIN', 'changeme'):
    ADMIN_PASSWORD = ''
MCP_API_KEY = os.getenv('SAMBA_MCP_API_KEY', '').strip()
ALIASES_FILE = os.getenv('SAMBA_ALIASES_FILE', 'data/samba_aliases.json')
MAX_READ = int(os.getenv('SAMBA_MAX_READ_BYTES', str(5 * 1024 * 1024)))

SESSION_TTL = 8 * 3600
LOGIN_MAX_FAILS = 5
LOGIN_WINDOW = 300

_lock = threading.RLock()
_failed_logins: dict = {}
_registered: dict = {}

mcp = FastMCP(
    'samba-mcp',
    host='0.0.0.0',
    port=MCP_PORT,
    instructions=(
        'Work with SMB/CIFS (Samba) shares via aliases. Manage aliases with samba_alias_* tools. '
        'File tools take an alias and a path relative to the share root (use / as separator): '
        'samba_test, samba_list, samba_tree, samba_find, samba_stat, samba_read, samba_write, '
        'samba_append, samba_mkdir, samba_delete, samba_move, samba_copy. '
        'Aliases with readonly=true reject all write operations.'
    ),
)

# ---------------------------------------------------------------- persistence

def read_aliases() -> dict:
    try:
        with open(ALIASES_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def write_aliases(aliases: dict) -> None:
    with _lock:
        os.makedirs(os.path.dirname(ALIASES_FILE) or '.', exist_ok=True)
        tmp = ALIASES_FILE + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(aliases, f, indent=2, ensure_ascii=False)
            f.write('\n')
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, ALIASES_FILE)


def public_entry(name: str, a: dict) -> dict:
    return {
        'alias': name, 'server': a.get('server', ''), 'share': a.get('share', ''),
        'username': a.get('username', ''), 'domain': a.get('domain', ''),
        'port': int(a.get('port') or 445), 'readonly': bool(a.get('readonly')),
        'has_password': bool(a.get('password')),
    }


def public_view(aliases: dict) -> list:
    return [public_entry(n, aliases[n]) for n in sorted(aliases)]


def upsert_alias(name: str, body: dict) -> dict:
    with _lock:
        aliases = read_aliases()
        existing = name in aliases
        if not existing:
            if not NAME_RE.match(name):
                raise ValueError('invalid alias name (A-Z a-z 0-9 _ -, max 32)')
            if len(aliases) >= MAX_ALIASES:
                raise ValueError(f'maximum of {MAX_ALIASES} aliases reached')
            if not body.get('server') or not body.get('share'):
                raise ValueError('server and share are required')
        a = aliases.get(name, {})
        for key in ('server', 'share', 'username', 'domain'):
            if body.get(key) is not None and str(body.get(key)).strip() != '':
                a[key] = str(body[key]).strip().strip('\\/')
        if body.get('password'):
            a['password'] = str(body['password'])
        if body.get('port'):
            a['port'] = int(body['port'])
        if body.get('readonly') is not None:
            a['readonly'] = bool(body['readonly'])
        a.setdefault('port', 445)
        a.setdefault('readonly', False)
        aliases[name] = a
        write_aliases(aliases)
        _registered.pop(name, None)
        return public_entry(name, a)

# ---------------------------------------------------------------- smb helpers

def _alias(name: str) -> dict:
    a = read_aliases().get(name)
    if not a:
        raise ValueError(f'unknown alias {name!r} - see samba_alias_list')
    return a


def _session(name: str) -> dict:
    a = _alias(name)
    sig = (a['server'], a.get('username'), a.get('password'), a.get('domain'), a.get('port'))
    if _registered.get(name) != sig:
        user = a.get('username') or None
        if user and a.get('domain'):
            user = f"{a['domain']}\\{user}"
        smbclient.register_session(a['server'], username=user, password=a.get('password') or None,
                                   port=int(a.get('port') or 445))
        _registered[name] = sig
    return a


def _unc(a: dict, path: str = '') -> str:
    parts = [p for p in str(path or '').replace('\\', '/').split('/') if p not in ('', '.')]
    if any(p == '..' for p in parts):
        raise ValueError('".." is not allowed in paths')
    return '\\\\' + a['server'] + '\\' + a['share'] + ('\\' + '\\'.join(parts) if parts else '')


def _rel(path: str) -> str:
    return '/' + '/'.join(p for p in str(path or '').replace('\\', '/').split('/') if p not in ('', '.'))


def _writable(a: dict, name: str) -> None:
    if a.get('readonly'):
        raise PermissionError(f'alias {name!r} is readonly')


def _ts(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).isoformat(timespec='seconds')


def _entry(e, base: str) -> dict:
    st = e.stat()
    return {'name': e.name, 'path': (base.rstrip('/') + '/' + e.name), 'type': 'dir' if e.is_dir() else 'file',
            'size': st.st_size, 'modified': _ts(st.st_mtime)}


def _safe(fn):
    @functools.wraps(fn)
    def wrap(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as e:  # noqa: BLE001 - surfaced to the agent
            log.warning('%s failed: %s', fn.__name__, e)
            return {'ok': False, 'error': f'{type(e).__name__}: {e}'}
    return wrap

# ---------------------------------------------------------------- alias tools

@mcp.tool()
@_safe
def samba_alias_list() -> dict:
    '''List all Samba aliases (without passwords).'''
    return {'ok': True, 'aliases': public_view(read_aliases())}


@mcp.tool()
@_safe
def samba_alias_add(alias: str, server: str, share: str, username: str = '', password: str = '',
                    domain: str = '', port: int = 445, readonly: bool = False) -> dict:
    '''Create a new alias for an SMB share (server = host/IP, share = share name).'''
    if alias in read_aliases():
        return {'ok': False, 'error': 'alias exists - use samba_alias_update'}
    return {'ok': True, 'alias': upsert_alias(alias, locals())}


@mcp.tool()
@_safe
def samba_alias_update(alias: str, server: str = '', share: str = '', username: str = '', password: str = '',
                       domain: str = '', port: int = 0, readonly: bool | None = None) -> dict:
    '''Change fields of an existing alias. Empty fields stay unchanged.'''
    _alias(alias)
    return {'ok': True, 'alias': upsert_alias(alias, locals())}


@mcp.tool()
@_safe
def samba_alias_remove(alias: str) -> dict:
    '''Delete an alias.'''
    with _lock:
        aliases = read_aliases()
        if alias not in aliases:
            return {'ok': False, 'error': 'alias not found'}
        del aliases[alias]
        write_aliases(aliases)
        _registered.pop(alias, None)
    return {'ok': True}


def export_aliases(include_passwords: bool) -> dict:
    out = {}
    for name, a in sorted(read_aliases().items()):
        e = dict(a)
        if not include_passwords:
            e.pop('password', None)
        out[name] = e
    return {'format': 'hai.sambamcp/aliases', 'version': 1,
            'exported': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'with_passwords': include_passwords, 'aliases': out}


def import_aliases(data, mode: str = 'merge') -> dict:
    '''mode=merge: add/update, keep others (empty password keeps the existing one). mode=replace: replace all.'''
    if mode not in ('merge', 'replace'):
        raise ValueError('mode must be merge or replace')
    if isinstance(data, str):
        data = json.loads(data)
    src = data.get('aliases', data) if isinstance(data, dict) else None
    if not isinstance(src, dict):
        raise ValueError('expected {"aliases": {name: {...}}} or {name: {...}}')
    with _lock:
        old = read_aliases()
        current = {} if mode == 'replace' else dict(old)
        added, updated, skipped = [], [], []
        for name, e in src.items():
            if not isinstance(e, dict) or not NAME_RE.match(str(name)) or not e.get('server') or not e.get('share'):
                skipped.append(str(name))
                continue
            entry = {
                'server': str(e['server']).strip().strip('\\/'), 'share': str(e['share']).strip().strip('\\/'),
                'username': str(e.get('username') or ''), 'password': str(e.get('password') or ''),
                'domain': str(e.get('domain') or ''), 'port': int(e.get('port') or 445),
                'readonly': bool(e.get('readonly')),
            }
            if not entry['password'] and old.get(name, {}).get('password'):
                entry['password'] = old[name]['password']
            (updated if name in current else added).append(name)
            current[name] = entry
        if len(current) > MAX_ALIASES:
            raise ValueError(f'import would exceed {MAX_ALIASES} aliases')
        write_aliases(current)
        _registered.clear()
    return {'ok': True, 'mode': mode, 'added': added, 'updated': updated, 'skipped': skipped, 'total': len(current)}


@mcp.tool()
@_safe
def samba_alias_export(include_passwords: bool = False) -> dict:
    '''Export all aliases as JSON (passwords only with include_passwords=true).'''
    return {'ok': True, **export_aliases(include_passwords)}


@mcp.tool()
@_safe
def samba_alias_import(data: str, mode: str = 'merge') -> dict:
    '''Import aliases from JSON text (export format). mode=merge or replace.'''
    return import_aliases(data, mode)

# ---------------------------------------------------------------- file tools

@mcp.tool()
@_safe
def samba_test(alias: str) -> dict:
    '''Check that the share is reachable and the credentials work.'''
    a = _session(alias)
    t0 = time.time()
    n = sum(1 for _ in smbclient.scandir(_unc(a)))
    return {'ok': True, 'alias': alias, 'unc': _unc(a), 'entries_in_root': n,
            'latency_ms': int((time.time() - t0) * 1000)}


@mcp.tool()
@_safe
def samba_list(alias: str, path: str = '/', pattern: str = '*') -> dict:
    '''List a directory. pattern = optional glob filter like *.pdf.'''
    a = _session(alias)
    base = _rel(path)
    items = [_entry(e, base) for e in smbclient.scandir(_unc(a, path)) if fnmatch.fnmatch(e.name.lower(), pattern.lower())]
    items.sort(key=lambda x: (x['type'] != 'dir', x['name'].lower()))
    return {'ok': True, 'path': base, 'count': len(items), 'items': items}


@mcp.tool()
@_safe
def samba_tree(alias: str, path: str = '/', max_depth: int = 3, max_entries: int = 1000) -> dict:
    '''Recursive directory listing up to max_depth levels.'''
    a = _session(alias)
    out: list = []

    def walk(rel: str, depth: int):
        if depth > max_depth or len(out) >= max_entries:
            return
        for e in smbclient.scandir(_unc(a, rel)):
            if len(out) >= max_entries:
                return
            item = _entry(e, rel)
            item['depth'] = depth
            out.append(item)
            if e.is_dir():
                walk(item['path'], depth + 1)

    walk(_rel(path), 1)
    return {'ok': True, 'path': _rel(path), 'count': len(out), 'truncated': len(out) >= max_entries, 'items': out}


@mcp.tool()
@_safe
def samba_find(alias: str, pattern: str, path: str = '/', max_results: int = 200) -> dict:
    '''Find files/dirs recursively by glob pattern (e.g. *.docx, *bericht*).'''
    a = _session(alias)
    hits: list = []

    def walk(rel: str):
        for e in smbclient.scandir(_unc(a, rel)):
            if len(hits) >= max_results:
                return
            item = _entry(e, rel)
            if fnmatch.fnmatch(e.name.lower(), pattern.lower()):
                hits.append(item)
            if e.is_dir():
                walk(item['path'])

    walk(_rel(path))
    return {'ok': True, 'count': len(hits), 'truncated': len(hits) >= max_results, 'items': hits}


@mcp.tool()
@_safe
def samba_stat(alias: str, path: str) -> dict:
    '''Metadata of a file or directory.'''
    a = _session(alias)
    st = smbclient.stat(_unc(a, path))
    return {'ok': True, 'path': _rel(path), 'type': 'dir' if statmod.S_ISDIR(st.st_mode) else 'file',
            'size': st.st_size, 'modified': _ts(st.st_mtime), 'created': _ts(st.st_ctime)}


@mcp.tool()
@_safe
def samba_read(alias: str, path: str, encoding: str = 'utf-8', offset: int = 0, max_bytes: int = 0) -> dict:
    '''Read a file. encoding="base64" for binary files. Limited by SAMBA_MAX_READ_BYTES.'''
    a = _session(alias)
    limit = min(max_bytes or MAX_READ, MAX_READ)
    with smbclient.open_file(_unc(a, path), mode='rb') as f:
        if offset:
            f.seek(offset)
        data = f.read(limit + 1)
    truncated = len(data) > limit
    data = data[:limit]
    content = base64.b64encode(data).decode() if encoding == 'base64' else data.decode(encoding, 'replace')
    return {'ok': True, 'path': _rel(path), 'bytes': len(data), 'truncated': truncated,
            'encoding': encoding, 'content': content}


def _write(alias: str, path: str, content: str, encoding: str, mode: str, overwrite: bool = True) -> dict:
    a = _session(alias)
    _writable(a, alias)
    unc = _unc(a, path)
    if mode == 'wb' and not overwrite:
        try:
            smbclient.stat(unc)
            return {'ok': False, 'error': 'file exists (overwrite=false)'}
        except OSError:
            pass
    data = base64.b64decode(content) if encoding == 'base64' else content.encode(encoding)
    with smbclient.open_file(unc, mode=mode) as f:
        f.write(data)
    return {'ok': True, 'path': _rel(path), 'bytes_written': len(data)}


@mcp.tool()
@_safe
def samba_write(alias: str, path: str, content: str, encoding: str = 'utf-8', overwrite: bool = True) -> dict:
    '''Write a file (text or encoding="base64" for binary).'''
    return _write(alias, path, content, encoding, 'wb', overwrite)


@mcp.tool()
@_safe
def samba_append(alias: str, path: str, content: str, encoding: str = 'utf-8') -> dict:
    '''Append to a file (creates it if missing).'''
    return _write(alias, path, content, encoding, 'ab')


@mcp.tool()
@_safe
def samba_mkdir(alias: str, path: str, parents: bool = True) -> dict:
    '''Create a directory (parents=true like mkdir -p).'''
    a = _session(alias)
    _writable(a, alias)
    if parents:
        smbclient.makedirs(_unc(a, path), exist_ok=True)
    else:
        smbclient.mkdir(_unc(a, path))
    return {'ok': True, 'path': _rel(path)}


@mcp.tool()
@_safe
def samba_delete(alias: str, path: str, recursive: bool = False) -> dict:
    '''Delete a file or directory. Non-empty directories need recursive=true.'''
    a = _session(alias)
    _writable(a, alias)
    if _rel(path) == '/':
        return {'ok': False, 'error': 'refusing to delete share root'}
    unc = _unc(a, path)
    st = smbclient.stat(unc)
    if not statmod.S_ISDIR(st.st_mode):
        smbclient.remove(unc)
    elif recursive:
        smbclient.shutil.rmtree(unc)
    else:
        smbclient.rmdir(unc)
    return {'ok': True, 'deleted': _rel(path)}


@mcp.tool()
@_safe
def samba_move(alias: str, src: str, dst: str) -> dict:
    '''Rename/move within the same share.'''
    a = _session(alias)
    _writable(a, alias)
    smbclient.rename(_unc(a, src), _unc(a, dst))
    return {'ok': True, 'from': _rel(src), 'to': _rel(dst)}


@mcp.tool()
@_safe
def samba_copy(src_alias: str, src: str, dst_alias: str, dst: str) -> dict:
    '''Copy a file, also between two aliases/servers.'''
    sa, da = _session(src_alias), _session(dst_alias)
    _writable(da, dst_alias)
    total = 0
    with smbclient.open_file(_unc(sa, src), mode='rb') as fi, smbclient.open_file(_unc(da, dst), mode='wb') as fo:
        while chunk := fi.read(1024 * 1024):
            fo.write(chunk)
            total += len(chunk)
    return {'ok': True, 'bytes': total, 'to': f'{dst_alias}:{_rel(dst)}'}

# ---------------------------------------------------------------- admin auth

_SECRET = secrets.token_bytes(32)


def _password_ok(pw: str) -> bool:
    return bool(ADMIN_PASSWORD) and hmac.compare_digest(pw.encode(), ADMIN_PASSWORD.encode())


def _make_token() -> str:
    exp = str(int(time.time()) + SESSION_TTL)
    sig = hmac.new(_SECRET, exp.encode(), hashlib.sha256).hexdigest()
    return f'{exp}.{sig}'


def _valid_token(tok: str) -> bool:
    try:
        exp, sig = tok.split('.', 1)
    except ValueError:
        return False
    good = hmac.new(_SECRET, exp.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, good) and int(exp) > time.time()


def _rate_limited(ip: str) -> bool:
    now = time.time()
    fails = [t for t in _failed_logins.get(ip, []) if now - t < LOGIN_WINDOW]
    _failed_logins[ip] = fails
    return len(fails) >= LOGIN_MAX_FAILS


ADMIN_HTML = r'''<!doctype html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>hAI.sambaMCP Admin</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;background:linear-gradient(135deg,#0f172a,#1e3a8a 60%,#0e7490);color:#e2e8f0;min-height:100vh}
main{max-width:960px;margin:0 auto;padding:24px}
.card{background:rgba(255,255,255,.08);backdrop-filter:blur(10px);border:1px solid rgba(255,255,255,.15);border-radius:16px;padding:20px;margin-bottom:16px}
h1{margin:0 0 4px}.sub{opacity:.75;margin:0 0 16px}
table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid rgba(255,255,255,.1);text-align:left;font-size:14px}
input,select{width:100%;box-sizing:border-box;padding:8px;border-radius:8px;border:1px solid rgba(255,255,255,.25);background:rgba(0,0,0,.25);color:#fff}
label{font-size:12px;opacity:.8}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px}
button{background:#22d3ee;color:#0f172a;border:0;border-radius:8px;padding:8px 14px;font-weight:600;cursor:pointer}
button.del{background:#f87171}button.sec{background:#a78bfa}.err{color:#fca5a5}.ok{color:#86efac}
</style></head><body><main id=app></main>
<script>
var app=document.getElementById('app');
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function load(){fetch('/api/aliases').then(function(r){if(r.status===401)return login();return r.json().then(render)})}
function render(d){
 var rows=d.aliases.map(function(a){return '<tr><td><b>'+esc(a.alias)+'</b></td><td>\\\\'+esc(a.server)+'\\'+esc(a.share)+'</td><td>'+esc(a.domain?a.domain+'\\':'')+esc(a.username)+'</td><td>'+(a.has_password?'&#128274;':'-')+'</td><td>'+(a.readonly?'&#128065; RO':'&#9999;&#65039; RW')+'</td><td><button class=sec onclick="edit(\''+esc(a.alias)+'\')">Bearbeiten</button> <button class=sec onclick="test(\''+esc(a.alias)+'\')">Test</button> <button class=del onclick="del(\''+esc(a.alias)+'\')">L&ouml;schen</button></td></tr>'}).join('');
 window._a=d.aliases;
 app.innerHTML='<div class=card><h1>&#128193; hAI.sambaMCP</h1><p class=sub>Samba-Freigaben als Aliase verwalten</p><table><tr><th>Alias</th><th>Freigabe</th><th>Benutzer</th><th>PW</th><th>Modus</th><th></th></tr>'+(rows||'<tr><td colspan=6>Noch keine Aliase.</td></tr>')+'</table><p id=msg></p></div>'+
 '<div class=card><h2>&#128230; Import / Export</h2><div class=grid><div><label>Export</label><select id=e_pw><option value=0>ohne Passw&ouml;rter</option><option value=1>mit Passw&ouml;rtern</option></select><p><button type=button onclick=exp()>&#11015;&#65039; JSON herunterladen</button></p></div><div><label>Import (JSON-Datei)</label><input type=file id=i_file accept=".json,application/json"><label>Modus</label><select id=i_mode><option value=merge>Zusammenf&uuml;hren</option><option value=replace>Alle ersetzen</option></select><p><button type=button onclick=imp()>&#11014;&#65039; Importieren</button></p></div></div></div>'+
 '<form class=card id=f><h2 id=ft>Neuer Alias</h2><div class=grid>'+
 ['alias','server','share','username','domain','port'].map(function(k){return '<div><label>'+k+'</label><input id=i_'+k+(k==='port'?' value=445':'')+'></div>'}).join('')+
 '<div><label>password (leer = unver&auml;ndert)</label><input type=password id=i_password></div><div><label>modus</label><select id=i_readonly><option value=false>Lesen + Schreiben</option><option value=true>Nur lesen</option></select></div></div><p><button>Speichern</button></p></form>';
 document.getElementById('f').onsubmit=save;
}
function edit(n){var a=window._a.find(function(x){return x.alias===n});['alias','server','share','username','domain','port'].forEach(function(k){document.getElementById('i_'+k).value=a[k]||''});document.getElementById('i_readonly').value=String(a.readonly);document.getElementById('ft').textContent='Alias bearbeiten: '+n}
function msg(t,ok){var m=document.getElementById('msg');m.className=ok?'ok':'err';m.textContent=t}
function save(ev){ev.preventDefault();var b={};['server','share','username','domain','port','password'].forEach(function(k){b[k]=document.getElementById('i_'+k).value});b.readonly=document.getElementById('i_readonly').value==='true';
 fetch('/api/aliases/'+encodeURIComponent(document.getElementById('i_alias').value),{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}).then(function(r){return r.json().then(function(j){if(r.ok)load();else msg(j.error,false)})})}
function del(n){if(confirm('Alias '+n+' l\u00f6schen?'))fetch('/api/aliases/'+encodeURIComponent(n),{method:'DELETE'}).then(load)}
function test(n){msg('Teste '+n+' ...',true);fetch('/api/test/'+encodeURIComponent(n),{method:'POST'}).then(function(r){return r.json()}).then(function(j){msg(j.ok?('OK: '+j.entries_in_root+' Eintr\u00e4ge, '+j.latency_ms+' ms'):j.error,j.ok)})}
function exp(){var w=document.getElementById('e_pw').value;fetch('/api/export?passwords='+w).then(function(r){return r.blob()}).then(function(b){var a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='samba_aliases_'+new Date().toISOString().slice(0,10)+(w==='1'?'_mit_pw':'')+'.json';a.click()})}
function imp(){var f=document.getElementById('i_file').files[0];if(!f)return msg('Bitte eine JSON-Datei w\u00e4hlen.',false);var m=document.getElementById('i_mode').value;if(m==='replace'&&!confirm('Alle bestehenden Aliase ersetzen?'))return;
 f.text().then(function(t){return fetch('/api/import?mode='+m,{method:'POST',headers:{'Content-Type':'application/json'},body:t})}).then(function(r){return r.json()}).then(function(j){if(!j.ok)return msg(j.error,false);load();setTimeout(function(){msg('Import: '+j.added.length+' neu, '+j.updated.length+' aktualisiert, '+j.skipped.length+' \u00fcbersprungen',true)},300)})}
function login(){app.innerHTML='<form class=card><h1>&#128272; Admin-Zugang</h1><label>Passwort</label><input type=password id=pw autofocus><p><button>Anmelden</button></p><p class=err id=le></p></form>';
 app.querySelector('form').onsubmit=function(ev){ev.preventDefault();fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('pw').value})}).then(function(r){if(r.ok)load();else document.getElementById('le').textContent=r.status===429?'Zu viele Versuche.':'Falsches Passwort.'})}}
load();
</script></body></html>'''


class AdminHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body: bytes, ctype, extra=None):
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Cache-Control', 'no-store')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, obj, extra=None):
        self._send(status, json.dumps(obj).encode(), 'application/json', extra)

    def _body(self) -> dict:
        length = int(self.headers.get('Content-Length') or 0)
        if length > 1024 * 1024:
            raise ValueError('body too large')
        return json.loads(self.rfile.read(length).decode('utf-8') or '{}')

    def _authed(self) -> bool:
        if not ADMIN_PASSWORD:
            return False
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get('Cookie') or '')
        except Exception:  # noqa: BLE001
            return False
        m = jar.get('smbadmin')
        return bool(m) and _valid_token(m.value)

    def _parts(self):
        return [urllib.parse.unquote(p) for p in self.path.split('?')[0].split('/') if p]

    def do_GET(self):  # noqa: N802
        if self.path == '/health':
            return self._json(200, {'ok': True})
        if not ADMIN_PASSWORD:
            return self._send(503, b'admin disabled (SAMBA_ADMIN_PASSWORD not set)', 'text/plain')
        if self.path in ('/', '/index.html'):
            return self._send(200, ADMIN_HTML.encode(), 'text/html; charset=utf-8')
        if self.path.split('?')[0] == '/api/export':
            if not self._authed():
                return self._json(401, {'error': 'unauthorized'})
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            body = json.dumps(export_aliases(q.get('passwords', ['0'])[0] == '1'), indent=2, ensure_ascii=False).encode()
            return self._send(200, body, 'application/json; charset=utf-8',
                              {'Content-Disposition': 'attachment; filename="samba_aliases.json"'})
        if self.path == '/api/aliases':
            if not self._authed():
                return self._json(401, {'error': 'unauthorized'})
            return self._json(200, {'aliases': public_view(read_aliases())})
        self._json(404, {'error': 'not found'})

    def do_POST(self):  # noqa: N802
        p = self._parts()
        if p == ['login']:
            ip = self.client_address[0]
            if not ADMIN_PASSWORD:
                return self._json(503, {'error': 'admin disabled'})
            if _rate_limited(ip):
                return self._json(429, {'error': 'too many attempts'})
            try:
                pw = str(self._body().get('password', ''))
            except Exception:  # noqa: BLE001
                pw = ''
            if not _password_ok(pw):
                _failed_logins.setdefault(ip, []).append(time.time())
                log.warning('failed admin login from %s', ip)
                return self._json(401, {'error': 'invalid password'})
            _failed_logins.pop(ip, None)
            cookie = f'smbadmin={_make_token()}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}'
            return self._json(200, {'ok': True}, {'Set-Cookie': cookie})
        if p == ['api', 'import']:
            if not self._authed():
                return self._json(401, {'error': 'unauthorized'})
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                return self._json(200, import_aliases(self._body(), q.get('mode', ['merge'])[0]))
            except Exception as e:  # noqa: BLE001
                return self._json(400, {'ok': False, 'error': str(e)})
        if len(p) == 3 and p[:2] == ['api', 'test']:
            if not self._authed():
                return self._json(401, {'error': 'unauthorized'})
            return self._json(200, samba_test(p[2]))
        self._json(404, {'error': 'not found'})

    def do_PUT(self):  # noqa: N802
        p = self._parts()
        if not (len(p) == 3 and p[:2] == ['api', 'aliases']):
            return self._json(404, {'error': 'not found'})
        if not self._authed():
            return self._json(401, {'error': 'unauthorized'})
        try:
            entry = upsert_alias(p[2], self._body())
        except Exception as e:  # noqa: BLE001
            return self._json(400, {'error': str(e)})
        log.info('alias %s saved via admin page', p[2])
        self._json(200, {'ok': True, 'alias': entry})

    def do_DELETE(self):  # noqa: N802
        p = self._parts()
        if not (len(p) == 3 and p[:2] == ['api', 'aliases']):
            return self._json(404, {'error': 'not found'})
        if not self._authed():
            return self._json(401, {'error': 'unauthorized'})
        self._json(200, samba_alias_remove(p[2]))


def start_admin_server():
    if not ADMIN_PASSWORD:
        log.warning('admin page disabled - set SAMBA_ADMIN_PASSWORD')
        return
    srv = ThreadingHTTPServer(('0.0.0.0', ADMIN_PORT), AdminHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log.info('admin page on http://0.0.0.0:%s', ADMIN_PORT)

# ---------------------------------------------------------------- MCP auth (ASGI)

class BearerAuth:
    '''/health is open, everything else needs Authorization: Bearer <SAMBA_MCP_API_KEY>.'''

    def __init__(self, app):
        self.app = app

    async def _reply(self, send, status, body: bytes, extra=None):
        headers = [(b'content-type', b'application/json'), (b'content-length', str(len(body)).encode())] + (extra or [])
        await send({'type': 'http.response.start', 'status': status, 'headers': headers})
        await send({'type': 'http.response.body', 'body': body})

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http':
            if scope.get('path') == '/health':
                return await self._reply(send, 200, b'{"ok": true}')
            auth = next((v.decode('latin-1') for k, v in scope.get('headers', []) if k == b'authorization'), '')
            if not hmac.compare_digest(auth.encode(), ('Bearer ' + MCP_API_KEY).encode()):
                return await self._reply(send, 401, b'{"error": "unauthorized"}', [(b'www-authenticate', b'Bearer')])
        await self.app(scope, receive, send)


if __name__ == '__main__':
    import uvicorn

    if not os.path.exists(ALIASES_FILE):
        write_aliases({})
        log.info('created empty alias file %s', ALIASES_FILE)
    if not MCP_API_KEY:
        log.error('SAMBA_MCP_API_KEY is not set - refusing to start an unprotected MCP endpoint.')
        raise SystemExit(1)
    start_admin_server()
    log.info('MCP (streamable-http) on http://0.0.0.0:%s/mcp', MCP_PORT)
    uvicorn.run(BearerAuth(mcp.streamable_http_app()), host='0.0.0.0', port=MCP_PORT, log_level='info')
