"""Aggregates switch-log-queue/<user>/<titleId>__<hash>.json (private data repo), the same way the
compatibility votes are aggregated, and writes the result to Koriebonx98/Games.Database:

  Data/Nintendo - Switch/Games/<titleId>/observed.json     report shapes + samples (already-known shapes are skipped)
  Data/Nintendo - Switch/Games/<titleId>/Achievement.json  auto-generated achievements are merged in (never overwritten)

Auto achievements use AchievementId "report:<room>[?key=value&key=value]"; the launcher unlocks them
when a matching play report appears in the Ryujinx log. Processed queue files are deleted.
"""
import base64, json, os, re, sys, urllib.error, urllib.parse, urllib.request

PRIV = 'https://api.github.com/repos/Koriebonx98/Game.OS.Private.Data'
GDB = 'https://api.github.com/repos/Koriebonx98/Games.Database'
def hdr(t): return {'Authorization': 'Bearer ' + t, 'Accept': 'application/vnd.github+json', 'User-Agent': 'gameos-switch-log'}
HINTS = ('stage', 'complete', 'clear', 'result', 'event', 'unlock', 'get_', 'collect', 'achievement', 'mission', 'demo')
SKIP = ('settings', 'audio', 'play_mode', 'option', 'config')
KEYS = re.compile(r'(_id|_no|_num|_index|_type)$')


def call(url, h, method='GET', body=None):
    req = urllib.request.Request(url, method=method, headers=h, data=json.dumps(body).encode() if body else None)
    with urllib.request.urlopen(req, timeout=60) as r:
        t = r.read()
        return json.loads(t) if t else {}


def read(base, h, path):
    try:
        f = call(f'{base}/contents/{urllib.parse.quote(path)}', h)
        return json.loads(base64.b64decode(f['content'])), f['sha']
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None, None
        raise


def write(base, h, path, data, msg, sha):
    body = {'message': msg, 'content': base64.b64encode(json.dumps(data, indent=2).encode()).decode()}
    if sha:
        body['sha'] = sha
    call(f'{base}/contents/{urllib.parse.quote(path)}', h, 'PUT', body)


def pretty(s):
    return re.sub(r'\s+', ' ', re.sub(r'(?<=[a-z0-9])(?=[A-Z])', ' ', s.replace('_', ' '))).strip().title()


def rules_for(room, data):
    """Yield (apiName, name, description) for one report sample."""
    if any(k in room.lower() for k in SKIP) or not any(k in room.lower() for k in HINTS):
        return
    yield f'report:{room}', pretty(room), f'Trigger {room.replace("_", " ")}'
    conds = {k: v for k, v in data.items() if KEYS.search(k) and isinstance(v, int) and 0 <= v < 1000}
    if conds:
        q = '&'.join(f'{k}={conds[k]}' for k in sorted(conds))
        label = ', '.join(f'{pretty(k)} {conds[k]}' for k in sorted(conds))
        yield f'report:{room}?{q}', f'{pretty(room)}: {label}', f'{pretty(room)} ({label})'


def item(n, api, desc, order):
    return {'Name': n, 'ApiName': api, 'Description': desc, 'UrlUnlocked': 'Empty', 'DateUnlocked': '0001-01-01T00:00:00',
            'IsHidden': False, 'Percent': 100.0, 'CategoryOrder': order, 'CategoryIcon': '', 'Category': 'Discovered',
            'ParentCategory': 'Auto', 'CategoryRpcs3': '', 'NoRarety': False}


def main():
    if not os.environ.get('DATA_REPO_TOKEN'):
        print('DATA_REPO_TOKEN not set'); sys.exit(1)
    PH = hdr(os.environ['DATA_REPO_TOKEN'])
    GH = hdr(os.environ['GAMES_DB_TOKEN']) if os.environ.get('GAMES_DB_TOKEN') else None
    if not GH:
        print('GAMES_DB_TOKEN not set'); sys.exit(1)
    try:
        users = [u for u in call(f'{PRIV}/contents/switch-log-queue', PH) if u['type'] == 'dir']
    except urllib.error.HTTPError as e:
        if e.code == 404:
            print('Nothing queued.'); return
        raise

    games = {}  # titleId -> {'title', 'files': [(path, sha)], 'reports': [(user, room, data)]}
    for u in users:  # the directory name is the trusted uploader
        for f in call(f'{PRIV}/contents/switch-log-queue/{u["name"]}', PH):
            m = re.match(r'^([A-Za-z0-9]{1,32})__[0-9a-f]+\.json$', f['name'])
            g = games.setdefault(m.group(1), {'title': '', 'files': [], 'reports': []}) if m else None
            q, sha = read(PRIV, PH, f['path'])
            if g is None or not isinstance(q, dict):
                call(f'{PRIV}/contents/{urllib.parse.quote(f["path"])}', PH, 'DELETE', {'message': 'Drop invalid queue file', 'sha': f['sha']})
                continue
            g['title'] = g['title'] or str(q.get('title', ''))[:120]
            g['files'].append((f['path'], sha))
            for rep in (q.get('reports') or [])[:60]:
                if isinstance(rep, dict) and isinstance(rep.get('data'), dict) and re.fullmatch(r'[a-z0-9_]{1,64}', str(rep.get('room', ''))):
                    g['reports'].append((u['name'].lower(), rep['room'], rep['data']))

    for tid, g in games.items():
        base = f'Data/Nintendo - Switch/Games/{tid}'
        obs, osha = read(GDB, GH, base + '/observed.json')
        obs = obs if isinstance(obs, dict) else {'titleId': tid, 'title': g['title'], 'rooms': {}}
        ach, asha = read(GDB, GH, base + '/Achievement.json')
        if not isinstance(ach, dict):
            ach = {'Items': [], 'ItemsStats': [], 'ShowStats': False, 'IsEmulators': False, 'IsManual': False, 'IsIgnored': False,
                   'RAgameID': 0, 'DateLastRefresh': '0001-01-01T00:00:00', 'Id': tid, 'Name': g['title']}
        have = {i.get('ApiName') for i in ach.get('Items', []) if isinstance(i, dict)}
        added = 0
        for user, room, data in g['reports']:
            shape = ','.join(sorted(data))
            entry = obs['rooms'].setdefault(room, {'shapes': {}})['shapes']
            new_shape = shape not in entry
            if new_shape:
                entry[shape] = {'sample': data, 'firstSeenFrom': user}
            for api, name, desc in rules_for(room, data):
                if api in have:
                    continue  # already known: skip
                ach.setdefault('Items', []).append(item(name, api, desc, len(ach['Items']) + 1))
                have.add(api); added += 1
        write(GDB, GH, base + '/observed.json', obs, f'Observed Switch reports: {g["title"] or tid}', osha)
        if added:
            write(GDB, GH, base + '/Achievement.json', ach, f'Auto-discovered {added} Switch achievement(s): {g["title"] or tid}', asha)
        for path, sha in g['files']:
            call(f'{PRIV}/contents/{urllib.parse.quote(path)}', PH, 'DELETE', {'message': 'Processed switch log queue file', 'sha': sha})
        print(f'✅ {g["title"] or tid}: +{added} achievements')


def process_titles():
    """switch-title-queue/<user>/<TITLEID>.json -> Switch.Games.json {Title, TitleID} (skips known IDs)."""
    PH, GH = hdr(os.environ['DATA_REPO_TOKEN']), hdr(os.environ['GAMES_DB_TOKEN'])
    try:
        users = [u for u in call(f'{PRIV}/contents/switch-title-queue', PH) if u['type'] == 'dir']
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return
        raise
    found, files = {}, []
    for u in users:
        for f in call(f'{PRIV}/contents/switch-title-queue/{u["name"]}', PH):
            q, _ = read(PRIV, PH, f['path'])
            files.append(f)
            m = re.fullmatch(r'([0-9A-F]{16})\.json', f['name'])
            title = str(q.get('title', '')).strip()[:120] if isinstance(q, dict) else ''
            if m and title:
                found.setdefault(m.group(1), title)
    if not found:
        return
    db, sha = read(GDB, GH, 'Switch.Games.json')
    db = db if isinstance(db, list) else []
    known = {str(g.get('TitleID', '')).upper() for g in db if isinstance(g, dict)}
    new = {k: v for k, v in found.items() if k not in known}
    if new:
        db.extend({'Title': v, 'TitleID': k} for k, v in sorted(new.items()))
        write(GDB, GH, 'Switch.Games.json', db, f'Add {len(new)} Switch title(s) seen in emulator logs', sha)
    for f in files:
        call(f['url'], PH, 'DELETE', {'message': 'Processed switch title queue file', 'sha': f['sha']})
    print(f'✅ titles: +{len(new)} new, {len(found) - len(new)} already known')


main()
process_titles()
