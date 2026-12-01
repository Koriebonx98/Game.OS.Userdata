"""Processes switch-log-queue/<user>/<titleId>__<hash>.json from the private data repo.

For each de-identified play report:
  * skips shapes (room + field names) already recorded in 'Switch Ach/Observed/<titleId>.json'
  * records new shapes with up to 3 sample payloads, so achievement rules can be written for them
  * adds code-like strings (e.g. Gu_SomeCourse) missing from Translate.txt under an Auto-discovered section
  * flags rooms that look achievement-capable (stage/complete/clear/result/event) in the 'candidates' list
Processed queue files are deleted. The workflow commits the resulting changes to the repository.
"""
import base64, json, os, re, sys, urllib.error, urllib.parse, urllib.request

PRIV = 'https://api.github.com/repos/Koriebonx98/Game.OS.Private.Data'
HDR = {'Authorization': 'Bearer ' + os.environ.get('DATA_REPO_TOKEN', ''),
       'Accept': 'application/vnd.github+json', 'User-Agent': 'gameos-switch-log'}
ROOT = os.path.join(os.getcwd(), 'Switch Ach')
OBS = os.path.join(ROOT, 'Observed')
TRANSLATE = os.path.join(ROOT, 'Translate.txt')
HINTS = ('stage', 'complete', 'clear', 'result', 'event', 'unlock', 'get_', 'collect', 'achievement', 'mission')
CODE = re.compile(r'^[A-Z][A-Za-z0-9]*_[A-Za-z0-9_]{2,}$')


def call(url, method='GET', body=None):
    req = urllib.request.Request(url, method=method, headers=HDR,
                                 data=json.dumps(body).encode() if body else None)
    with urllib.request.urlopen(req, timeout=60) as r:
        t = r.read()
        return json.loads(t) if t else {}


def listdir(path):
    try:
        return call(f'{PRIV}/contents/{urllib.parse.quote(path)}')
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return []
        raise


def strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from strings(v)


def pretty(code):
    name = code.split('_', 1)[1]
    return re.sub(r'(?<=[a-z0-9])(?=[A-Z])', ' ', name.replace('_', ' ')).strip()


def main():
    if not HDR['Authorization'].split(' ')[1]:
        print('DATA_REPO_TOKEN not set'); sys.exit(1)
    os.makedirs(OBS, exist_ok=True)
    translate = open(TRANSLATE, encoding='utf-8').read() if os.path.exists(TRANSLATE) else ''
    known_codes = set(re.findall(r'^\s*([^#=\n][^=\n]*?)\s*=', translate, re.M))
    new_codes = {}
    processed = []
    changed = False

    for udir in listdir('switch-log-queue'):
        if udir.get('type') != 'dir':
            continue
        user = udir['name']
        for f in listdir(udir['path']):
            m = re.match(r'^([A-Za-z0-9]+)__[0-9a-f]+\.json$', f['name'])
            if not m:
                processed.append(f); continue
            title_id = m.group(1)
            try:
                payload = json.loads(base64.b64decode(call(f['url'])['content']))
            except Exception as e:
                print('skip', f['path'], e); processed.append(f); continue
            path = os.path.join(OBS, title_id + '.json')
            obs = json.load(open(path, encoding='utf-8')) if os.path.exists(path) else \
                {'titleId': title_id, 'title': payload.get('title', ''), 'rooms': {}, 'candidates': []}
            for rep in payload.get('reports', [])[:60]:
                room, data = str(rep.get('room', ''))[:64], rep.get('data')
                if not room or not isinstance(data, dict):
                    continue
                shape = ','.join(sorted(data.keys()))
                entry = obs['rooms'].setdefault(room, {'shapes': {}})
                if shape in entry['shapes']:
                    continue  # already known
                entry['shapes'][shape] = {'samples': [data], 'firstSeenFrom': user}
                if any(h in room.lower() for h in HINTS) and room not in obs['candidates']:
                    obs['candidates'].append(room)
                changed = True
                for s in strings(data):
                    if CODE.match(s) and s not in known_codes and s not in new_codes:
                        new_codes[s] = pretty(s)
            json.dump(obs, open(path, 'w', encoding='utf-8'), indent=2, ensure_ascii=False)
            processed.append(f)

    if new_codes:
        block = '\n## "Auto-discovered" ##\n' + ''.join(f'{k} = {v}\n' for k, v in sorted(new_codes.items())) + \
                '## End of: "Auto-discovered" ##\n'
        with open(TRANSLATE, 'a', encoding='utf-8') as fh:
            fh.write(block)
        changed = True

    for f in processed:
        try:
            call(f['url'], 'DELETE', {'message': 'Processed switch log queue file', 'sha': f['sha']})
        except Exception as e:
            print('could not delete', f['path'], e)
    print('changed' if changed else 'no changes', len(processed), 'files')
    open(os.environ.get('GITHUB_OUTPUT', os.devnull), 'a').write(f'changed={"true" if changed else "false"}\n')


main()
