#!/usr/bin/env python3
"""Process user fix reports (run from a Games.Database checkout).

Queue/Fixes/{hash}.json items come from the launcher's "Report a problem" menu:
  picture    -> validate the suggested image (or, when none was given, scrape one: Steam cover,
                then the Wikipedia article image) and set it when the game has no image
                or the report asks for a replacement
  name       -> add the suggested title to AlternateNames (a rename needs "Approved": true,
                which an admin sets by editing the queue file)
  description-> set Description (the text, or "steam" = the Steam store description for the game's appid)
  trailer    -> set `trailers` to the chosen YouTube / Steam video (validated)
  achievements -> fill achievementsUrl from the given https link, or from Steam (appid + STEAM_API_KEY)
  appid        -> set the entry's Steam appid (verified on Steam; never overwrites a different one); with MatchTitle the reported name is added as an alternate name of the confirmed game
  connection -> store {Exe, Template, Port} in the game's ConnectionFixes (template is re-validated)
Reports for unknown games are kept for a few runs, then dropped. Network errors never count.
"""
import glob
import html
import json
import os
import re
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enrich_game_metadata as meta  # noqa: E402

UA = 'GameOS-Fix-Queue/1.0 (https://github.com/Koriebonx98/Game.OS.Userdata)'
MAX_ATTEMPTS = 6
TEMPLATE_RE = re.compile(r'^[A-Za-z0-9 _\-+=.:/{}$]{1,120}$')
MAX_IMAGE_BYTES = 8 * 1024 * 1024


def norm(t):
    return re.sub(r'[^a-z0-9]+', '', (t or '').lower())


def http(url, method='GET', limit=None):
    req = urllib.request.Request(url, method=method, headers={'User-Agent': UA})
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = resp.read(limit) if limit else resp.read()
        return resp.headers.get('Content-Type', ''), body


def is_image(url):
    if not url.startswith('https://'):
        return False
    try:
        ctype, body = http(url, limit=MAX_IMAGE_BYTES)
    except Exception:
        return False
    return ctype.lower().startswith('image/') and len(body) > 1024


def scrape_image(entry, title):
    appid = entry.get('appid')
    if appid:
        url = f'https://cdn.akamai.steamstatic.com/steam/apps/{int(appid)}/library_600x900.jpg'
        if is_image(url):
            return url
    q = urllib.parse.quote(title + ' video game')
    _, raw = http('https://en.wikipedia.org/w/api.php?action=query&format=json&generator=search'
                  f'&gsrsearch={q}&gsrlimit=3&prop=pageimages&piprop=original')
    for pg in ((json.loads(raw).get('query') or {}).get('pages') or {}).values():
        src = (pg.get('original') or {}).get('source', '')
        if norm(re.sub(r'\s*\(.*?\)\s*$', '', pg.get('title', ''))) == norm(title) and is_image(src):
            return src
    return None


_platforms = {}


def load_platform(platform):
    # One shared copy per platform so several reports for the same file all land in the same write
    if platform not in _platforms:
        _platforms[platform] = _load_platform(platform)
    return _platforms[platform]


def _load_platform(platform):
    path = f'{platform}.Games.json'
    if not os.path.isfile(path):
        return None, None, None
    with open(path, encoding='utf-8') as fh:
        text = fh.read()
    data = json.loads(text)
    arr = data if isinstance(data, list) else data.get('Games') or data.get('games')
    return path, data, arr


def title_of(e):
    return (e.get('Title') or e.get('title') or e.get('Name') or '').strip()


BRANDS = ('disney pixar', 'disneys', 'disney', 'pixar', 'nickelodeon', 'nick', 'dreamworks', 'lucasfilm',
          'warner bros', 'wb games', 'marvels', 'dcs', 'tom clancys', 'sid meiers')
NOISE_RE = re.compile(r'\b(game of the year|goty|definitive|complete|deluxe|ultimate|premium|gold|standard|digital|'
                      r'collectors?|anniversary|remastered|remaster|enhanced|directors cut|legendary|special|launch|'
                      r'day one|edition|bundle|the video game|video game)\b')
ROMAN = {'ii': '2', 'iii': '3', 'iv': '4', 'vi': '6', 'vii': '7', 'viii': '8', 'ix': '9'}


def canon(t):
    """Same game despite brand prefixes ("Disney Pixar Cars"), "Game, The", editions, roman numerals (mirrors GameTitleMatcher.Key)."""
    t = (t or '').lower().replace('&', ' and ').replace("'", '').replace('\u2019', '')
    t = re.sub(r'^([^,:]+),\s*(the|a|an)\b(.*)$', r'\2 \1\3', t)
    w = [x for x in re.split(r'[^a-z0-9]+', t) if x]
    w = [ROMAN.get(x, '5' if x == 'v' and i else x) for i, x in enumerate(w)]
    again = True
    while again:
        again = False
        for b in BRANDS:
            p = b.split()
            if len(w) > len(p) and w[:len(p)] == p:
                w = w[len(p):]
                again = True
                break
    w = NOISE_RE.sub(' ', ' '.join(w)).split()
    return ''.join(x for x in w if x not in ('the', 'a', 'an'))


def find(arr, game, also=None):
    """Exact (alphanumeric) match first, then the canonical key; \'also\' is a second title to try (the one the user confirmed)."""
    for pass_ in (norm, canon):
        for want_src in [game] + ([also] if also else []):
            want = pass_(want_src)
            if not want:
                continue
            for e in arr:
                if isinstance(e, dict) and (pass_(title_of(e)) == want
                                            or want in {pass_(a) for a in e.get('AlternateNames') or []}):
                    return e
    return None


def apply(entry, item):
    kind = item.get('Kind')
    sug = (item.get('Suggestion') or '').strip()
    if kind == 'picture':
        if sug and not is_image(sug):
            return False, 'suggested picture is not a reachable https image'
        url = sug or scrape_image(entry, title_of(entry))
        if not url:
            return None, 'no picture found yet'
        entry['image'] = url
        return True, 'picture set'
    if kind == 'name':
        if not sug or len(sug) > 120:
            return False, 'bad name'
        if item.get('Approved') is True:
            alts = entry.setdefault('AlternateNames', [])
            old = title_of(entry)
            if old and old not in alts:
                alts.append(old)
            entry['Title'] = sug
        else:
            alts = entry.setdefault('AlternateNames', [])
            if sug not in alts:
                alts.append(sug)
        return True, 'name recorded'
    if kind == 'description':
        text = sug
        if sug.lower() == 'steam':
            appid = entry.get('appid') or item.get('AppId')
            if not appid:
                return False, 'game has no Steam appid'
            text = (meta.steam_details(appid) or {}).get('description', '')
        text = re.sub(r'\s+', ' ', html.unescape(text)).strip()[:500]
        if not text:
            return False, 'no description available'
        entry['Description'] = text
        return True, 'description set'
    if kind == 'trailer':
        url = meta.valid_trailer(sug)
        if not url:
            return False, 'trailer must be a YouTube video or a Steam video'
        entry['trailers'] = [url]
        return True, 'trailer set'
    if kind == 'achievements':
        if sug.startswith('https://'):
            entry['achievementsUrl'] = sug
            return True, 'achievements link set'
        appid = entry.get('appid') or item.get('AppId')
        key = os.environ.get('STEAM_API_KEY', '').strip()
        if not appid or not key:
            return False, 'needs a Steam appid and STEAM_API_KEY (hourly enrichment fills it when available)'
        ach = meta.steam_schema(appid, key)
        if not ach:
            return False, 'Steam has no achievements for this game'
        entry['achievementsUrl'] = meta.write_achievements(appid, ach)
        return True, 'achievements added'
    if kind == 'appid':
        try:
            appid = int(item.get('AppId') or 0)
        except (TypeError, ValueError):
            appid = 0
        if appid <= 0:
            return (True, 'alias recorded') if item.get('MatchTitle') else (False, 'bad appid')
        if (meta.steam_details(appid) or None) is None:
            return False, 'Steam has no such app'
        if entry.get('appid') and int(entry['appid']) != appid:
            return False, 'game already has a different appid (needs review)'
        entry['appid'] = appid
        return True, 'appid set'
    if kind == 'connection':
        tpl = (item.get('Template') or '').strip()
        exe = re.sub(r'\.exe$', '', os.path.basename((item.get('Exe') or '').replace('\\', '/')), flags=re.I).lower()
        if not exe or not TEMPLATE_RE.match(tpl) or not ('{IP}' in tpl.upper() or '$IP' in tpl.upper()):
            return False, 'unsafe connection template'
        fixes = [f for f in entry.setdefault('ConnectionFixes', []) if f.get('Exe') != exe]
        fixes.append({'Exe': exe, 'Type': (item.get('ClientType') or '')[:40], 'Template': tpl,
                      'Port': int(item.get('Port') or 0)})
        entry['ConnectionFixes'] = fixes
        return True, 'connection stored'
    return False, 'unknown kind'


def main():
    files = sorted(glob.glob('Queue/Fixes/*.json'))
    print(f'📥 {len(files)} fix report(s).')
    remove, dirty, applied = [], {}, 0
    for f in files:
        try:
            with open(f, encoding='utf-8') as fh:
                item = json.load(fh)
            platform = (item.get('Platform') or 'PC').strip()
            if not re.fullmatch(r'[A-Za-z0-9._ -]+', platform) or not (item.get('Game') or '').strip():
                raise ValueError('invalid report')
            path, data, arr = load_platform(platform)
            match_title = (item.get('MatchTitle') or '').strip()[:120]
            entry = find(arr, item['Game'], match_title) if arr is not None else None
            if entry is not None and match_title:
                alts = entry.setdefault('AlternateNames', [])
                game_name = item['Game'].strip()[:120]
                if game_name and game_name != title_of(entry) and game_name not in alts:
                    alts.append(game_name)
                    dirty[path] = (data, arr)
            if entry is None:
                item['Attempts'] = int(item.get('Attempts') or 0) + 1
                if item['Attempts'] >= MAX_ATTEMPTS:
                    remove.append(f)
                else:
                    with open(f, 'w', encoding='utf-8') as fh:
                        json.dump(item, fh, ensure_ascii=False)
                continue
            ok, why = apply(entry, item)
            print(f'{"✅" if ok else "⏳" if ok is None else "🗑️ "} {item["Game"]} ({item.get("Kind")}): {why}')
            if ok:
                dirty[path] = (data, arr)
                applied += 1
            if ok is not None:
                remove.append(f)
        except Exception as e:
            print(f'⚠️  {f}: {e}')
            if not isinstance(e, OSError):
                remove.append(f)
    for path, (data, _) in dirty.items():
        with open(path, 'w', encoding='utf-8', newline='\n') as fh:
            json.dump(data, fh, separators=(',', ':'), ensure_ascii=False)
    for f in remove:
        os.remove(f)
    os.makedirs('Queue/Fixes', exist_ok=True)
    open('Queue/Fixes/.gitkeep', 'a').close()
    print(f'📊 {applied} fix(es) applied')
    return 0


if __name__ == '__main__':
    sys.exit(main())
