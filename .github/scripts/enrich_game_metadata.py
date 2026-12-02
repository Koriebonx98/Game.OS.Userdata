#!/usr/bin/env python3
"""Fill missing images, descriptions, trailers and achievements in Games.Database (run from a checkout).

Runs hourly. For every game in the platform files that lacks one of these, a bounded number of
lookups is made per run (MAX_ENRICH_CALLS) so the whole database fills up over time:
  Steam games (entry has `appid`) -> Steam store API: cover, short description, trailer video;
                                     Steam Web API schema (needs STEAM_API_KEY) -> achievements.json
  other games                     -> Wikipedia description (same provider as the queue processor)
Only EMPTY fields are filled; nothing already in the database is overwritten. Games a provider has
nothing for are retried after RETRY_DAYS (state in Queue/enrich-state.json). The launcher reads the
database first and only falls back to Steam/Epic/etc. for what is still missing.

Also exports helpers used by process_fix_queue.py (steam_details, valid_trailer, write_achievements).
"""
import glob
import html
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import process_db_queue as q  # noqa: E402

UA = 'GameOS-Metadata-Enrich/1.0 (https://github.com/Koriebonx98/Game.OS.Userdata)'
MAX_ENRICH_CALLS = int(os.environ.get('MAX_ENRICH_CALLS', '150'))
RETRY_DAYS = int(os.environ.get('ENRICH_RETRY_DAYS', '7'))
STATE_PATH = 'Queue/enrich-state.json'
RAW_BASE = 'https://raw.githubusercontent.com/Koriebonx98/Games.Database/main'
MAX_IMAGE_BYTES = 8 * 1024 * 1024
STEAM_CDN = 'https://cdn.akamai.steamstatic.com/steam/apps'
YT_ID = re.compile(r'^[\w-]{11}$')


def http(url, limit=None):
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = resp.read(limit) if limit else resp.read()
        return resp.headers.get('Content-Type', ''), body


def http_json(url):
    return json.loads(http(url)[1])


def is_image(url):
    if not url.startswith('https://'):
        return False
    try:
        ctype, body = http(url, MAX_IMAGE_BYTES)
    except Exception:
        return False
    return ctype.lower().startswith('image/') and len(body) > 1024


def wikipedia_image(title):
    qtitle = urllib.parse.quote(title + ' video game')
    data = http_json('https://en.wikipedia.org/w/api.php?action=query&format=json&generator=search'
                     f'&gsrsearch={qtitle}&gsrlimit=3&prop=pageimages&piprop=original')
    for page in ((data.get('query') or {}).get('pages') or {}).values():
        bare = re.sub(r'\s*\(.*?\)\s*$', '', page.get('title', ''))
        image = (page.get('original') or {}).get('source', '')
        if q.norm(bare) == q.norm(title) and is_image(image):
            return image
    return None


def steam_details(appid):
    """{'description', 'trailers': [urls], 'highlighted': [names]} or None when Steam has no such game."""
    data = http_json(f'https://store.steampowered.com/api/appdetails?appids={int(appid)}&l=english')
    info = data.get(str(int(appid))) or {}
    d = info.get('data') if info.get('success') else None
    if not d:
        return None
    trailers = []
    for m in d.get('movies') or []:
        url = (m.get('mp4') or {}).get('max') or (m.get('webm') or {}).get('max') or ''
        if url.startswith('http'):
            trailers.append(url.replace('http://', 'https://'))
    return {
        'description': re.sub(r'\s+', ' ', html.unescape(d.get('short_description') or '')).strip()[:q.MAX_DESC],
        'trailers': trailers,
    }


def steam_schema(appid, key):
    if not key:
        return []
    data = http_json('https://api.steampowered.com/ISteamUserStats/GetSchemaForGame/v0002/'
                     f'?appid={int(appid)}&key={urllib.parse.quote(key)}&l=en')
    out = []
    for a in (((data.get('game') or {}).get('availableGameStats') or {}).get('achievements') or []):
        name = a.get('name')
        if name:
            out.append({'achievementId': name, 'name': a.get('displayName') or name,
                        'description': a.get('description') or '', 'iconUrl': a.get('icon') or None})
    return out


def valid_trailer(url):
    """A YouTube video (watch / youtu.be / embed / bare id) or an https video on Steam's CDN."""
    url = (url or '').strip()
    if YT_ID.match(url):
        return f'https://www.youtube.com/watch?v={url}'
    try:
        u = urllib.parse.urlparse(url)
    except ValueError:
        return None
    host = (u.hostname or '').lower()
    if u.scheme == 'https' and host in ('www.youtube.com', 'youtube.com', 'm.youtube.com'):
        vid = urllib.parse.parse_qs(u.query).get('v', [''])[0]
        if not vid and u.path.startswith('/embed/'):
            vid = u.path.split('/')[2] if len(u.path.split('/')) > 2 else ''
        return f'https://www.youtube.com/watch?v={vid}' if YT_ID.match(vid) else None
    if u.scheme == 'https' and host == 'youtu.be' and YT_ID.match(u.path.lstrip('/')):
        return f'https://www.youtube.com/watch?v={u.path.lstrip("/")}'
    if u.scheme == 'https' and host.endswith(('steamstatic.com', 'steamcdn-a.akamaihd.net')) \
            and u.path.lower().endswith(('.mp4', '.webm')):
        return url
    return None


def write_achievements(appid, achievements):
    """Writes Data/PC/Games/{appid}/achievements.json (never overwrites) and returns its raw URL."""
    d = os.path.join('Data', 'PC', 'Games', str(int(appid)))
    path = os.path.join(d, 'achievements.json')
    if not os.path.isfile(path):
        os.makedirs(d, exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as fh:
            json.dump(achievements, fh, indent=2, ensure_ascii=False)
            fh.write('\n')
    return f'{RAW_BASE}/Data/PC/Games/{int(appid)}/achievements.json'


def missing_fields(entry):
    miss = []
    if not entry.get('image'):
        miss.append('image')
    if not q.first(entry, ['Description', 'description']):
        miss.append('description')
    if entry.get('appid'):
        if not entry.get('trailers'):
            miss.append('trailer')
        if not q.first(entry, ['achievementsUrl', 'achievements_url']):
            miss.append('achievements')
    return miss


def enrich_steam(entry, key):
    appid = int(entry['appid'])
    miss = missing_fields(entry)
    changed = []
    details = steam_details(appid)
    if details is None:
        return changed
    if 'description' in miss and details['description']:
        entry['Description'] = details['description']
        changed.append('description')
    if 'trailer' in miss and details['trailers']:
        entry['trailers'] = [details['trailers'][0]]
        changed.append('trailer')
    if 'image' in miss:
        for name in ('library_600x900.jpg', 'header.jpg'):
            url = f'{STEAM_CDN}/{appid}/{name}'
            if is_image(url):
                entry['image'] = url
                changed.append('image')
                break
    if 'achievements' in miss and key:
        ach = steam_schema(appid, key)
        if ach:
            entry['achievementsUrl'] = write_achievements(appid, ach)
            changed.append('achievements')
    return changed


def enrich_other(entry, platform):
    missing = missing_fields(entry)
    if not any(field in missing for field in ('description', 'image')):
        return []
    title = q.entry_title(entry)
    meta = q.wikipedia_provider({'Title': title}, platform) if title else None
    changed = []
    if 'description' in missing and meta and meta.get('Description'):
        entry['Description'] = meta['Description']
        changed.append('description')
        if meta.get('StorePageUrl') and not q.first(entry, ['StorePageUrl', 'store_page_url']):
            entry['StorePageUrl'] = meta['StorePageUrl']
    if 'image' in missing and title:
        image = wikipedia_image(title)
        if image:
            entry['image'] = image
            changed.append('image')
    return changed


def load_state():
    try:
        with open(STATE_PATH, encoding='utf-8') as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def main():
    key = os.environ.get('STEAM_API_KEY', '').strip()
    state = load_state()
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=RETRY_DAYS)
    calls, filled = 0, 0
    candidates = []
    for f in sorted(glob.glob('*.Games.json')):
        platform = os.path.basename(f)[:-len('.Games.json')]
        path, text, data, arr = q.load_platform(platform)
        if arr is None:
            continue
        for e in arr:
            if not isinstance(e, dict):
                continue
            miss = missing_fields(e)
            if not miss:
                continue
            tag = f'{platform}|{e.get("appid") or q.norm(q.entry_title(e))}'
            tried = state.get(tag)
            if tried and datetime.fromisoformat(tried) > cutoff:
                continue
            # games missing the most (and Steam games, which are cheap) go first
            candidates.append((0 if e.get('appid') else 1, -len(miss), tag, platform, e, (path, text, data)))
    candidates.sort(key=lambda c: c[:3])
    print(f'🔎 {len(candidates)} game(s) with missing metadata; budget {MAX_ENRICH_CALLS} lookup(s).')

    touched = {}
    for _, _, tag, platform, entry, src in candidates:
        if calls >= MAX_ENRICH_CALLS:
            break
        calls += 1
        try:
            changed = enrich_steam(entry, key) if entry.get('appid') else enrich_other(entry, platform)
        except Exception as ex:
            print(f'⚠️  {tag}: {ex}')
            continue  # network errors are not remembered, so the game is retried next run
        if changed:
            filled += 1
            touched[src[0]] = src
            print(f'✅ {q.entry_title(entry)} ({platform}): {", ".join(changed)}')
            q.write_game_folder(platform, entry, refresh=True)
        if not changed or missing_fields(entry):
            state[tag] = now.isoformat()
        time.sleep(0.8)

    for path, text, data in touched.values():
        q.save_platform(path, text, data)
    os.makedirs('Queue', exist_ok=True)
    with open(STATE_PATH, 'w', encoding='utf-8', newline='\n') as fh:
        json.dump({k: v for k, v in state.items() if datetime.fromisoformat(v) > cutoff}, fh, separators=(',', ':'))
    print(f'📊 {filled} game(s) enriched, {calls} lookup(s) made.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
