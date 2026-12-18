"""Fetch Cisco security advisories (PSIRT openVuln API v2) for the fleet's NX-OS versions on Nexus 9000.

Run locally; the Cisco API credentials stay on your machine (environment variables or a prompt):
  $env:CISCO_CLIENT_ID = '...'; $env:CISCO_CLIENT_SECRET = '...'     # or leave unset and type them in
  python scripts/fetch_psirt.py            # or list versions: python scripts/fetch_psirt.py 9.3(9) 10.2(5)
  aws s3 cp data/psirt.json s3://nxos-syslog-data-220147487199/psirt/psirt.json

Output data/psirt.json (git-ignored, like the other Cisco-derived data):
  {"fetched": "...", "platform": "NEXUS9000", "versions": {"9.3(9)": [advisory, ...], ...}, "errors": {...}}
Only the stdlib is used, so no extra packages are needed.
"""
import datetime
import getpass
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TOKEN_URL = 'https://id.cisco.com/oauth2/default/v1/token'
BASE = 'https://apix.cisco.com/security/advisories/v2'
PLATFORM = 'NEXUS9000'          # platformAlias from GET /platforms?OSType=nxos
DEFAULT_VERSIONS = ['9.3(9)', '9.3(16)', '10.2(5)', '10.2(7)', '10.6(1)', '10.6(2)', '10.6(3)', '10.6(4)']   # versions on the pages
OUT = pathlib.Path(__file__).resolve().parents[1] / 'data/psirt.json'


def token():
    cid = os.environ.get('CISCO_CLIENT_ID') or input('Client ID: ').strip()
    sec = os.environ.get('CISCO_CLIENT_SECRET') or getpass.getpass('Client Secret: ').strip()
    # in CI both come from GitHub Actions secrets; locally from environment variables or a prompt
    body = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': cid,
                                   'client_secret': sec}).encode()
    req = urllib.request.Request(TOKEN_URL, data=body,
                                 headers={'Content-Type': 'application/x-www-form-urlencoded'})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)['access_token']


def get(path, tok, tries=4):
    """GET with retries: the API sometimes resets the connection in the middle of a large response."""
    req = urllib.request.Request(BASE + path, headers={'Authorization': f'Bearer {tok}',
                                                      'Accept': 'application/json'})
    for n in range(1, tries + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504) or n == tries:
                raise
            err = f'HTTP {e.code}'
        except (ConnectionError, TimeoutError, urllib.error.URLError) as e:
            if n == tries:
                raise
            err = type(e).__name__
        wait = 3 * n
        print(f'  {err}, retry {n}/{tries - 1} in {wait} s')
        time.sleep(wait)


def first_fixed(adv):
    """First fixed releases for Nexus 9000, from the per-platform data of the Software Checker."""
    out = []
    for p in adv.get('platforms') or []:
        if 'NEXUS 9000' in (p.get('name') or '').upper():
            out += [f.get('name') for f in p.get('firstFixes') or [] if f.get('name')]
    return sorted(set(out))


def slim(adv):
    """Keep what the page shows; drop the long HTML summary."""
    return {'id': adv.get('advisoryId'), 'title': adv.get('advisoryTitle'), 'sir': adv.get('sir'),
            'cvss': adv.get('cvssBaseScore'), 'cves': adv.get('cves') or [], 'bugs': adv.get('bugIDs') or [],
            'published': (adv.get('firstPublished') or '')[:10], 'updated': (adv.get('lastUpdated') or '')[:10],
            'url': adv.get('publicationUrl'), 'first_fixed': first_fixed(adv)}


PAGE = 5      # small pages: long single responses get reset by the network (WinError 10054)


def advisories(name, tok):
    """All advisories for one version spelling, page by page."""
    out, page = [], 1
    while True:
        q = urllib.parse.urlencode({'version': name, 'platformAlias': PLATFORM, 'pageIndex': page, 'pageSize': PAGE})
        got = get(f'/OSType/nxos?{q}', tok).get('advisories') or []
        out += got
        time.sleep(1)                          # the API allows 5 calls per second and 60 per minute
        if len(got) < PAGE or page >= 40:
            return out
        page += 1


def known_versions(tok):
    """Version names that Cisco Software Checker has for NX-OS (to find the exact spelling, e.g. 10.2(5)M)."""
    try:
        rows = get('/OS_version/OS_data?OSType=nxos', tok)
    except Exception as e:                    # noqa: BLE001 - only a hint, the fetch goes on without it
        print(f'  version list unavailable: {type(e).__name__}')
        return []
    rows = rows if isinstance(rows, list) else rows.get('value') or rows.get('versions') or []
    return sorted({r.get('nos_version') for r in rows if isinstance(r, dict) and r.get('nos_version')})


def main(versions):
    tok = token()
    old = json.loads(OUT.read_text()) if OUT.exists() else {}
    data = {'fetched': datetime.date.today().isoformat(), 'platform': PLATFORM, 'versions': {}, 'errors': {}}
    names = known_versions(tok)
    for v in versions:
        spell = [n for n in names if n == v or (n.startswith(v) and n[len(v):].isalpha())] or [v, v + 'M', v + 'F']
        if names and not any(n.startswith(v[:v.find('(')] if '(' in v else v) for n in names):
            print(f'  no {v.split("(")[0]}.x versions in the Software Checker list')
        for name in spell:
            try:
                advs = advisories(name, tok)
            except urllib.error.HTTPError as e:
                body = e.read()[:200].decode(errors='replace')
                data['errors'][v] = f'{name}: HTTP {e.code} {body}'
                if e.code == 406:
                    continue                    # not this spelling, try the next
                break
            except (ConnectionError, TimeoutError, urllib.error.URLError) as e:
                data['errors'][v] = f'{name}: {type(e).__name__}'
                break
            data['versions'][v] = [slim(a) for a in advs]   # stored under the page's spelling, e.g. 10.2(5)
            data['errors'].pop(v, None)
            print(f'{v}: {len(advs)} advisories' + (f' (as {name})' if name != v else ''))
            break
        if v not in data['versions']:
            if v in (old.get('versions') or {}):        # keep the last good result instead of losing it
                data['versions'][v] = old['versions'][v]
                data['errors'][v] += f' (kept data from {old.get("fetched")})'
            print(f'{v}: {data["errors"].get(v)}')
    if names:
        tens = [n for n in names if n.startswith(('10.2', '10.6'))]
        print('Software Checker has 10.2/10.6 as:', ', '.join(tens[:40]) or 'none')
    if old and old.get('versions') == data['versions'] and old.get('errors') == data['errors']:
        data['fetched'] = old.get('fetched', data['fetched'])   # nothing new: keep the file byte-identical,
        print('No change since', data['fetched'])                # so the model hash and the endpoint stay the same
    # always LF: a file written on Windows (CRLF) would differ byte-wise from the CI copy and trigger a redeploy
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding='utf-8', newline='\n')
    print(f'Wrote {OUT}')
    return 0 if data['versions'] else 1

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:] or DEFAULT_VERSIONS))
