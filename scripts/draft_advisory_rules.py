"""Find security advisories that have no applicability rule yet and draft one for each.

Run in CI after the weekly PSIRT refresh:
    python scripts/draft_advisory_rules.py                 # report only (GitHub warnings in the CI log)
    python scripts/draft_advisory_rules.py --issues        # also open one GitHub issue per advisory

For each advisory in data/psirt.json without a rule in src/advisories.py, the script downloads the public
advisory page, reads its "Vulnerable Products" section and drafts a rule from the CLI check Cisco shows
there ('show feature | include nxapi' -> needs 'feature nxapi'). The draft is only a starting point: a person
reads the advisory and adds the rule to RULES. Until then the page marks the advisory "check".

Issues are created with the GitHub CLI (`gh`, preinstalled on GitHub runners; needs GH_TOKEN). An advisory
that already has an issue (open or closed) gets no new one. The issue holds the CLI commands and the
draft line, not advisory text.
"""
import argparse
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src'))
from advisories import advisory_text, draft_rule, draft_rule_code, rule_for  # noqa: E402

LABEL = 'advisory-rule'


def missing(psirt):
    """{advisory id: (advisory, [versions it is listed for])} for advisories without a rule."""
    out = {}
    for ver, advs in (psirt.get('versions') or {}).items():
        for a in advs:
            if rule_for(a.get('id', '')) is None:
                out.setdefault(a['id'], (a, []))[1].append(ver)
    return out


def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'nxos-syslog-mlops/1.0 (advisory rule drafts)'})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode('utf-8', 'replace')


def issue_body(a, versions, kind, detail, cmds, error=''):
    lines = [f"Advisory **{a['id']}** ({a.get('sir')}) has no applicability rule, so the upgrade page marks it \"check\".",
             '', f"- Advisory: {a.get('url')}", f"- Listed for NX-OS: {', '.join(sorted(versions))}",
             f"- First fixed: {', '.join(a.get('first_fixed') or []) or 'not listed'}", '']
    if error:
        lines += [f"The advisory page could not be read ({error}); write the rule by hand.", '']
    else:
        lines += ['CLI checks found in "Vulnerable Products":', '']
        lines += [f"    {c}" for c in cmds] or ['    (none)']
        lines += ['', f"Draft ({kind}):", '', '```python', draft_rule_code(a['id'], kind, detail), '```', '']
    lines += ['Steps: read the advisory, add or fix the rule in `RULES` (src/advisories.py), add the case to gate test U '
              'when the rule is new, close this issue.']
    return '\n'.join(lines)


def has_issue(adv_id):
    r = subprocess.run(['gh', 'issue', 'list', '--label', LABEL, '--state', 'all', '--search', f'{adv_id} in:title',
                        '--json', 'number'], capture_output=True, text=True, check=True)
    return bool(json.loads(r.stdout or '[]'))


def open_issue(adv_id, body):
    subprocess.run(['gh', 'label', 'create', LABEL, '--color', 'd93f0b', '--force',
                    '--description', 'Security advisory without an applicability rule'],
                   capture_output=True, text=True)
    subprocess.run(['gh', 'issue', 'create', '--label', LABEL, '--title', f'Applicability rule for {adv_id}',
                    '--body', body], check=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--psirt', default=str(ROOT / 'data/psirt.json'))
    ap.add_argument('--issues', action='store_true', help='open GitHub issues (needs gh and GH_TOKEN)')
    args = ap.parse_args()
    try:
        psirt = json.loads(Path(args.psirt).read_text(encoding='utf-8'))
    except FileNotFoundError:
        print('No psirt.json: nothing to check')
        return 0
    todo = missing(psirt)
    if not todo:
        print('Every advisory has an applicability rule')
        return 0
    for adv_id, (a, versions) in sorted(todo.items()):
        kind, detail, cmds, err = 'unknown', '', [], ''
        try:
            kind, detail, cmds = draft_rule(advisory_text(fetch(a['url'])))
        except Exception as e:  # noqa: BLE001 - a page we cannot read still gets an issue
            err = type(e).__name__
        print(f"::warning::No applicability rule for {adv_id} ({a.get('sir')}, {', '.join(sorted(versions))}); "
              f"draft: {kind} {detail}".rstrip())
        if args.issues and os.environ.get('GH_TOKEN'):
            if has_issue(adv_id):
                print(f'  issue already exists for {adv_id}')
            else:
                open_issue(adv_id, issue_body(a, versions, kind, detail, cmds, err))
                print(f'  issue opened for {adv_id}')
    return 0       # never fails the build: a missing rule means "check" on the page, not a wrong answer


if __name__ == '__main__':
    sys.exit(main())
