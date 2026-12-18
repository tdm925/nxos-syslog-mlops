"""Merge manual Cisco Bug Search Tool checks (CSV) into the bug KB.

CSV columns: bug_id, status, severity, affected_releases, fixed_releases[, products]
(releases space-separated; status 'NOT_ENTITLED' = page not visible to our CCO, skipped).
The CSV and the KB hold Cisco data: keep both out of git (private bucket only).

    python scripts/apply_bst.py data/bst-check.csv data/nxos-bugs-kb.json 2026-12-18
"""
import csv
import json
import re
import sys

csv_path, kb_path, checked = sys.argv[1], sys.argv[2], sys.argv[3]
kb = json.load(open(kb_path, encoding='utf-8'))
by_id = {b['id']: b for b in kb['bugs']}
n = 0
for r in csv.DictReader(open(csv_path, encoding='utf-8-sig')):
    st = (r.get('status') or '').strip()
    b = by_id.get(r['bug_id'])
    if not st or st == 'NOT_ENTITLED' or b is None:
        continue
    m = re.match(r'(Duplicate)(?: of (CSC\w+))?', st)
    bst = {'status': m.group(1) if m else st,
           'severity': int(r['severity']) if (r.get('severity') or '').strip().isdigit() else None,
           'affected': (r.get('affected_releases') or '').split(),
           'fixed': (r.get('fixed_releases') or '').split(),
           'checked': checked}
    if m and m.group(2):
        bst['duplicate_of'] = m.group(2)
    if (r.get('products') or '').strip():
        bst['platform'] = r['products'].strip()
    b['bst'] = bst
    n += 1
with open(kb_path, 'w', encoding='utf-8', newline='\n') as f:
    json.dump(kb, f, ensure_ascii=False, indent=1)
print(f'{n} bugs updated from {csv_path}')
