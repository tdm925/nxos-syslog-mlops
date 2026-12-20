"""Summary of the feedback sent from the pages (POST /v1/feedback -> s3://nxos-syslog-feedback-<account>/feedback/).

    aws s3 sync s3://nxos-syslog-feedback-<account>/feedback/ feedback/ --profile nxos-deployer
    python scripts/feedback_report.py feedback/

feedback/ is in .gitignore: comments can name customer details by mistake, so they never go into the public repo.
"""
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def load(folder):
    out = []
    for p in sorted(Path(folder).glob('*')):
        if p.is_file():
            try:
                rec = json.loads(p.read_text(encoding='utf-8'))
                fb = rec.get('feedback') or {}
                fb['_time'] = datetime.fromtimestamp(rec.get('received_ms', 0) / 1000, timezone.utc)
                fb['_key'] = rec.get('api_key_id', '')
                out.append(fb)
            except (ValueError, OSError):
                print(f'skipped {p.name}: not JSON')
    return sorted(out, key=lambda f: f['_time'])


def main(folder='feedback'):
    fbs = load(folder)
    if not fbs:
        print('No feedback yet')
        return
    print(f"{len(fbs)} answers, {fbs[0]['_time']:%Y-%m-%d} – {fbs[-1]['_time']:%Y-%m-%d}, "
          f"{len({f['_key'] for f in fbs})} API keys\n")
    for page in ('log', 'upgrade'):
        mine = [f for f in fbs if f.get('page') == page]
        if not mine:
            continue
        kinds = Counter(f['kind'] for f in mine)
        ok = kinds.get('correct', 0)
        print(f"{page}: {len(mine)} answers, {ok} correct ({100 * ok // len(mine)}%) · " +
              ', '.join(f'{k} {n}' for k, n in kinds.most_common() if k != 'correct'))
        by_model = Counter(f.get('model_version', '?') for f in mine)
        print('  by model: ' + ', '.join(f'{m} {n}' for m, n in by_model.most_common()))
        items = Counter(f['item'] for f in mine if f.get('item') and f['kind'] != 'correct')
        if items:
            print('  most reported: ' + ', '.join(f'{i} ×{n}' for i, n in items.most_common(10)))
    print('\nProblems reported (newest first):')
    for f in reversed([f for f in fbs if f['kind'] != 'correct']):
        print(f"- {f['_time']:%Y-%m-%d} {f.get('page')} {f['kind']} {f.get('item', '')} "
              f"[{f.get('model_version', '')}, NX-OS {f.get('nxos_version', '?')}] {f.get('comment', '')}".rstrip())


if __name__ == '__main__':
    main(*sys.argv[1:2])
