"""SageMaker inference handlers for the NX-OS syslog matcher.

The model artifact holds catalog.json (data) plus this code. The TF-IDF index is
built from the catalog when the container starts, so the artifact does not
depend on the scikit-learn version used on the developer machine.

Request (application/json):
    {"text": "<pasted log fragment>", "k": 3}   - wrapped lines are re-joined, a summary is added
    optional "version": "9.3(16)" and "model": "N9K-C93180YC-FX" - add possibly related Cisco bugs
    (the version can also be found in the text, e.g. "NXOS: version 9.3(16)" from show version)
    {"lines": ["<syslog line or free text>", ...], "k": 3}   - one match per line (v1 behaviour)
    {"mode": "upgrade", "version": "9.3(9)", "target": "9.3(16)", "text": "<show running-config>"}
        - security advisories for the version, sorted by the configuration (src/advisories.py)
Response (application/json): {"model_version": "...", "results": [<match>, ...], "summary": {...}}
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from matcher import Matcher  # noqa: E402
from summarize import split_records, apply_curated, summarize, is_ok, classify_kernel, is_routine_kernel, version_from_text, classify_nocode, classify_sysmsg, classify_ios, detect_platform, adjust_unknown_code, obfl_facts, obfl_notes, psirt_summary, neighbor_context, annotate_neighbors, is_running_config, split_event_history, CODE_ANY_RE  # noqa: E402
from docs import DocsIndex  # noqa: E402
from matcher import split_line, normalize  # noqa: E402
from bugs import BugMatcher  # noqa: E402
from advisories import upgrade_report, vkey  # noqa: E402

PANIC_RE = re.compile(r'(Panic#\d+)[^\n]*|STACK TRACE GENERATED AT ([^\n]+)', re.I)
VERSION_RE = re.compile(r'^\d+\.\d+\(\d+[a-z]?\)$')
MODEL_RE = re.compile(r'^N9K-C9[0-9A-Z]+-[A-Z0-9]+$')
MODEL_IN_TEXT = re.compile(r'\bN9K-C9[0-9A-Z]+-[A-Z0-9]+\b', re.I)

LOW_CONFIDENCE = float(os.environ.get('LOW_CONFIDENCE', '0.30'))


def model_fn(model_dir):
    with open(os.path.join(model_dir, 'catalog.json')) as f:
        catalog = json.load(f)
    meta_path = os.path.join(model_dir, 'model_meta.json')
    meta = json.load(open(meta_path)) if os.path.exists(meta_path) else {}
    bugs_path = os.path.join(model_dir, 'bugs.json')
    bugs = BugMatcher.load(bugs_path) if os.path.exists(bugs_path) else None
    psirt_path = os.path.join(model_dir, 'psirt.json')
    psirt = json.load(open(psirt_path)) if os.path.exists(psirt_path) else None
    docs_path = os.path.join(model_dir, 'docs_index.json.gz')     # Cisco guides 9.3/10.2/10.6 (private index)
    docs = DocsIndex(docs_path) if os.path.exists(docs_path) else None
    return {'matcher': Matcher(catalog), 'bugs': bugs, 'meta': meta, 'psirt': psirt, 'docs': docs}


def input_fn(body, content_type):
    if content_type != 'application/json':
        raise ValueError(f'Unsupported content type: {content_type}')
    data = json.loads(body)
    if data.get('warmup'):                 # keep-warm ping from the scheduler (terraform/warmup.tf): no work, no log
        return {'warmup': True}
    if data.get('mode') == 'upgrade':      # configuration text is read in memory only, never stored or logged
        version, target, model = (str(data.get(k) or '').strip() for k in ('version', 'target', 'model'))
        return {'mode': 'upgrade', 'text': str(data.get('text') or '')[:2_000_000],
                'version': version if VERSION_RE.match(version) else '',
                'target': target if VERSION_RE.match(target) else '',
                'model': model.upper() if MODEL_RE.match(model.upper()) else ''}
    raw = data.get('text') or ''
    facts = obfl_facts(raw) if re.search(r'OBFL|Panic#|Card Uptime Record|Boot History Record', raw) else {}
    # version seen in the paste: 'show version' / image name, else the last boot in the OBFL boot history
    log_version = version_from_text(raw) or (facts.get('boots') or {}).get('last_version', '')
    version = str(data.get('version') or '').strip()
    version_note = ''
    if not VERSION_RE.match(version):
        version = log_version
    elif log_version and log_version != version:
        version_note = (f'The pasted text shows NX-OS {log_version}, but bugs and advisories are listed for the '
                        f'selected {version}. Choose "from the text" to use the version in the log.')
    model = str(data.get('model') or '').strip().upper()
    model = model if MODEL_RE.match(model) else ''
    if not model:                       # e.g. "On N9K-C93240YC-FX2 (LEAF-01) we see ..." in the pasted text
        m = MODEL_IN_TEXT.search(data.get('text') or '')
        model = m.group(0).upper() if m else ''
    if isinstance(data.get('text'), str):
        lines = split_records(data['text'], limit=5000)   # routine kernel lines do not count toward MAX_RECORDS
    else:
        lines = data.get('lines') or ([data['line']] if 'line' in data else [])
        lines = [l for l in lines if isinstance(l, str) and l.strip()][:200]
    if not lines:
        raise ValueError('Provide "text": "..." or "lines": [..]')
    panic = {k: v for k, v in (('id', re.search(r'Panic#\d+', raw)), ('at', re.search(r'STACK TRACE GENERATED AT\s+([^\n]+)', raw)))
             if v}
    panic = {k: (v.group(1) if k == 'at' else v.group(0)).strip() for k, v in panic.items()}
    if panic:
        panic['parts'] = sorted({int(x) for x in re.findall(r'Panic#\d+\s+Part(\d+)', raw, re.I)})
    return {'lines': lines, 'k': int(data.get('k', 3)), 'version': version, 'model': model, 'panic': panic,
            'facts': facts, 'neighbors': neighbor_context(raw), 'version_note': version_note}


MAX_RECORDS = 200   # different messages matched against the catalog per request (repeats are matched once)


def message_key(line):
    """Same code and same text up to numbers, interfaces and addresses -> same message."""
    code, _, _, msg = split_line(line)
    return (code or '', normalize(msg))


def predict_fn(req, model):
    """Answer the request and write one line of counts to the container log (CloudWatch metric filters read it)."""
    if req.get('warmup'):
        return {'model_version': model['meta'].get('version', 'dev'), 'warmup': True}
    t0 = time.perf_counter()
    res = _predict(req, model)
    if model['meta'].get('edition') == 'public':
        res = public_view(res)
    log_metrics(req, res, (time.perf_counter() - t0) * 1000)
    return res


SMR_LIST = ('https://www.cisco.com/c/en/us/support/switches/nexus-9000-series-switches/'
            'products-system-message-guides-list.html')


def _smr_title(source):
    """'nxos-routing-10.4(4)M' -> 'NX-OS System Routing Messages Reference, Release 10.4(4)M'"""
    m = re.match(r'nxos-(routing-)?(.+)$', source or '')
    if not m:
        return 'Cisco NX-OS System Messages Reference'
    return f"NX-OS System {'Routing ' if m.group(1) else ''}Messages Reference, Release {m.group(2)}"


def public_view(res):
    """Public edition: keep our own texts (curated rules, themes, advice), facts (code, severity, message format,
    counts, times), bugs from release notes and advisories; replace Cisco System Messages Reference texts with a
    link to the reference and drop guide snippets (the guide link and section stay)."""
    def strip(e):
        if e.get('source') != 'curated' and (e.get('explanation') or e.get('action')):
            e['explanation'], e['action'] = '', ''
            e['ref'], e['ref_title'] = SMR_LIST, _smr_title(e.get('source'))
    for r in res.get('results') or []:
        for e in r.get('results') or []:
            strip(e)
    s = res.get('summary') or {}
    for g in s.get('groups') or []:
        strip(g)
    s['actions'] = [a for a in s.get('actions') or [] if a.get('source') == 'curated']
    for t in s.get('themes') or []:
        for d in t.get('docs') or []:
            d['snippet'] = ''
    bugs = s.get('bugs') or {}
    if bugs:
        # without Bug Search data an "open" status only means "listed as open in some release notes"
        for b in bugs.get('items') or []:
            if b.get('status') == 'possibly_open':
                b['status'] = 'listed_open'
        bugs['note'] = ('Possible matches from public Cisco release notes (open and resolved bug lists). The fix '
                        'version and current status are in Cisco Bug Search: open the bug before acting.')
    if s:
        s['edition'] = 'public'
        s.setdefault('notes', []).append(
            'Public edition: the Cisco explanation and recommended action of each message are in the Cisco '
            'System Messages Reference (linked per message). Bugs come from public release notes; check the '
            'current status in Cisco Bug Search.')
    return res


def log_metrics(req, res, ms):
    """Counts only: never the pasted text, hostnames or the answer itself."""
    try:
        if req.get('mode') == 'upgrade':
            u = res.get('upgrade') or {}
            m = {'mode': 'upgrade', 'config_seen': int(bool(u.get('config_seen'))),
                 'advisories': u.get('total', 0), 'relevant': u.get('relevant', 0)}
        else:
            results = res.get('results') or []
            bugs = (res.get('summary') or {}).get('bugs') or {}
            # distinct messages: a line repeated 300 times is one message, not 300 (drift alarm uses these)
            uniq = {}
            for r in results:
                k = message_key(r.get('input', ''))
                uniq[k] = uniq.get(k, False) or bool(r.get('needs_review'))
            m = {'mode': 'log', 'config': int((res.get('summary') or {}).get('kind') == 'config'), 'records': len(results),
                 'needs_review': sum(1 for r in results if r.get('needs_review')),
                 'unique': len(uniq), 'unique_needs_review': sum(uniq.values()),
                 'bugs': len(bugs.get('items') or []), 'ios': int((res.get('summary') or {}).get('platform') == 'ios')}
        m.update(nxos_metrics=1, ms=round(ms, 1), model_version=res.get('model_version', ''))
        print(json.dumps(m, separators=(',', ':')), flush=True)
    except Exception:  # noqa: BLE001 - metrics must never break an answer
        pass


def _predict(req, model):
    if req.get('mode') == 'upgrade':
        rep = upgrade_report(model.get('psirt'), req['version'], req['target'], req['text'], req['model'])
        rep['targets'] = sorted((model.get('psirt') or {}).get('versions') or {}, key=lambda v: vkey(v) or (0,))
        return {'model_version': model['meta'].get('version', 'dev'), 'upgrade': rep}
    if is_running_config(req['lines']):         # a config is not a log: matching its lines gives only noise
        return {'model_version': model['meta'].get('version', 'dev'), 'results': [], 'device': {'version': None, 'model': None},
                'summary': {'kind': 'config', 'headline': 'This is a switch configuration, not a log',
                            'records': 0, 'recognized': 0, 'needs_review': 0, 'themes': [], 'groups': [], 'actions': [],
                            'notes': ['The pasted text looks like "show running-config". This page explains log messages '
                                      '(syslog, OBFL, kernel). To see which Cisco security advisories apply to this '
                                      'configuration, what an upgrade closes and a few configuration checks, use the '
                                      '"Security & config checks" page.'],
                            'disclaimer': ''}}
    out, lines, cache, skipped = [], [], {}, 0
    records, eh_note = split_event_history(req['lines'])   # internal traces: a note, never catalog matches
    # with real coded syslog lines present, a line without a code is context: it is not matched by similarity
    coded = sum(1 for l in records if CODE_ANY_RE.search(l)) >= 3
    platform = detect_platform(records)
    for line in records:
        if platform == 'ios':
            r = classify_ios(line)                    # IOS / IOS-XE: own codes only, the catalog is NX-OS
        else:
            r = classify_kernel(line) or classify_sysmsg(line) or classify_nocode(line, force=coded)   # never matched against the Cisco catalog
        if r is None:
            key = message_key(line)
            if key in cache:                                 # a repeat: reuse the match, keep only the best entry
                base = cache[key]
                r = dict(base, results=base['results'][:1])
            elif len(cache) >= MAX_RECORDS:
                skipped += 1
                continue
            else:
                r = model['matcher'].match(line, req['k'])
                r['needs_review'] = r['method'] == 'similarity' and r['confidence'] < LOW_CONFIDENCE
                r = apply_curated(line, adjust_unknown_code(line, r))
                cache[key] = r
            r = dict(r)
        r['input'] = line
        out.append(r)
        lines.append(line)
    summary = annotate_neighbors(summarize(lines, out), req.get('neighbors') or {})
    if req.get('facts'):
        summary.setdefault('notes', [])[0:0] = obfl_notes(req['facts'])
        summary['obfl'] = req['facts']
        if req['facts'].get('panic'):
            reason = req['facts']['panic']['reason']
            summary['headline'] = 'Kernel panic: ' + reason
            # the kernel "problem" lines are the panic dump itself: one theme and one action, not two
            summary['themes'] = [t for t in summary.get('themes', []) if t.get('theme') != 'Kernel problems']
            summary['actions'] = [a for a in summary.get('actions', []) if a.get('code') != 'KERNEL (problem)']
            summary['themes'].insert(0, {
                'theme': 'Kernel panic', 'events': 1, 'codes': [], 'worst_severity': 0, 'pattern': True,
                'advice': summary['notes'].pop(0)})   # shown once, as the first theme
        boots = req['facts'].get('boots')
        if boots and not (summary.get('period') or {}).get('first'):
            summary['period'] = {'first': boots['first'], 'last': boots['last'] + ' (OBFL boot history)'}
    if eh_note:
        summary.setdefault('notes', []).append(eh_note)
    if skipped:
        summary.setdefault('notes', []).append(f'Only the first {MAX_RECORDS} different messages were analysed; '
                                               f'{skipped} records with other messages were skipped. Paste a shorter fragment.')
    out = [r for r in out if not is_routine_kernel(r)]   # the page does not need a card per boot line
    if req.get('panic') and not (req.get('facts') or {}).get('panic'):   # reason unknown: point to the rest
        p = req['panic']
        summary.setdefault('notes', []).insert(0,
            'This fragment comes from an OBFL kernel stack trace (' + p.get('id', 'panic record') +
            (', generated ' + p['at'] if p.get('at') else '') + '): the switch had a kernel panic. '
            'The lines are kernel messages saved in that record; the panic reason may be in other parts of it. '
            "Check the full 'show logging onboard stack-trace' and 'show system reset-reason'.")
        up = [float(m.group(1)) for m in (re.match(r'^(?:<\d>)?\[\s*([\d.]+)\]', l) for l in lines) if m]
        if up and max(up) < 300:
            summary['notes'].insert(1, 'Kernel uptime in this fragment is ' + f'{min(up):.1f}–{max(up):.1f} s'
                                    + (' (parts ' + ', '.join(map(str, p['parts'])) + ')' if p.get('parts') else '')
                                    + ': these are boot messages of that run, not the moments before the panic. '
                                    'Paste the other parts of the same Panic record to see what happened before it.')
    if platform == 'ios':
        summary['platform'] = 'ios'
        summary['headline'] = 'Cisco IOS / IOS-XE log (not NX-OS): ' + summary.get('headline', '')
        summary.setdefault('notes', []).insert(0, (
            'This looks like a Cisco IOS / IOS-XE log (for example a Catalyst switch), not NX-OS. Messages are '
            'shown under their own codes and grouped into themes; their texts, related bugs and security '
            'advisories are not looked up, because this tool covers NX-OS only.'))
        return {'model_version': model['meta'].get('version', 'dev'), 'results': out, 'summary': summary,
                'device': {'version': None, 'model': None}}
    if req.get('version_note'):
        summary.setdefault('notes', []).insert(0, req['version_note'])
    if model['bugs'] is not None and req['version']:
        summary['bugs'] = related_bugs(model['bugs'], out, req['version'], req['model'])
        panic = (req.get('facts') or {}).get('panic')
        if panic:                          # look up the panic reason itself, as TAC note 221551 recommends
            summary['bugs'] = add_panic_bugs(model['bugs'], summary['bugs'], panic['reason'],
                                             req['version'], req['model'])
    ps = psirt_summary(model.get('psirt'), req['version'])
    if ps:
        summary['psirt'] = ps
    if model.get('docs') is not None:
        theme_docs(model['docs'], summary, req['version'])
    return {'model_version': model['meta'].get('version', 'dev'), 'results': out, 'summary': summary,
            'device': {'version': req['version'] or None, 'model': req['model'] or None}}


THEME_GUIDES = [   # theme name words -> guides where that topic is explained
    (re.compile(r'mac move|duplicate host|vxlan|nve|evpn', re.I), ('VXLAN', 'Layer 2', 'System Management')),
    (re.compile(r'reload|panic|watchdog|process|crash|memory', re.I), ('Troubleshooting', 'High Availability', 'System Management')),
    (re.compile(r'transceiver|interface|optic|port-channel|flap|link', re.I), ('Interfaces', 'Troubleshooting')),
    (re.compile(r'login|aaa|ntp|snmp|time|ssh|acl|copp', re.I), ('Security', 'System Management')),
    (re.compile(r'stp|spanning|vlan|storm|loop', re.I), ('Layer 2', 'Interfaces', 'Troubleshooting')),
    (re.compile(r'power|fan|temperature|module|hardware', re.I), ('Troubleshooting', 'System Management')),
]


def theme_docs(docs, summary, version, per_theme=2):
    """Pages of the Cisco guides (release train of the version) that explain each theme; no page twice."""
    groups = {g['code']: g for g in summary.get('groups') or []}
    used = set()
    for t in summary.get('themes') or []:
        expl = ' '.join((groups.get(c) or {}).get('explanation', '') for c in (t.get('codes') or [])[:3])
        query = ' '.join([t['theme'], t.get('advice', '')[:600], ' '.join((t.get('codes') or [])[:3]), expl])
        prefer = next((g for rx, g in THEME_GUIDES if rx.search(t['theme'])), ())
        found = docs.search(query, version, k=per_theme, exclude=used, prefer=prefer)
        for d in found:
            used.add((d['guide'], d['section'] or d['page']))
        if found:
            t['docs'] = found


def related_bugs(bm, results, version, model, top=8):
    """Bugs for the whole fragment: per record matches, merged by bug id."""
    merged, seen = {}, set()
    for r in results:
        best = (r.get('results') or [{}])[0]
        key = message_key(r['input'])
        if key in seen:
            continue                       # a repeat of a message already looked up
        seen.add(key)
        if r.get('needs_review') or not best.get('code') or is_ok(best['code']):
            continue                       # do not hang bugs on a guess or on a "component is OK" message
        text = r['input'] + ' ' + best.get('explanation', '')
        for b in bm.match(best['code'], text, version, [model] if model else []):
            if b['how'] == 'text' and (best.get('severity', 7) > 4 or b['score'] < 0.30):
                continue                   # text-only similarity on a notice/info message is mostly noise
            e = merged.setdefault(b['id'], dict(b, records=0, codes=[]))
            e['records'] += 1
            if best['code'] not in e['codes']:
                e['codes'].append(best['code'])
            e['score'] = max(e['score'], b['score'])
    out = sorted(merged.values(), key=lambda b: (b['how'] != 'code', -b['score']))[:top]
    return {'version': version, 'model': model or None, 'items': out,
            'note': 'Possible matches from Cisco release notes and Bug Search Tool; check the bug in BST '
                    'before acting. Status is for the stated NX-OS version.'}


def add_panic_bugs(bm, bugs, reason, version, model, min_score=0.30):
    """Bugs whose text matches the kernel panic reason (e.g. watchdog timeout), merged first into the list."""
    text = f'Kernel panic - not syncing: {reason}. Unexpected reload.'
    if 'WATCHDOG' in reason.upper():
        text += ' Reload due to watchdog timeout (software hang).'
    items = [i for i in bugs['items'] if i['id']]
    have = {i['id'] for i in items}
    found = [dict(b, records=1, codes=['Kernel panic']) for b in bm.match('', text, version, [model] if model else [], top=5)
             if b['score'] >= min_score and b['id'] not in have]
    return dict(bugs, items=(found + items)[:8])


def output_fn(prediction, accept):
    return json.dumps(prediction, ensure_ascii=False), 'application/json'
