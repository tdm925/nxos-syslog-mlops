"""Evaluate the matcher and, if it passes the gate, build build/model.tar.gz.

Layout expected by the SageMaker scikit-learn container:
    catalog.json, bugs.json, psirt.json (optional), model_meta.json, code/inference.py, code/matcher.py, code/summarize.py, code/bugs.py, code/advisories.py

Usage (from repo root):  python scripts/package_model.py [--version v1] [--min-top1 0.80]
"""
import argparse
import gzip
import io
import hashlib
import os
import datetime as dt
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from matcher import runtime_catalog  # noqa: E402

KEEP = ('code', 'facility', 'mnemonic', 'severity', 'message', 'explanation', 'action', 'source')

ap = argparse.ArgumentParser()
ap.add_argument('--version', default='auto',
                help="'auto' = hash of dataset + model code, so unchanged inputs give the same version")
ap.add_argument('--min-top1', type=float, default=0.80)
ap.add_argument('--edition', choices=('internal', 'public'), default='internal',
                help="'public' = for the open site: answers carry no Cisco System Messages Reference text and no "
                     "guide snippets (links instead), and the bug KB keeps only release-notes facts (no Bug Search data)")
args = ap.parse_args()
BUILD = ROOT / ('build' if args.edition == 'internal' else 'build-public')
BUG_PUBLIC_KEYS = ('id', 'headline', 'open_in', 'resolved_in', 'known_in', 'url')   # facts from public release notes

# 1. catalog used at runtime
dataset = ROOT / 'data/nxos_syslog.json'
if not dataset.exists():
    sys.exit('data/nxos_syslog.json not found. Download it first:\n'
             '  aws s3 cp s3://nxos-syslog-data-220147487199/nxos_syslog.json data/nxos_syslog.json')
data_sha256 = hashlib.sha256(dataset.read_bytes()).hexdigest()
bugs_kb = ROOT / 'data/nxos-bugs-kb.json'
if not bugs_kb.exists():
    sys.exit('data/nxos-bugs-kb.json not found. Download it first:\n'
             '  aws s3 cp s3://nxos-syslog-data-220147487199/bugs/nxos-bugs-kb.json data/nxos-bugs-kb.json')
bugs_sha256 = hashlib.sha256(bugs_kb.read_bytes()).hexdigest()
psirt = ROOT / 'data/psirt.json'          # optional: Cisco security advisories, fetched by scripts/fetch_psirt.py
docs_index = ROOT / 'data/docs_index.json.gz'   # optional: Cisco guides index, built by scripts/build_docs_index.py
docs_sha256 = hashlib.sha256(docs_index.read_bytes()).hexdigest() if docs_index.exists() else 'none'
psirt_sha256 = hashlib.sha256(psirt.read_bytes()).hexdigest() if psirt.exists() else 'none'
rows = json.loads(dataset.read_text(encoding='utf-8'))

MODEL_INPUTS = ['src/matcher.py', 'src/summarize.py', 'src/bugs.py', 'src/advisories.py', 'src/docs.py',
                'inference/inference.py']
if args.version == 'auto':
    h = hashlib.sha256(data_sha256.encode())
    h.update(args.edition.encode())
    h.update(bugs_sha256.encode())
    h.update(psirt_sha256.encode())
    h.update(docs_sha256.encode())
    for f in MODEL_INPUTS:  # normalise line endings: Windows checkout and Linux CI must agree
        h.update((ROOT / f).read_bytes().replace(b'\r\n', b'\n'))
    args.version = ('c-' if args.edition == 'internal' else 'p-') + h.hexdigest()[:10]
catalog = [{k: e[k] for k in KEEP} for e in runtime_catalog(rows)]
(ROOT / 'data/catalog.json').write_text(json.dumps(catalog, ensure_ascii=False), encoding='utf-8')

# 2. evaluation gate
subprocess.run([sys.executable, 'src/evaluate.py'], cwd=ROOT, check=True)
report = json.loads((ROOT / 'data/eval_report.json').read_text())
if (report['A_exact_code_top1'] < 0.99 or report['B_no_code_top1'] < args.min_top1
        or not report.get('E_wrapped_lines_rejoined', False)
        or not report.get('F_cli_prompt_skipped', False)
        or not report.get('H_mcelog_variants_curated', False)
        or not report.get('I_kernel_edac_folded_curated', False)
        or not report.get('J_glued_records_split', False)
        or not report.get('K_boot_log_ok_inner_mce', False)
        or not report.get('L_kernel_boot_lines_by_level', False)
        or not report.get('M_repeats_nocode_flapping', False)
            or not report.get('N_obfl_panic_reason_sections', False)
            or not report.get('O_sysmsg_and_unknown_code_kept', False)
            or not report.get('P_psirt_by_version', False)
            or not report.get('Q_stp_dispute_storm', False)
            or not report.get('R_ios_log_recognised', False)
            or not report.get('S_neighbors_from_cdp', False)
            or not report.get('T_port_channel_outage', False)
            or not report.get('U_advisories_by_config', False)
            or not report.get('V_config_not_log', False)
            or not report.get('W_hardening_checks', False)
            or not report.get('X_event_history_mac_moves', False)
            or not report.get('Y_reload_unsupported_optics', False)
            or (docs_index.exists() and not report.get('Z_docs_index'))):
    sys.exit(f'Evaluation gate FAILED: {report}')
subprocess.run([sys.executable, 'src/evaluate_bugs.py'], cwd=ROOT, check=True)
bug_report = json.loads((ROOT / 'data/eval_bugs.json').read_text())
if (bug_report['G1_quoted_line_recall_at5'] < 0.95 or bug_report['G2_benign_false_positives'] > 0
        or bug_report['G3_status_failures'] or bug_report['G4_platform_failures']
        or not bug_report.get('G5_watchdog_panic_bug', False)):
    sys.exit(f'Bug gate FAILED: {bug_report}')
print('Evaluation gate passed')

# 3. artifact
build = BUILD
shutil.rmtree(build, ignore_errors=True)
(build / 'model/code').mkdir(parents=True)
shutil.copy(ROOT / 'data/catalog.json', build / 'model')
shutil.copy(ROOT / 'inference/inference.py', build / 'model/code')
shutil.copy(ROOT / 'src/matcher.py', build / 'model/code')
shutil.copy(ROOT / 'src/summarize.py', build / 'model/code')
shutil.copy(ROOT / 'src/bugs.py', build / 'model/code')
shutil.copy(ROOT / 'src/advisories.py', build / 'model/code')
shutil.copy(ROOT / 'src/docs.py', build / 'model/code')
if args.edition == 'public':      # no Bug Search Tool fields (bst, symptoms, workaround...): release notes only
    kb = json.loads(bugs_kb.read_text(encoding='utf-8'))
    kb['bugs'] = [{k: b[k] for k in BUG_PUBLIC_KEYS if k in b} for b in kb['bugs']]
    kb['source'] = kb.get('source', '') + ' (public edition: release-notes facts only)'
    (build / 'model/bugs.json').write_text(json.dumps(kb, ensure_ascii=False), encoding='utf-8')
else:
    shutil.copy(bugs_kb, build / 'model/bugs.json')
if psirt.exists():
    shutil.copy(psirt, build / 'model/psirt.json')
if docs_index.exists():
    shutil.copy(docs_index, build / 'model/docs_index.json.gz')
(build / 'model/model_meta.json').write_text(json.dumps({
    'version': args.version,
    'edition': args.edition,
    'data': {'file': 'nxos_syslog.json', 'sha256': data_sha256, 'rows': len(rows)},
    'bugs': {'file': 'bugs/nxos-bugs-kb.json', 'sha256': bugs_sha256, 'n': bug_report['bugs_in_kb']},
    'psirt': {'file': 'psirt/psirt.json', 'sha256': psirt_sha256},
    'docs': {'file': 'docs/docs_index.json.gz', 'sha256': docs_sha256},
    'eval': report, 'eval_bugs': {k: v for k, v in bug_report.items() if k != 'G2_details'}}, indent=1))
# Deterministic archive (fixed mtimes/owners, gzip header without timestamp): the same inputs give
# the same bytes, so Terraform sees no change and does not redeploy the endpoint.
def _reset(ti):
    ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = 0, 0, 0, '', ''
    return ti

buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT) as tar:
    for p in sorted(x for x in (build / 'model').rglob('*') if x.is_file()):
        data = p.read_bytes()
        if p.suffix != '.gz':        # text files: LF everywhere; the gzip index is binary
            data = data.replace(b'\r\n', b'\n')
        ti = _reset(tarfile.TarInfo(str(p.relative_to(build / 'model')).replace('\\', '/')))
        ti.size = len(data)
        tar.addfile(ti, io.BytesIO(data))
with open(build / 'model.tar.gz', 'wb') as f, gzip.GzipFile(fileobj=f, mode='wb', mtime=0, filename='') as gz:
    gz.write(buf.getvalue())
print(f'Built {build.name}/model.tar.gz, edition {args.edition}, version {args.version}, '
      f'{len(catalog)} catalog entries, data sha256 {data_sha256[:12]}')

# 4. public edition: run the packaged model on the gate's sample logs and fail if any Cisco reference
#    text (catalog explanation/action, guide snippet, Bug Search field) reaches an answer
if args.edition == 'public':
    sys.path.insert(0, str(build / 'model/code'))
    import inference as pub                                   # the packaged copy
    pm = pub.model_fn(str(build / 'model'))
    samples = sorted((ROOT / 'tests/public').glob('*.txt'))
    leaks = []

    def walk(o, where):
        if isinstance(o, dict):
            if o.get('source') not in (None, 'curated') and (o.get('explanation') or o.get('action')):
                leaks.append(f"{where}: reference text for {o.get('code')}")
            if o.get('snippet'):
                leaks.append(f"{where}: guide snippet")
            for k in ('bst', 'symptoms', 'conditions', 'workaround', 'further'):
                if o.get(k):
                    leaks.append(f"{where}: Bug Search field {k}")
            for v in o.values():
                walk(v, where)
        elif isinstance(o, list):
            for v in o:
                walk(v, where)
    for smp in samples:
        res = pub.predict_fn(pub.input_fn(json.dumps({'text': smp.read_text(encoding='utf-8'), 'version': '9.3(9)'}),
                                          'application/json'), pm)
        walk(res, smp.name)
    if not samples or leaks:
        sys.exit(f'Public edition check FAILED: samples={len(samples)} leaks={leaks}')
    print(f'Public edition check passed on {len(samples)} sample logs: no Cisco reference text in answers')

gh_out = os.environ.get('GITHUB_OUTPUT')
if gh_out:
    with open(gh_out, 'a') as f:
        f.write(f'{"version" if args.edition == "internal" else "public_version"}={args.version}\n')
