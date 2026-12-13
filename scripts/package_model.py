"""Evaluate the matcher and, if it passes the gate, build build/model.tar.gz.

Layout expected by the SageMaker scikit-learn container:
    catalog.json, model_meta.json, code/inference.py, code/matcher.py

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
args = ap.parse_args()

# 1. catalog used at runtime
dataset = ROOT / 'data/nxos_syslog.json'
if not dataset.exists():
    sys.exit('data/nxos_syslog.json not found. Download it first:\n'
             '  aws s3 cp s3://nxos-syslog-data-220147487199/nxos_syslog.json data/nxos_syslog.json')
data_sha256 = hashlib.sha256(dataset.read_bytes()).hexdigest()
rows = json.loads(dataset.read_text(encoding='utf-8'))

MODEL_INPUTS = ['src/matcher.py', 'src/summarize.py', 'inference/inference.py']
if args.version == 'auto':
    h = hashlib.sha256(data_sha256.encode())
    for f in MODEL_INPUTS:  # normalise line endings: Windows checkout and Linux CI must agree
        h.update((ROOT / f).read_bytes().replace(b'\r\n', b'\n'))
    args.version = 'c-' + h.hexdigest()[:10]
catalog = [{k: e[k] for k in KEEP} for e in runtime_catalog(rows)]
(ROOT / 'data/catalog.json').write_text(json.dumps(catalog, ensure_ascii=False), encoding='utf-8')

# 2. evaluation gate
subprocess.run([sys.executable, 'src/evaluate.py'], cwd=ROOT, check=True)
report = json.loads((ROOT / 'data/eval_report.json').read_text())
if (report['A_exact_code_top1'] < 0.99 or report['B_no_code_top1'] < args.min_top1
        or not report.get('E_wrapped_lines_rejoined', False)
        or not report.get('F_cli_prompt_skipped', False)):
    sys.exit(f'Evaluation gate FAILED: {report}')
print('Evaluation gate passed')

# 3. artifact
build = ROOT / 'build'
shutil.rmtree(build, ignore_errors=True)
(build / 'model/code').mkdir(parents=True)
shutil.copy(ROOT / 'data/catalog.json', build / 'model')
shutil.copy(ROOT / 'inference/inference.py', build / 'model/code')
shutil.copy(ROOT / 'src/matcher.py', build / 'model/code')
shutil.copy(ROOT / 'src/summarize.py', build / 'model/code')
(build / 'model/model_meta.json').write_text(json.dumps({
    'version': args.version,
    'data': {'file': 'nxos_syslog.json', 'sha256': data_sha256, 'rows': len(rows)},
    'eval': report}, indent=1))
# Deterministic archive (fixed mtimes/owners, gzip header without timestamp): the same inputs give
# the same bytes, so Terraform sees no change and does not redeploy the endpoint.
def _reset(ti):
    ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = 0, 0, 0, '', ''
    return ti

buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT) as tar:
    for p in sorted(x for x in (build / 'model').rglob('*') if x.is_file()):
        data = p.read_bytes().replace(b'\r\n', b'\n')
        ti = _reset(tarfile.TarInfo(str(p.relative_to(build / 'model')).replace('\\', '/')))
        ti.size = len(data)
        tar.addfile(ti, io.BytesIO(data))
with open(build / 'model.tar.gz', 'wb') as f, gzip.GzipFile(fileobj=f, mode='wb', mtime=0, filename='') as gz:
    gz.write(buf.getvalue())
print(f'Built build/model.tar.gz, version {args.version}, {len(catalog)} catalog entries, data sha256 {data_sha256[:12]}')
gh_out = os.environ.get('GITHUB_OUTPUT')
if gh_out:
    with open(gh_out, 'a') as f:
        f.write(f'version={args.version}\n')
