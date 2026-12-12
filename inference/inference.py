"""SageMaker inference handlers for the NX-OS syslog matcher.

The model artifact holds catalog.json (data) plus this code. The TF-IDF index is
built from the catalog when the container starts, so the artifact does not
depend on the scikit-learn version used on the developer machine.

Request (application/json):
    {"text": "<pasted log fragment>", "k": 3}   - wrapped lines are re-joined, a summary is added
    {"lines": ["<syslog line or free text>", ...], "k": 3}   - one match per line (v1 behaviour)
Response (application/json): {"model_version": "...", "results": [<match>, ...], "summary": {...}}
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from matcher import Matcher  # noqa: E402
from summarize import split_records, apply_curated, summarize  # noqa: E402

LOW_CONFIDENCE = float(os.environ.get('LOW_CONFIDENCE', '0.30'))


def model_fn(model_dir):
    with open(os.path.join(model_dir, 'catalog.json')) as f:
        catalog = json.load(f)
    meta_path = os.path.join(model_dir, 'model_meta.json')
    meta = json.load(open(meta_path)) if os.path.exists(meta_path) else {}
    return {'matcher': Matcher(catalog), 'meta': meta}


def input_fn(body, content_type):
    if content_type != 'application/json':
        raise ValueError(f'Unsupported content type: {content_type}')
    data = json.loads(body)
    if isinstance(data.get('text'), str):
        lines = split_records(data['text'])
    else:
        lines = data.get('lines') or ([data['line']] if 'line' in data else [])
        lines = [l for l in lines if isinstance(l, str) and l.strip()][:200]
    if not lines:
        raise ValueError('Provide "text": "..." or "lines": [..]')
    return {'lines': lines, 'k': int(data.get('k', 3))}


def predict_fn(req, model):
    out = []
    for line in req['lines']:
        r = model['matcher'].match(line, req['k'])
        r['needs_review'] = r['method'] == 'similarity' and r['confidence'] < LOW_CONFIDENCE
        r = apply_curated(line, r)
        r['input'] = line
        out.append(r)
    return {'model_version': model['meta'].get('version', 'dev'), 'results': out,
            'summary': summarize(req['lines'], out)}


def output_fn(prediction, accept):
    return json.dumps(prediction, ensure_ascii=False), 'application/json'
