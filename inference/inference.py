"""SageMaker inference handlers for the NX-OS syslog matcher.

The model artifact holds catalog.json (data) plus this code. The TF-IDF index is
built from the catalog when the container starts, so the artifact does not
depend on the scikit-learn version used on the developer machine.

Request (application/json):  {"lines": ["<syslog line or free text>", ...], "k": 3}
Response (application/json): {"model_version": "...", "results": [<match>, ...]}
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from matcher import Matcher  # noqa: E402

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
    lines = data.get('lines') or ([data['line']] if 'line' in data else [])
    if not lines:
        raise ValueError('Provide "lines": [..] or "line": ".."')
    return {'lines': lines[:50], 'k': int(data.get('k', 3))}


def predict_fn(req, model):
    out = []
    for line in req['lines']:
        r = model['matcher'].match(line, req['k'])
        r['input'] = line
        r['needs_review'] = r['method'] == 'similarity' and r['confidence'] < LOW_CONFIDENCE
        out.append(r)
    return {'model_version': model['meta'].get('version', 'dev'), 'results': out}


def output_fn(prediction, accept):
    return json.dumps(prediction, ensure_ascii=False), 'application/json'
