"""NX-OS syslog matcher: maps a raw syslog line (or free text) to a catalog entry.

Stage 1: exact lookup by message code (FACILITY-SEV-MNEMONIC).
Stage 2: TF-IDF similarity over normalized template text when the code is
unknown (other NX-OS version) or absent (free-text question).
"""
import re
import json
import joblib
import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer

CODE_RE = re.compile(r'%?([A-Z][A-Za-z0-9_\-\.# ]*?)-([0-7])-([A-Za-z0-9][A-Za-z0-9_\-\.]+)\s*:\s*(.*)$')
# "%FW_APP-2-FIRMWARE_IMAGE_LOAD_SUCCESS No Firmware needed" - no colon: only with the leading %,
# otherwise a hostname like LEAF-6-314 would look like a code
CODE_NOCOLON_RE = re.compile(r'%([A-Z][A-Za-z0-9_\-]*?)-([0-7])-([A-Z][A-Z0-9_]+)\s+(.*)$')
# "%USER-2-SYSTEM_MSG: <<%USBHSD-2-MOUNT>> logflash: online" - the real code is the inner one
INNER_RE = re.compile(r'<<%([A-Z][A-Za-z0-9_\-]*?)-([0-7])-([A-Za-z0-9][A-Za-z0-9_]+)>>\s*(.*)$')

VAR_PATTERNS = [
    (re.compile(r'\[(chars|dec|hex|no|ipaddr)\]|%[sdxlu]+'), ' '),                 # template placeholders
    (re.compile(r'\b(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}\b', re.I), ' '),       # MAC aaaa.bbbb.cccc
    (re.compile(r'\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b', re.I), ' '),        # MAC aa:bb:..
    (re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?\b'), ' '),           # IPv4
    (re.compile(r'\b[0-9a-f:]*::[0-9a-f:]*\b', re.I), ' '),               # IPv6 (rough)
    (re.compile(r'\b(?:Ethernet|Eth|port-channel|Po|Vlan|mgmt|loopback|nve|Tunnel)\s?[\d/\.:]+\b', re.I), ' '),
    (re.compile(r'\b0x[0-9a-f]+\b', re.I), ' '),
    (re.compile(r'\b\d+\b'), ' '),
]


def normalize(text: str) -> str:
    t = text
    for rx, rep in VAR_PATTERNS:
        t = rx.sub(rep, t)
    t = re.sub(r'[_\-]', ' ', t)
    return re.sub(r'\s+', ' ', t).strip().lower()


def split_line(line: str):
    """Return (code, facility, mnemonic, message) from a raw syslog line; code may be None."""
    m = INNER_RE.search(line) or CODE_RE.search(line) or CODE_NOCOLON_RE.search(line)
    if not m:
        return None, None, None, line.strip()
    fac, sev, mn, msg = m.group(1).strip(), m.group(2), m.group(3), m.group(4)
    return f"{fac}-{sev}-{mn}", fac, mn, msg


class Matcher:
    def __init__(self, catalog):
        # catalog: list of dicts with code, facility, mnemonic, severity, message, explanation, action, source
        self.catalog = catalog
        self.by_code = {}
        for i, e in enumerate(catalog):
            self.by_code.setdefault(e['code'].upper(), []).append(i)
        docs_msg = [normalize(e['message'] + ' ' + e['explanation']) for e in catalog]
        docs_name = [normalize(e['facility'] + ' ' + e['mnemonic']) for e in catalog]
        self.v_word = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=1)
        self.v_char = TfidfVectorizer(analyzer='char_wb', ngram_range=(3, 5), sublinear_tf=True)
        self.v_name = TfidfVectorizer(analyzer='char_wb', ngram_range=(3, 5), sublinear_tf=True)
        self.X = hstack([self.v_word.fit_transform(docs_msg),
                         self.v_char.fit_transform(docs_msg),
                         self.v_name.fit_transform(docs_name) * 0.7]).tocsr()

    def _vec(self, msg, name):
        n = normalize(msg)
        return hstack([self.v_word.transform([n]), self.v_char.transform([n]),
                       self.v_name.transform([normalize(name)]) * 0.7]).tocsr()

    def match(self, line: str, k: int = 3):
        code, fac, mn, msg = split_line(line)
        if code and code.upper() in self.by_code:
            idx = self.by_code[code.upper()]
            if len(idx) > 1:  # same code, several template texts: pick closest text
                q = self._vec(msg, f"{fac} {mn}")
                sims = (self.X[idx] @ q.T).toarray().ravel()
                idx = [idx[j] for j in np.argsort(-sims)]
            return {'method': 'exact_code', 'confidence': 1.0,
                    'results': [self._out(i, 1.0) for i in idx[:k]]}
        q = self._vec(msg, f"{fac or ''} {mn or ''}")
        sims = (self.X @ q.T).toarray().ravel()
        top = np.argsort(-sims)[:k]
        norm = float(sims[top[0]]) / 2.7 if len(top) else 0.0  # 2.7 = max possible score of the 3 blocks
        return {'method': 'similarity', 'confidence': round(norm, 3), 'parsed_code': code,
                'results': [self._out(i, float(sims[i]) / 2.7) for i in top]}

    def _out(self, i, score):
        e = self.catalog[i]
        return {k: e[k] for k in ('code', 'severity', 'message', 'explanation', 'action', 'source')} | {'score': round(score, 3)}


def build_catalog(rows, sources=None):
    seen, cat = set(), []
    for r in rows:
        if sources and r['source'] not in sources:
            continue
        key = (r['code'].upper(), r['message'])
        if key in seen:
            continue
        seen.add(key)
        cat.append(r)
    return cat


PRIMARY = {'nxos-9.3(10)', 'nxos-routing-9.3(5)'}
# Codes absent from the 9.3 references are filled in this order: the release closest to the fleet first.
SUPPLEMENTS = [
    {'nxos-routing-10.4(4)M'},                            # BGP and other routing facilities
    {'nxos-10.2(7)M', 'nxos-routing-10.2(7)M'},
    {'nxos-10.4(4)M'},
    {'nxos-10.6(2)F', 'nxos-routing-10.6(2)F'},
]


def runtime_catalog(rows):
    cat = build_catalog(rows, PRIMARY)
    have = {e['code'].upper() for e in cat}
    for sources in SUPPLEMENTS:
        add = [e for e in build_catalog(rows, sources) if e['code'].upper() not in have]
        cat += add
        have |= {e['code'].upper() for e in add}
    return cat


if __name__ == '__main__':
    import sys
    rows = json.load(open('data/nxos_syslog.json'))
    m = Matcher(runtime_catalog(rows))
    joblib.dump(m, 'model.joblib', compress=3)
    for line in sys.argv[1:]:
        print(json.dumps(m.match(line), indent=1, ensure_ascii=False))
