"""Bug knowledge base: link syslog records to Cisco bugs, filtered by NX-OS version and platform.

Data comes from public NX-OS release notes (Open / Resolved / Known issues) plus a few
manual checks in Cisco Bug Search Tool (field `bst`). Internal use only: the KB lives in
the private data bucket and is never committed to the public repo.

Stage 1: exact - bugs whose text quotes the record's FACILITY-SEV-MNEMONIC.
Stage 2: TF-IDF similarity between the record (message + explanation) and the bug
         headline / symptoms / conditions.
Then:    version status (fixed in your version -> hidden), platform filter, severity rank.
"""
import json
import re
import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer

from matcher import normalize

# ---------- versions ----------
VER_RE = re.compile(r'(\d+)\.(\d+)\((\d+)([a-z]?)\)')


def ver_key(v):
    m = VER_RE.search(v)
    return (int(m[1]), int(m[2]), int(m[3]), m[4]) if m else None


def train(v):
    return v.split('(')[0]


CLOSED = {'Terminated', 'Duplicate', 'Unreproducible'}     # closed by Cisco without a fix


def version_status(bug, version):
    """Return (status, fixed_in) for a device on `version`.

    status: fixed | affects_fixed_later | possibly_open | known_issue | terminated | None (no data)
    BST data (manual check) wins over release notes where it has fixed or affected releases.
    """
    T, V = train(version), ver_key(version)
    bst = bug.get('bst') or {}
    fixed = list(bug.get('resolved_in', []))
    if bst.get('fixed'):
        fixed += bst['fixed']
    same = sorted({f for f in fixed if train(f) == T}, key=ver_key)
    if same and ver_key(same[0]) <= V:
        return 'fixed', same[0]
    # BST affected releases in your train. Without a fix in your train a later release is assumed to be
    # still affected (conservative); two exceptions:
    aff_t = [a for a in bst.get('affected', []) if train(a) == T and ver_key(a)]
    if aff_t and bst.get('status') == 'Fixed' and not bst.get('fixed') and all(ver_key(a) < V for a in aff_t):
        return 'fixed', None                   # 'Fixed' with no release listed, only older releases affected
    if aff_t and same and all(ver_key(a) > V for a in aff_t):
        return None, None                      # appeared after your version and fixed later in your train
    if same:
        return 'affects_fixed_later', same[0]
    if bst.get('fixed'):                       # fixed only in another train
        later = sorted(bst['fixed'], key=ver_key)
        if ver_key(later[-1]) > V:
            return 'affects_fixed_later', later[0]
    in_train = any(train(r) == T for r in bug.get('open_in', []) + bst.get('affected', []))
    if bst.get('status') in CLOSED:
        return ('terminated', None) if in_train else (None, None)
    if in_train:
        return 'possibly_open', None
    if any(train(r) == T for r in bug.get('known_in', [])):
        return 'known_issue', None
    return None, None


# ---------- platforms ----------
# Family of a fixed Nexus 9300 model = suffix after the last dash (EX, FX, FX2, FX3, FXP, GX ...).
MODEL_RE = re.compile(r'\b(?:N9K-)?[CN]?9[0-9]{3,4}[A-Z]{0,3}-([A-Z][A-Z0-9]*)')   # group = family (FX2, SG2, GX ...)
N9K_FAMILY_RE = re.compile(r'\bN9K-(EX|FX[23]?P?|GX2?[AB]?|SG2)\b')
N3K_RE = re.compile(r'\b(N[3567]K\w*|N[3567][0-9]{3}\w*|Nexus ?[3567][0-9]{3}\w*|Nexus ?[3567]K|C3[0-9]{3}[A-Z]+\w*)\b', re.I)
FAMILY_RE = re.compile(r'(?<![A-Z0-9-])(EX|FX|FX2|FX3|FXP|FX3P|GX|GX2|GX2A|GX2B|SG2|-R|R2)(?![A-Za-z0-9])')
MODULAR_RE = re.compile(r'\b(N9K-X9\w+|X9[0-9]{3}\w*|N9800|N98\d\d|9[58]0[48]|9516|EOR|line ?card)\b', re.I)


def model_family(model):
    return model.upper().split('-')[-1]


def bug_platforms(bug):
    """Families / platform markers mentioned in the bug text (empty set = generic)."""
    t = ' '.join([bug.get('headline', ''), bug.get('symptoms', ''), bug.get('conditions', '')])
    bst = bug.get('bst') or {}
    t += ' ' + bst.get('platform', '')
    fams = set(MODEL_RE.findall(t)) | set(N9K_FAMILY_RE.findall(t))
    fams |= set(FAMILY_RE.findall(t))
    if N3K_RE.search(t):
        fams.add('N3K')
    if re.search(r'\bN9K\b|Nexus ?9000|Nexus ?9K', t, re.I):
        fams.add('N9KGEN')
    if MODULAR_RE.search(t):
        fams.add('MODULAR')
    if re.search(r'cloud ?scale', t, re.I):
        fams.add('CLOUDSCALE')
    return fams


def platform_match(bug_fams, my_fams):
    """True (yours), None (generic), False (other platforms only)."""
    if not bug_fams:
        return None
    if bug_fams & my_fams or 'CLOUDSCALE' in bug_fams:
        return True
    if not (bug_fams - {'N9KGEN'}) or ('N9KGEN' in bug_fams and not (bug_fams - {'N3K', 'N9KGEN'})):
        return None                            # generic Nexus 9000 (possibly also N3K)
    return False


# ---------- matcher ----------
CODE_IN_TEXT = re.compile(r'([A-Z][A-Z0-9_]+-([0-4])-[A-Z][A-Z0-9_]+)')   # only sev 0-4: lower ones are context noise
QUOTED_LOG = re.compile(r'(?:\d{4} \w{3} +\d+ [\d:.]+ \S+ )?%?[A-Z][A-Z0-9_]+-[0-7]-[A-Z][A-Z0-9_]+:[^%|]{0,200}')
# crashed process name: Service "__inst_001__ospf" / Service "snmpd" / message vsh.bin(...) crashed
SERVICE_RE = re.compile(r'[Ss]ervice\s+"?(?:__inst_\d+__)?([A-Za-z][A-Za-z0-9_\-]+)"?|message\s+([A-Za-z][\w\-]*)\.bin')


def services(text):
    return {(a or b).lower() for a, b in SERVICE_RE.findall(text or '')}


SHOW = {'affects_fixed_later', 'possibly_open', 'known_issue', 'terminated'}
STATUS_RANK = {'affects_fixed_later': 0, 'possibly_open': 1, 'terminated': 2, 'known_issue': 3}


class BugMatcher:
    def __init__(self, bugs, threshold=0.25):
        self.bugs = bugs
        self.threshold = threshold
        self.fams = [bug_platforms(b) for b in bugs]
        self.by_code = {}
        self.svc = [services(' '.join([b.get('headline', ''), b.get('symptoms', ''), b.get('conditions', ''),
                                       b.get('further', '')])) for b in bugs]
        for i, b in enumerate(bugs):
            t = ' '.join([b.get('headline', ''), b.get('symptoms', ''), b.get('conditions', ''), b.get('further', '')])
            for c, _sev in set(CODE_IN_TEXT.findall(t)):
                self.by_code.setdefault(c.upper(), []).append(i)
        # quoted syslog lines are examples/context, not the bug's description -> keep them out of TF-IDF
        docs = [normalize(QUOTED_LOG.sub(' ', ' '.join([b.get('headline', ''), b.get('symptoms', ''),
                                                       b.get('conditions', '')])))
                for b in bugs]
        self.v_word = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, stop_words='english')
        self.v_char = TfidfVectorizer(analyzer='char_wb', ngram_range=(3, 5), sublinear_tf=True)
        self.X = hstack([self.v_word.fit_transform(docs), self.v_char.fit_transform(docs)]).tocsr()

    @classmethod
    def load(cls, path, **kw):
        with open(path, encoding='utf-8') as f:
            return cls(json.load(f)['bugs'], **kw)

    def _sim(self, text):
        q = normalize(text)
        v = hstack([self.v_word.transform([q]), self.v_char.transform([q])]).tocsr()
        return (self.X @ v.T).toarray().ravel() / 2.0   # two blocks -> scale to 0..1

    def candidates(self, code, text, k=20):
        """Raw ranked candidates [(idx, score, how)] before version/platform filters."""
        out = {}
        q_svc = services(text)
        for i in self.by_code.get((code or '').upper(), []):
            if q_svc and self.svc[i] and not (q_svc & self.svc[i]):
                continue                      # same code, but another process crashed
            out[i] = (1.0, 'code')
        sims = self._sim(text)
        for i in np.argsort(-sims)[:k]:
            if q_svc and self.svc[i] and not (q_svc & self.svc[i]):
                continue                      # a crash of another process
            if sims[i] >= self.threshold and i not in out:
                out[i] = (float(sims[i]), 'text')
        if out and len([1 for s, h in out.values() if h == 'code']):
            # with a code hit, re-rank code hits by text similarity so the most specific bug comes first
            out = {i: ((1.0 + float(sims[i]) + (1.0 if q_svc & self.svc[i] else 0.0)) if h == 'code' else s, h)
                   for i, (s, h) in out.items()}
        return sorted(((i, s, h) for i, (s, h) in out.items()), key=lambda x: -x[1])

    def match(self, code, text, version, models, top=3):
        """Bugs relevant to one record on a device with `version` and `models`."""
        my_fams = {model_family(m) for m in models}
        res = []
        for i, score, how in self.candidates(code, text):
            b = self.bugs[i]
            st, fixed_in = version_status(b, version)
            if st not in SHOW:
                continue
            pm = platform_match(self.fams[i], my_fams) if my_fams else None   # no model given: no platform filter
            if pm is False:
                continue
            sev = (b.get('bst') or {}).get('severity')
            if sev == 6 and how != 'code':     # enhancements only on exact code match
                continue
            res.append({'id': b['id'], 'headline': b['headline'][:200], 'status': st, 'fixed_in': fixed_in,
                        'severity': sev, 'your_platform': bool(pm), 'how': how, 'score': round(score, 3),
                        'workaround': (b.get('workaround') or '')[:300], 'url': b['url'],
                        'open_in': (b.get('open_in') or [])[-3:]})    # as listed in the release notes
        res.sort(key=lambda r: (r['how'] != 'code', -r['score'], STATUS_RANK[r['status']]))
        return res[:top]
