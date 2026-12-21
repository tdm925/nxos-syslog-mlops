"""Search in the Cisco NX-OS guides (private index built by scripts/build_docs_index.py).

One chunk per guide page: release train (93x / 102x / 106x), guide, chapter, section, printed page, PDF link, text.
search() returns the best pages of the release train that matches the NX-OS version, with one or two sentences
of the page as a snippet: the engineer sees where to read, the full text stays on cisco.com.
"""
import gzip
import json
import re

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import linear_kernel

RELEASES = ('93x', '102x', '106x')
MIN_SCORE = 0.20
SNIPPET_CHARS = 240
_WORD = re.compile(r'[A-Za-z][A-Za-z0-9]+')


def norm(text):
    """Split codes and commands into words: L2RIB_DUPLICATE_HOST -> l2rib duplicate host."""
    return re.sub(r'[_\-/%:()\[\]<>]', ' ', text or '').lower()


def release_for(version):
    """NX-OS version -> guide release train: 9.x -> 93x, 10.0-10.2 -> 102x, 10.3 and later -> 106x."""
    m = re.match(r'\s*(\d+)\.(\d+)', version or '')
    if not m:
        return '93x'
    major, minor = int(m.group(1)), int(m.group(2))
    if major < 10:
        return '93x'
    return '102x' if minor <= 2 else '106x'


class DocsIndex:
    def __init__(self, path):
        with gzip.open(path, 'rt', encoding='utf-8') as f:
            self.chunks = json.load(f)
        self.by_rel = {}
        for rel in RELEASES:
            idx = [i for i, c in enumerate(self.chunks) if c['release'] == rel]
            if not idx:
                continue
            # the section title counts three times: it says what the page is about
            texts = [norm(' '.join([self.chunks[i]['section']] * 3 + [self.chunks[i]['chapter'], self.chunks[i]['text']]))
                     for i in idx]
            vec = TfidfVectorizer(stop_words='english', sublinear_tf=True, min_df=2, max_df=0.4,
                                  token_pattern=r'(?u)\b[a-z][a-z0-9]+\b')
            self.by_rel[rel] = (idx, vec, vec.fit_transform(texts))

    def search(self, query, version=None, k=2, exclude=(), prefer=()):
        """Best pages for the query; with prefer, only pages of those guides."""
        rel = release_for(version)
        if rel not in self.by_rel:
            return []
        idx, vec, mat = self.by_rel[rel]
        q = vec.transform([norm(query)])
        if q.nnz == 0:
            return []
        scores = linear_kernel(q, mat).ravel()
        if prefer:
            scores = scores * [1.0 if self.chunks[i]['guide'] in prefer else 0.0 for i in idx]
        out = []
        for j in scores.argsort()[::-1][:20]:
            if scores[j] < MIN_SCORE or len(out) >= k:
                break
            c = self.chunks[idx[j]]
            key = (c['guide'], c['section'] or c['page'])
            if key in exclude or any((o['guide'], o['section'] or o['page']) == key for o in out):
                continue
            out.append({'guide': c['guide'], 'release': c['book'].split('Release')[-1].strip(' ,') or rel,
                        'book': c['book'], 'chapter': c['chapter'], 'section': c['section'], 'page': c['page'],
                        'url': c['url'], 'snippet': snippet(c['text'], query), 'score': round(float(scores[j]), 3)})
        return out


# Sentences that are CLI examples, syslog output or table/procedure scaffolding, not explanation
NOISE_RE = re.compile(
    r'%?\b[A-Z][A-Z0-9_]+-\d-[A-Z0-9_]+|Error Message|\b\d{1,2}:\d{2}:\d{2}\b|#|\bExample\b|Command or Action|Procedure\b|\bStep \d|'
    r'\bTable \d+:|\bFigure \d+:|Command Purpose|What to do next|^See the |\bswitch\(|^\s*(show|config|interface|feature|no)\s|\|')


def readable(sentence):
    """Plain explanatory prose: no output/CLI markers, at most two bullets, mostly words."""
    if NOISE_RE.search(sentence) or sentence.count('•') > 2:
        return False
    tokens = sentence.split()
    return len(tokens) >= 6 and sum(t.isalpha() for t in tokens) / len(tokens) >= 0.6


def snippet(text, query):
    """The prose sentence of the page that shares the most words with the query, cut to SNIPPET_CHARS.
    Empty when the page has only examples and command tables (then the page shows section and page only)."""
    words = {w for w in _WORD.findall(norm(query)) if len(w) > 3}
    best, best_n = '', 0
    for s in re.split(r'(?<=[.!?])\s+', text):
        s = s.strip().lstrip('• ').strip()
        if not readable(s):
            continue
        n = len(words & set(_WORD.findall(norm(s))))
        if n > best_n and 30 <= len(s) <= 600:
            best, best_n = s, n
    best = best.strip()
    return best if len(best) <= SNIPPET_CHARS else best[:SNIPPET_CHARS].rsplit(' ', 1)[0] + ' ...'
