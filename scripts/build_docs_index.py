"""Build the private index of Cisco NX-OS configuration and troubleshooting guides.

The guides listed in docs/sources.json (9.3(x), 10.2(x), 10.6(x)) are downloaded from cisco.com, split into one
chunk per PDF page with its chapter, section and printed page number, and written to data/docs_index.json.gz.

The index holds Cisco text: like the message catalog it goes to the private bucket only, never into git:
    python scripts/build_docs_index.py                 # needs pdftotext (poppler-utils) and access to www.cisco.com
    aws s3 cp data/docs_index.json.gz s3://nxos-syslog-data-220147487199/docs/docs_index.json.gz
"""
import gzip
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / 'build' / 'docs-cache'
OUT = ROOT / 'data' / 'docs_index.json.gz'
FOOTER_RE = re.compile(r'^\s*Cisco Nexus 9000 .*(Guide|Reference)[^\n]*Release [0-9.()x]+\s*$', re.I)
PAGE_NO_RE = re.compile(r'^\s*([ivxlc]+|\d{1,4})\s*$', re.I)
TOC_RE = re.compile(r'\.{5,}|, on page \d+')
SKIP_CHAPTER_RE = re.compile(r'New and Changed|Preface|Trademarks|Bias-Free|Communications, Services|Obtaining Documentation', re.I)
MAX_CHARS = 4000


def fetch(url, dest):
    if dest.exists() and dest.stat().st_size > 10000:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(['curl', '-sSfL', '--max-time', '600', '-o', str(dest), url], check=True)  # urllib gets 403
    return dest


def pages(pdf):
    text = subprocess.run(['pdftotext', '-layout', str(pdf), '-'], capture_output=True, check=True).stdout
    return text.decode('utf-8', 'replace').split('\f')


def chunk(page_text):
    """(chapter, section, printed page, body) of one PDF page, or None for front matter and index pages."""
    lines = [l.rstrip() for l in page_text.split('\n')]
    nonempty = [l.strip() for l in lines if l.strip()]
    if len(nonempty) < 4 or sum(1 for l in nonempty if TOC_RE.search(l)) > 3:
        return None
    printed = ''
    for i in range(len(lines) - 1, -1, -1):          # footer: book title + release, then the page number
        if FOOTER_RE.match(lines[i]):
            rest = [l for l in lines[i + 1:] if l.strip()]
            printed = rest[0].strip() if rest and PAGE_NO_RE.match(rest[0]) else ''
            lines = lines[:i]
            break
    head = [l.strip() for l in lines[:6] if l.strip()][:2]  # running header: chapter, section
    chapter = head[0] if head else ''
    section = head[1] if len(head) > 1 else ''
    if len(section) > 120 or len(chapter) > 120:       # no running header on this page
        chapter = section = ''
    if SKIP_CHAPTER_RE.search(chapter + ' ' + section):
        return None
    if chapter:                                        # drop the running header from the text
        dropped = 0
        for i, l in enumerate(lines):
            if l.strip() and dropped < 2 and l.strip() in (chapter, section):
                lines[i] = ''
                dropped += 1
            elif l.strip():
                break
    body = re.sub(r'\s+', ' ', '\n'.join(lines)).strip()
    return chapter, section, printed, body[:MAX_CHARS]


def main():
    sources = json.loads((ROOT / 'docs' / 'sources.json').read_text())
    out = []
    for s in sources:
        pdf = fetch(s['pdf'], CACHE / f"{s['release']}-{Path(s['pdf']).name}")
        n = 0
        for idx, pg in enumerate(pages(pdf), start=1):
            c = chunk(pg)
            if not c or len(c[3]) < 200:
                continue
            chapter, section, printed, body = c
            out.append({'release': s['release'], 'guide': s['guide'], 'book': s['title'],
                        'chapter': chapter, 'section': section, 'page': printed,
                        'url': f"{s['pdf']}#page={idx}", 'text': body})
            n += 1
        print(f"{s['release']:5} {s['guide']:18} {n:4} pages", file=sys.stderr)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(OUT, 'wt', encoding='utf-8') as f:
        json.dump(out, f, ensure_ascii=False)
    print(f'{len(out)} chunks -> {OUT} ({OUT.stat().st_size // 1024} KB)', file=sys.stderr)


if __name__ == '__main__':
    main()
