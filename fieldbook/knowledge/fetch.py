"""Download the standards corpus, extract text and split it into cited passages (SPEC §9).

Runs on the host (it needs the internet; the app containers don't): `make knowledge`.
Writes knowledge/cache/<id>.<ext> (raw, hashed) and knowledge/cache/chunks.json.
"""

import hashlib
import html
import json
import re
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import yaml

SOURCES = Path(__file__).with_name("sources.yaml")
CACHE = Path("knowledge/cache")
MAX_CHARS = 1500  # one passage stays short enough to quote and to show in the UI
# "3.1 Overview" or "Appendix A. Terms"; not an address ("100 Bureau Drive") or a contents line ("Intro .... 4").
HEADING = re.compile(
    r"^(?:\d{1,2}(?:\.\d{1,2}){0,3}|Appendix [A-Z](?:\.\d{1,2})*)\.?\s+[A-Z][^\n]{2,70}$"
)
CONTENTS = re.compile(r"\.{3,}|\s\d{1,3}$")
SKIP = {"script", "style", "nav", "header", "footer"}
HEADINGS = {"h1", "h2", "h3", "h4"}
# curl verifies TLS against the system trust store (python.org builds of Python ship none).
CURL = ["curl", "-fsSL", "--proto", "=https", "-m", "90", "-A", "fieldbook-knowledge/0.1"]


class _Text(HTMLParser):
    """HTML to text, with a blank line before each heading so sections can be found."""

    def __init__(self) -> None:
        super().__init__()
        self.out: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in SKIP:
            self.skip += 1
        if tag in HEADINGS:
            self.out.append("\n\n## ")
        if tag in ("p", "li", "br", "div", "pre", "tr"):
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in SKIP and self.skip:
            self.skip -= 1
        if tag in HEADINGS:
            self.out.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)


def extract(raw: bytes, url: str) -> str:
    if raw[:5] == b"%PDF-":
        from io import BytesIO

        from pypdf import PdfReader

        return "\n".join(p.extract_text() or "" for p in PdfReader(BytesIO(raw)).pages)
    text = raw.decode("utf-8", "replace")
    if url.endswith(".txt"):
        return text
    p = _Text()
    p.feed(text)
    return html.unescape("".join(p.out))


def sections(text: str) -> list[tuple[str, str]]:
    """Split text at section headings: '3.1 Overview', 'Appendix A', or '## ' from HTML."""
    out, title, buf = [], "Front matter", []
    for line in [*text.splitlines(), "## end"]:  # the sentinel heading flushes the last section
        s = line.strip()
        if s.startswith("## ") or (HEADING.match(s) and not CONTENTS.search(s)):
            if "".join(buf).strip():
                out.append((title, "\n".join(buf)))
            title, buf = s.removeprefix("## ").strip(), []
        else:
            buf.append(line)
    return out


def pieces(body: str) -> list[str]:
    """Paragraphs packed into passages of up to MAX_CHARS; one huge paragraph is cut at sentence ends."""
    out, piece = [], ""
    for para in [" ".join(p.split()) for p in re.split(r"\n\s*\n", body) if p.strip()]:
        if piece and len(piece) + len(para) > MAX_CHARS:
            out.append(piece)
            piece = ""
        piece = f"{piece} {para}".strip()
        while len(piece) > MAX_CHARS * 2:
            cut = piece.rfind(". ", 0, MAX_CHARS) + 1 or MAX_CHARS
            out.append(piece[:cut].strip())
            piece = piece[cut:].strip()
    return out + [piece] if piece else out


def chunk(doc: dict, text: str) -> list[dict]:
    meta = {k: doc.get(k) for k in ("title", "publisher", "status", "url", "sha256")}
    found = [
        (title, p) for title, body in sections(text) for p in pieces(body) if len(p) >= 80
    ]  # skip page furniture
    return [{**meta, "doc_id": doc["id"], "id": f"{doc['id']}#{i}", "section": title[:120], "text": p}
            for i, (title, p) in enumerate(found, 1)]  # fmt: skip


def main() -> int:
    CACHE.mkdir(parents=True, exist_ok=True)
    docs = yaml.safe_load(SOURCES.read_text())["sources"]
    out = []
    for d in docs:
        path = next(CACHE.glob(f"{d['id']}.*"), None)
        if path and "--refresh" not in sys.argv:  # already downloaded: re-chunk without fetching
            raw = path.read_bytes()
        else:
            raw = subprocess.run([*CURL, d["url"]], capture_output=True, check=True).stdout
            (CACHE / f"{d['id']}.{'pdf' if raw[:5] == b'%PDF-' else 'txt'}").write_bytes(raw)
        d["sha256"] = hashlib.sha256(raw).hexdigest()
        cs = chunk(d, extract(raw, d["url"]))
        print(
            f"{d['id']:<16} {len(raw) / 1e6:5.2f} MB  {len(cs):4d} passages  sha256 {d['sha256'][:12]}"
        )
        out += cs
    (CACHE / "chunks.json").write_text(json.dumps(out, indent=1))
    print(f"{len(out)} passages from {len(docs)} documents -> {CACHE / 'chunks.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
