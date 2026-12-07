import json
from pathlib import Path

import pytest

from fieldbook.agents.baseline import TLS13_QUOTE, baseline
from fieldbook.agents.claims import review
from fieldbook.knowledge.fetch import MAX_CHARS, chunk, pieces, sections
from fieldbook.prioritize import load_assets, prioritize


def test_sections_split_on_numbered_headings_only():
    text = "Intro text\n3.1 Overview\nbody\n100 Bureau Drive\n1. Introduction ........ 4\nAppendix A. Terms\nmore"
    assert [t for t, _ in sections(text)] == ["Front matter", "3.1 Overview", "Appendix A. Terms"]


def test_passages_stay_short_and_keep_their_source():
    long = ". ".join(["A sentence about key encapsulation"] * 200)
    assert all(len(p) <= MAX_CHARS * 2 for p in pieces(long))
    doc = {
        "id": "fips-203",
        "title": "FIPS 203",
        "publisher": "NIST",
        "status": "final",
        "url": "u",
        "sha256": "h",
    }
    cs = chunk(doc, "1. Introduction\n" + "ML-KEM is a key-encapsulation mechanism. " * 5)
    assert (
        cs[0]["id"] == "fips-203#1"
        and cs[0]["section"] == "1. Introduction"
        and cs[0]["status"] == "final"
    )


PASSAGES = [
    {"id": "openssl#1", "status": "final", "text": "OpenSSL 3.5 adds X25519MLKEM768 to the default key shares."},
    {"id": "draft#3", "status": "draft", "text": f"This draft defines three {TLS13_QUOTE} - X25519MLKEM768, ..."},
]  # fmt: skip


def plan(retrieve):
    scan = json.loads(Path("tests/fixtures/scan.json").read_text())
    items = prioritize(scan, load_assets("lab/assets.yaml"))
    claims = baseline(scan, items, retrieve)
    return review(
        claims, {o["id"]: o for o in scan["observations"]}, {p["id"]: p for p in PASSAGES}
    )


def recommendations(reviewed):
    return {
        c["id"].split("-", 1)[1].rsplit("-", 1)[0]: c
        for c in reviewed
        if c["kind"] == "recommendation"
    }


def test_recommendations_cite_a_final_passage_and_pass_validation():
    reviewed = plan(
        lambda q: [
            p for p in PASSAGES if all(w.lower() in p["text"].lower() for w in q.split()[:1])
        ]
    )
    recs = recommendations(reviewed)
    assert all(c["status"] == "accepted" for c in reviewed), [c for c in reviewed if c["problems"]]
    assert recs["payments-api"]["citation_ids"] == ["openssl#1"]


def test_a_tls12_server_is_told_to_move_to_tls13_first_with_a_checked_quote():
    rec = recommendations(plan(lambda q: PASSAGES))["internal-api"]
    assert "TLS 1.3 on internal-api first" in rec["text"]
    assert rec["quoted_spans"] == [TLS13_QUOTE] and rec["status"] == "accepted"


def test_without_passages_nothing_is_recommended():
    assert recommendations(plan(lambda q: [])) == {}


CHUNKS = Path("knowledge/cache/chunks.json")


@pytest.mark.skipif(not CHUNKS.exists(), reason="standards not downloaded (make knowledge)")
def test_the_quoted_tls13_span_is_still_in_the_downloaded_draft():
    texts = [" ".join(c["text"].split()) for c in json.loads(CHUNKS.read_text())]
    assert any(TLS13_QUOTE in t for t in texts)
