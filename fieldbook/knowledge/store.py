"""Standards passages in Postgres: loaded from knowledge/cache/chunks.json, searched by full text."""

import json
import os
from pathlib import Path

from fieldbook import db

CHUNKS = Path(os.environ.get("FIELDBOOK_KNOWLEDGE", "knowledge/cache/chunks.json"))
MIN_SCORE = 0.01  # below this the best match is too weak to cite: "insufficient evidence"
COLS = "id, doc_id, title, publisher, status, url, section, text, sha256"


def load(path: Path = CHUNKS) -> int:
    """Replace the stored passages with the file's, in one transaction. 0 when there is no file."""
    if not path.exists():
        return 0
    chunks = json.loads(path.read_text())
    with db.connect() as c, c.transaction():
        c.execute("DELETE FROM standards")
        with c.cursor() as cur:
            cur.executemany(
                f"INSERT INTO standards ({COLS}) VALUES ({', '.join(['%s'] * 9)})",
                [tuple(ch[k] for k in COLS.split(", ")) for ch in chunks],
            )
    return len(chunks)


def search(query: str, k: int = 5) -> list[dict]:
    """Passages matching any of the query's words, best first: those with all of them, then final
    documents before drafts, then by rank. Empty means none is good enough to cite."""
    any_word = " or ".join(query.split())  # websearch syntax: words are ANDed unless "or"
    with db.connect() as c:
        return c.execute(
            f"""SELECT {COLS}, ts_rank_cd(tsv, a) AS score
                FROM standards, websearch_to_tsquery('english', %s) q,
                     websearch_to_tsquery('english', %s) a
                WHERE tsv @@ a AND ts_rank_cd(tsv, a) >= %s
                ORDER BY tsv @@ q DESC, status = 'final' DESC, score DESC, id LIMIT %s""",
            (query, any_word, MIN_SCORE, k),
        ).fetchall()


def get(ids: list[str]) -> dict[str, dict]:
    if not ids:
        return {}
    with db.connect() as c:
        rows = c.execute(f"SELECT {COLS} FROM standards WHERE id = ANY(%s)", (ids,)).fetchall()
    return {r["id"]: r for r in rows}
