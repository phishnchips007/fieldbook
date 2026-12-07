import json
from pathlib import Path

import pytest


@pytest.fixture
def scan() -> dict:
    """A real lab scan with the raw evidence stripped."""
    return json.loads(Path("tests/fixtures/scan.json").read_text())
