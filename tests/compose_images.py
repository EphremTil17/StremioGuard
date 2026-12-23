"""The images `docker-compose.yml` pins, for the opt-in Docker suites.

The suites read the pins instead of repeating them: with its own copy of a digest, a suite run
on a Dependabot update would test the image being replaced and pass whatever the new one does.
"""

from __future__ import annotations

import re
from pathlib import Path

COMPOSE_FILE = Path(__file__).resolve().parent.parent / "docker-compose.yml"
_PINNED_IMAGE = re.compile(
    r"^\s+image:\s+(?P<repository>[^\s:@]+):[^\s@]+@(?P<digest>sha256:[0-9a-f]{64})\s*$",
    re.MULTILINE,
)


def compose_image(repository: str, compose_file: Path = COMPOSE_FILE) -> str:
    """Return the one ``repository@sha256:...`` pin in the Compose file."""
    digests = [
        match["digest"]
        for match in _PINNED_IMAGE.finditer(compose_file.read_text(encoding="utf-8"))
        if match["repository"] == repository
    ]
    if len(digests) != 1:
        raise LookupError(f"expected one digest pin of {repository}, found {len(digests)}")
    return f"{repository}@{digests[0]}"
