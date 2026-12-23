"""The Docker suites must run the images docker-compose.yml pins, not a copy of old digests."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.compose_images import compose_image

OLD, NEW = "sha256:" + "a" * 64, "sha256:" + "b" * 64


def _compose(tmp_path: Path, *images: str) -> Path:
    path = tmp_path / "docker-compose.yml"
    path.write_text("services:\n" + "".join(f"    image: {i}\n" for i in images), encoding="utf-8")
    return path


def test_compose_image_follows_the_pin(tmp_path: Path) -> None:
    for digest in (OLD, NEW):
        path = _compose(
            tmp_path, f"nginx:1-alpine@{digest}", f"other/nginx:1@{'sha256:' + 'c' * 64}"
        )
        assert compose_image("nginx", path) == f"nginx@{digest}"


@pytest.mark.parametrize("images", [(), ("nginx:alpine",), (f"nginx:1@{OLD}", f"nginx:2@{NEW}")])
def test_compose_image_refuses_a_missing_floating_or_ambiguous_pin(
    tmp_path: Path, images: tuple[str, ...]
) -> None:
    with pytest.raises(LookupError):
        compose_image("nginx", _compose(tmp_path, *images))


def test_docker_suites_hold_no_digest_of_a_compose_image() -> None:
    copied = re.compile(r"(nginx|postgres|busybox|qmcgaw/gluetun|muniftanjim/stremthru)@sha256:")
    suites = [
        path
        for path in Path(__file__).parent.glob("test_*.py")
        if "STREMIOGUARD_DOCKER_TESTS" in path.read_text(encoding="utf-8")
    ]
    assert suites
    assert [p.name for p in suites if copied.search(p.read_text(encoding="utf-8"))] == []
