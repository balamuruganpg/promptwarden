"""Regressions from verification review 0118."""

import pytest

from promptwarden.features import extract
from promptwarden.normalize import normalize


@pytest.mark.parametrize(
    "marked,plain",
    [
        ("g.r.e.e.n b l u e", "green blue"),
        ("g r e e n b.l.u.e", "green blue"),
        ("g．r．e．e．n\u00a0b l u e", "green blue"),
        ("g_r_e_e_n\tb l u e", "green\tblue"),
        ("g r e e n b·l·u·e", "green blue"),
        ("g-r-e-e-n-blue", "green-blue"),
        ("red-g-r-e-e-n", "red-green"),
        ("red-g-r-e-e-n-blue", "red-green-blue"),
        ("red-gr-ee-n-blue", "red-green-blue"),
    ],
)
def test_adjacent_letter_splits_preserve_boundaries(marked: str, plain: str) -> None:
    assert normalize(marked) == normalize(plain) == plain
    assert normalize(normalize(marked)) == plain
    assert extract(marked) == extract(plain)


@pytest.mark.parametrize(
    "text",
    [
        "red-up-to-us-blue",
        "red-g-r-e-e-n--blue",
        "red--g-r-e-e-n-blue",
        "-g-r-e-e-n-blue",
        "red-g-r-e-e-n-",
    ],
)
def test_hyphen_repair_keeps_other_hyphen_boundaries(text: str) -> None:
    assert normalize(text) == text
