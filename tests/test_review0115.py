"""Regressions from verification review 0115."""

import pytest

from promptwarden.features import extract
from promptwarden.normalize import normalize


@pytest.mark.parametrize("gap", ["\u200b", "\u2060", "\u00ad", "\x07", "\udfff", "\u200b\u2060"])
def test_ordinary_word_stays_intact_at_ignorable_gap(gap: str) -> None:
    plain = "Meet at noon."
    marked = f"Meet at{gap}noon."
    assert normalize(marked) == normalize(plain) == "meet at noon."
    assert normalize(normalize(marked)) == "meet at noon."
    assert extract(marked) == extract(plain)


@pytest.mark.parametrize(
    "marked,plain",
    [
        ("g r e e n-blue", "green-blue"),
        ("g\tr\te\te\tn-blue", "green-blue"),
        ("red-g r e e n", "red-green"),
        ("red-g\tr\te\te\tn", "red-green"),
        ("red-g r e e n-blue", "red-green-blue"),
        ("g.r.e.e.n-blue", "green-blue"),
        ("red-g.r.e.e.n", "red-green"),
    ],
)
def test_letter_spacing_next_to_compound_hyphen(marked: str, plain: str) -> None:
    assert normalize(marked) == normalize(plain) == plain
    assert normalize(normalize(marked)) == plain
    assert extract(marked) == extract(plain)
