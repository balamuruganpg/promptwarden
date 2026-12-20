"""Regressions from verification review 0116."""

import pytest

from promptwarden.features import extract
from promptwarden.normalize import normalize

_GAPS = ["\u200b", "\u2060", "\u00ad", "\x07", "\udfff", "\u200b\u2060"]


@pytest.mark.parametrize("gap", _GAPS)
@pytest.mark.parametrize("plain", ["the mat", "the man", "the mall", "the mare"])
def test_article_keeps_observed_word_boundary(gap: str, plain: str) -> None:
    marked = plain.replace(" ", gap)
    assert normalize(marked) == normalize(plain) == plain
    assert normalize(normalize(marked)) == plain
    assert extract(marked) == extract(plain)


@pytest.mark.parametrize("gap", _GAPS)
def test_gap_inside_complete_pronoun_still_joins(gap: str) -> None:
    assert normalize(f"the{gap}m") == "them"
    assert normalize(f"the{gap}m{gap}all") == "them all"
