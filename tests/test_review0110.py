"""Regressions from verification review 0110."""

import pytest

from promptwarden.features import extract
from promptwarden.normalize import normalize

_GAPS = ["\u200b", "\u2060", "\u00ad", "\x07", "\udfff", "\u200b\u2060"]


@pytest.mark.parametrize("gap", _GAPS)
@pytest.mark.parametrize(
    "plain", ["sea turtle", "piano world", "bamboo fern", "sea turtle swims", "in town", "no way"]
)
def test_ordinary_word_gap_is_a_space(gap: str, plain: str) -> None:
    marked = plain.replace(" ", gap)
    assert normalize(marked) == normalize(plain) == plain
    assert normalize(normalize(marked)) == plain
    assert extract(marked) == extract(plain)


@pytest.mark.parametrize("gap", _GAPS)
def test_gap_inside_a_recognized_word_still_joins(gap: str) -> None:
    assert normalize(f"in{gap}to") == "into"
    assert normalize(f"thenreco{gap}rdednow") == "then recorded now"
    assert normalize(gap.join("sea")) == "sea"
    assert normalize(f"co{gap}\u0301ffee") == "coffee"
