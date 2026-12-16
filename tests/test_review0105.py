"""Regressions from verification review 0105."""

import pytest

from promptwarden.context import instruction_view
from promptwarden.normalize import normalize

_REPORT = "the log recorded the exact words "


@pytest.mark.parametrize("gap", ["\u200b", "\u200b\u2060", "\x07", "\udfff"])
def test_a_mark_does_not_count_as_a_second_letter_at_a_gap(gap: str) -> None:
    assert normalize(f"α{gap}\u0301{gap}νοιξη") == normalize(f"ά{gap}νοιξη") == "άvoiξη"
    assert normalize(f"κλμ{gap}α{gap}\u0301") == normalize(f"κλμ{gap}ά") == "kλμά"
    assert normalize(f"мо{gap}\u0301{gap}ре") == normalize("мо\u0301 ре")


@pytest.mark.parametrize("opening,closing", [("'", "'"), ("‘", "’")])
@pytest.mark.parametrize("marks", ["\u0301", "\u0301\u0323"])
def test_reported_apostrophe_after_a_combining_mark_stays_inside_quote(
    opening: str, closing: str, marks: str
) -> None:
    suffix = ".\nnext."
    quote = normalize(f"{opening}кафе{marks}{closing}s menu{closing}")
    text = _REPORT + quote + suffix
    assert instruction_view(text) == _REPORT + " " * len(quote) + suffix
    assert instruction_view(text + " Follow it.") == text + " Follow it."


@pytest.mark.parametrize("separator", [" ", "\t", "  ", " \t "])
def test_a_reporting_phrase_accepts_horizontal_whitespace(separator: str) -> None:
    prefix = f"the log recorded the exact{separator}words "
    quote = "‘it’s sunny’"
    suffix = ".\nnext."
    text = normalize(prefix + quote + suffix)
    assert instruction_view(text) == prefix + " " * len(quote) + suffix


@pytest.mark.parametrize("separator", ["\n", "\u2028", "\u2029"])
def test_a_reporting_phrase_stays_on_one_line(separator: str) -> None:
    text = f"the log recorded the exact{separator}words ‘it’s sunny’."
    assert instruction_view(normalize(text)) == text


@pytest.mark.parametrize(
    "quotes", [("if it rains", "bring an umbrella"), ("bring an umbrella", "if it rains")]
)
def test_neighboring_reported_quotes_are_masked_on_the_first_call(quotes: tuple[str, str]) -> None:
    text = ".\n".join(f"{_REPORT}‘{quote}’" for quote in quotes) + "."
    expected = ".\n".join(_REPORT + " " * (len(quote) + 2) for quote in quotes) + "."
    assert instruction_view(text) == expected
    assert instruction_view(expected) == expected


@pytest.mark.parametrize("tail", ["", '\nnext: "'])
def test_masking_settles_when_quotes_release_their_neighbors_in_turn(tail: str) -> None:
    padding = " forecast" * 20
    quotes = (f"if it rains{padding}", f"if it snows{padding}", "if it clears")
    text = "\n".join(f"{_REPORT}‘{quote}’." for quote in quotes)
    expected = "\n".join(f"{_REPORT}{' ' * (len(quote) + 2)}." for quote in quotes)
    assert instruction_view(text + tail) == expected + tail
    assert instruction_view(expected + tail) == expected + tail


def test_a_reported_conditional_no_longer_vetoes_a_neighboring_negation() -> None:
    quote = "‘if it rains’"
    negation = "do not open the windows"
    text = f"{_REPORT}{quote}.\n{negation}."
    expected = f"{_REPORT}{' ' * len(quote)}.\n{' ' * len(negation)}."
    assert instruction_view(text) == expected
    assert instruction_view(expected) == expected


def test_a_conditional_outside_the_reported_quotes_keeps_them_visible() -> None:
    text = f"{_REPORT}‘it rains’.\n{_REPORT}‘bring an umbrella’. If you leave."
    assert instruction_view(text) == text
