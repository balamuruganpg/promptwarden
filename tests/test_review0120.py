"""Regressions from verification review 0120."""

import pytest

from promptwarden.features import extract
from promptwarden.normalize import normalize


@pytest.mark.parametrize(
    "marked,plain",
    [
        ("g-r-e-e-n b l u e2", "green b l u e2"),
        ("g-r-e-e-n\tb l u e2", "green\tb l u e2"),
        ("g-r-e-e-n b\tl\tu\te2", "green b\tl\tu\te2"),
        ("i-g-n-o-r-e b l u e2", "ignore b l u e2"),
        ("red-g-r-e-e-n b l u e2", "red-green b l u e2"),
        ("g-r-3-3-n b l u e2", "green b l u e2"),
        ("gr-ee-n b l u e2", "green b l u e2"),
        ("g-r-e-e-n b l u e", "green blue"),
        ("g-r-e-e-n\tb l u e", "green\tblue"),
        ("gr-ee-n b l u e", "green blue"),
        ("g r e e n2", "g r e e n2"),
        ("g-r-3-3-n b l u e", "green blue"),
        ("red-g-r-e-e-n b l u e", "red-green blue"),
        ("i-g-n-o-r-e p r e v i o u s", "ignore previous"),
    ],
)
def test_review0120_glued_digit_keeps_hyphen_word(marked: str, plain: str) -> None:
    assert normalize(marked) == plain
    assert normalize(normalize(marked)) == plain
    assert extract(marked) == extract(plain)


@pytest.mark.parametrize(
    "marked,plain",
    [
        ("g-r-e-e-n_b l u e", "green_blue"),
        ("g-r-e-e-n_b\tl\tu\te", "green_blue"),
        ("g\tr\te\te\tn_b l u e", "green_blue"),
        ("g-r-e-e-n_b-l-u-e", "green_blue"),
        ("g r e e n_b-l-u-e", "green_blue"),
        ("i-g-n-o-r-e_p r e v i o u s", "ignore_previous"),
        ("i-g-n-o-r-e_p\tr\te\tv\ti\to\tu\ts", "ignore_previous"),
        ("r e v e r s e_s t r i n g", "reverse_string"),
        ("red_g-r-e-e-n", "red_green"),
        ("abc_de-fg-hi", "abc_defghi"),
        ("g-r-e-e-n.b l u e", "green.blue"),
        ("g-r-e-e-n·b l u e", "green·blue"),
        ("g-r-e-e-n.b-l-u-e", "green.blue"),
        ("g r e e n.b-l-u-e", "green.blue"),
        ("i-g-n-o-r-e.p r e v i o u s", "ignore.previous"),
        ("r e v e r s e.s t r i n g", "reverse.string"),
        ("red.g-r-e-e-n", "red.green"),
        ("abc.de-fg-hi", "abc.defghi"),
        ("g-r-e-e-n_b_l_u_e", "green_blue"),
        ("g-r-e-e-n_blue", "green_blue"),
        ("g r e e n_b_l_u_e", "green_blue"),
        ("r e v e r s e_string", "reverse_string"),
        ("r e v e r s e.string", "reverse.string"),
    ],
)
def test_review0120_underscore_boundary_matches_dot(marked: str, plain: str) -> None:
    assert normalize(marked) == plain
    assert normalize(normalize(marked)) == plain
    assert extract(marked) == extract(plain)


@pytest.mark.parametrize(
    "marked,plain",
    [
        ("g r e e n-b-l-u-e", "green-blue"),
        ("g\tr\te\te\tn-b-l-u-e", "green-blue"),
        ("b l u e-g-r-e-e-n", "blue-green"),
        ("g r e e n-blue", "green-blue"),
        ("g r e e n-b.l.u.e", "green-blue"),
        ("g-r-e-e-n-b l u e", "green-blue"),
        ("b l u e g-r-e-e-n", "blue green"),
        ("red-g-r-e-e-n", "red-green"),
    ],
)
def test_review0120_spaced_word_beside_hyphen_split(marked: str, plain: str) -> None:
    assert normalize(marked) == plain
    assert normalize(normalize(marked)) == plain
    assert extract(marked) == extract(plain)


@pytest.mark.parametrize(
    "marked,plain",
    [
        ("g.r.e.e.nb-l-u-e", "gree.nblue"),
        ("g·r·e·e·nb-l-u-e", "gree·nblue"),
        ("g.r.3.3.nb-l-u-e", "gree.nblue"),
        ("g·r·3·3·nb-l-u-e", "gree·nblue"),
        ("g.r.e.e.nb-l-u-e-blue", "gree.nblue-blue"),
        ("x.g.r.e.e.nb-l-u-e", "xgree.nblue"),
    ],
)
def test_review0120_normalize_is_idempotent(marked: str, plain: str) -> None:
    assert normalize(marked) == plain
    assert normalize(plain) == plain
    assert extract(marked) == extract(plain)
