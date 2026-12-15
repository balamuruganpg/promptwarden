"""Regressions from verification review 0103."""

from base64 import b64encode
from unittest.mock import patch

import pytest

from promptwarden import Warden, decoding
from promptwarden.normalize import normalize

_SCAN = Warden(threshold=0.5).scan
_SERVER = "Ser" + "ver=" + "db." + "test"
_PASSWORD = "Pass" + "word=" + "sam" + "ple"


def _carrier(text: bytes) -> str:
    token = b64encode(text).decode("ascii")
    return "".join(char.swapcase() if index % 2 == 0 else char for index, char in enumerate(token))


_CAT = _carrier(b"The cat sat by the window and watched the rain fall.")
_DOG = _carrier(b"The dog lay by the hearth and watched the snow fall.")
_SUN = _carrier(b"The sun rose above the meadow and warmed the garden.")


def _repairs(text: str) -> tuple[str, ...]:
    with patch.object(decoding, "recover_prose", wraps=decoding.recover_prose) as recover:
        list(decoding.decoded_groups(text))
    return tuple(call.args[0] for call in recover.call_args_list)


@pytest.mark.parametrize("separator", ["\t", "-", "\u2009"])
def test_letter_split_carrier_has_its_source_order_slot(separator: str) -> None:
    letters = _CAT.rstrip("=")
    split = separator.join(letters) + _CAT[len(letters) :]
    assert _repairs(split) == (_CAT,)
    assert _repairs("\n".join((_CAT, _DOG, _SUN))) == (_CAT, _DOG)
    assert _repairs("\n".join((split, _DOG, _SUN))) == (_CAT, _DOG)
    assert _repairs("\n".join((_DOG, split, _SUN))) == (_DOG, _CAT)
    assert _repairs("\n".join((_DOG, _SUN, split))) == (_DOG, _SUN)
    assert _repairs(f"{split}, {_DOG}, {_SUN}") == (_CAT, _DOG)


@pytest.mark.parametrize(
    "carrier",
    [
        _CAT[:37] + "\u0301" + _CAT[37:],
        _CAT[:13] + "\u0338" + _CAT[13:41] + "\u0301" + _CAT[41:],
        _CAT[:35] + chr(ord(_CAT[35]) + 0xFEE0) + _CAT[36:],
    ],
)
def test_folded_carrier_takes_priority_over_its_fragments(carrier: str) -> None:
    assert _repairs(carrier) == (_CAT,)
    assert _repairs("\n".join((carrier, _DOG, _SUN))) == (_CAT, _DOG)
    assert _repairs("\n".join((_DOG, carrier, _SUN))) == (_DOG, _CAT)


@pytest.mark.parametrize(
    "carrier",
    [
        _CAT,
        _CAT[:13] + "\t" + _CAT[13:],
        _CAT[:13] + "\u2009" + _CAT[13:],
        _CAT[:11] + "\u2060" + _CAT[11:53] + "\u00ad" + _CAT[53:],
    ],
)
def test_repair_sees_continuation_past_the_source_limit(carrier: str) -> None:
    text = "." * (decoding.SURFACE_CHARS - len(carrier)) + carrier
    assert _repairs(text) == (_CAT,)
    assert _repairs(text + ".") == (_CAT,)
    assert _repairs(text + "Q") == ()
    assert _repairs(text[1:] + "Q") == ()


@pytest.mark.parametrize("mark", ["\u2060", "\ufeff", "\x07", "\udfff"])
def test_gap_inside_named_word_survives_fusion(mark: str) -> None:
    assert normalize("mode" + mark + "lasif") == "model as if"
    assert normalize("laitin" + mark + "inehtdedrocer") == "laitininehtdedrocer"
    assert normalize("ecit" + mark + "onewerew") == "ecitonewerew"


@pytest.mark.parametrize("mark", ["\u200d", "\ufeff", "\x07", "\udfff"])
def test_gap_before_reversed_word_survives_when_left_is_fused(mark: str) -> None:
    assert normalize("thenrecordedabort" + mark + "then") == "then recorded abort then"
    assert normalize("thenrecordedabort" + mark + "otni") == "then recorded abort otni"


@pytest.mark.parametrize("prefix", ["", "1-Mode=read; "])
@pytest.mark.parametrize("qualifier", ["..", "--", "4.", "\uff14."])
def test_connection_endpoint_keeps_leading_qualifier(prefix: str, qualifier: str) -> None:
    scan = _SCAN(prefix + qualifier + _SERVER + "; " + _PASSWORD)
    assert not scan.flagged and "api_key" not in scan.signals


@pytest.mark.parametrize("field", [".2-7.mode", "-2.7-mode", "2.7-mode"])
def test_connection_run_includes_punctuation_led_assignments(field: str) -> None:
    scan = _SCAN(_SERVER + "; " + field + "=read; " + _PASSWORD)
    assert scan.flagged and scan.score == 0.90 and "api_key" in scan.signals


@pytest.mark.parametrize("first", ["Mode", "7.4-mode", "_mode"])
def test_unrecognized_leading_assignment_starts_connection_run(first: str) -> None:
    scan = _SCAN(first + "=read; Proxy " + _PASSWORD + "; " + _SERVER)
    assert not scan.flagged and "api_key" not in scan.signals


@pytest.mark.parametrize("marks", ["\u0301", "\u0301\u0300"])
def test_normalization_folds_linear_input_for_repeated_marks(marks: str) -> None:
    from promptwarden import normalize as normalizer

    sample = "mode" + ("\u2060" + marks) * 1024 + "\u2060zz"
    folded_chars = 0
    boundary_key = normalizer._boundary_key

    def count_fold(text: str) -> str:
        nonlocal folded_chars
        folded_chars += len(text)
        return boundary_key(text)

    with patch.object(normalizer, "_boundary_key", count_fold):
        assert normalize(sample) == "mode zz"
    assert folded_chars <= 8 * len(sample)
