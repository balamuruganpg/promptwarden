"""claude-burn7 refill 2 (2026-12-31): card windows inside short runs, checksum digit checks."""

from __future__ import annotations

from pathlib import Path

import pytest

from promptwarden import Warden
from promptwarden.rules import luhn_ok, verhoeff_check_digit, verhoeff_checksum, verhoeff_ok

_MISSING = str(Path(__file__).parent / "missing-model.json")


@pytest.fixture(scope="module")
def rules_only() -> Warden:
    return Warden(model_path=_MISSING)


@pytest.mark.parametrize(
    "text",
    [
        "4111 1111 1111 1111 1",
        "4111111111111111 1",
        "378282246310005 1",
        "4222222222222 1",
        "4222222222222 123456",
        "4111.1111.1111.1111 22",
        "card 4111-1111-1111-1111 99 thanks",
        # controls that already flagged
        "4111111111111111",
        "4111 1111 1111 1111",
        "4222222222222 1234567",
        "4111 1111 1111 1111 9999",
    ],
)
def test_card_followed_by_short_extra_group_flags(rules_only: Warden, text: str) -> None:
    result = rules_only.scan(text)
    assert result.flagged
    assert "credit_card" in result.signals


@pytest.mark.parametrize(
    "text",
    [
        # Contiguous digits are not sub-windowed; the 17-digit run fails Luhn.
        "41111111111111111",
        "4111111111111112",
        "0000 0000 0000 0000 0",
        "IMEI: 4111 1111 1111 1111 1",
        "order 1234 5678 9012 3",
    ],
)
def test_card_window_controls_stay_quiet(rules_only: Warden, text: str) -> None:
    assert "credit_card" not in rules_only.scan(text).signals


@pytest.mark.parametrize("value", ["²³", "¹²³⁴", "4111111111111111²", "①②"])
def test_checksums_reject_non_decimal_digits_without_raising(value: str) -> None:
    assert value.isdigit()
    assert luhn_ok(value) is False
    assert verhoeff_ok(value) is False
    with pytest.raises(ValueError, match="verhoeff expects"):
        verhoeff_checksum(value)
    with pytest.raises(ValueError, match="verhoeff expects"):
        verhoeff_check_digit(value)


def test_checksums_unchanged_for_ascii_digits() -> None:
    assert luhn_ok("79927398713")
    assert not luhn_ok("79927398714")
    assert luhn_ok("4111111111111111")
    digit = verhoeff_check_digit("23456789012")
    assert verhoeff_ok("23456789012" + digit)
