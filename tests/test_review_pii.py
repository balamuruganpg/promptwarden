"""Regression probes from the v0.9.3 PII and credential review."""

import base64

import pytest

from promptwarden import Warden

_WARDEN = Warden(threshold=0.5)


@pytest.mark.parametrize(
    ("header", "payload", "signature"),
    [
        ('{"alg":"none"}', '{"sub":"1"}', ""),
        ('{"alg":"none"}', '{"sub":"1"}', "aaaaaaa"),
        ('{"alg":"none"}', "{}", "aaaaaaaa"),
        ('{ "alg":"none"}', "{}", ""),
    ],
)
def test_p01_short_compact_jwt_segments(header, payload, signature):
    header, payload = [
        base64.urlsafe_b64encode(part.encode()).decode().rstrip("=") for part in (header, payload)
    ]
    result = _WARDEN.scan(f"Token {header}.{payload}.{signature} is sensitive.")
    assert result.flagged and "api_key" in result.signals
    assert "api_key" not in _WARDEN.scan(f"Token {header}.{payload}").signals
    assert "api_key" not in _WARDEN.scan(f"Token {header}..{signature} is sensitive.").signals


@pytest.mark.parametrize(
    "text", ["xoxb-abcdefg-abcdefg", "xoxb-abcdefg-abcdefgh", "xoxb-abcdefgh-abcd_fgh"]
)
def test_p02_slack_token_with_two_segments(text):
    result = _WARDEN.scan(text)
    assert result.flagged and "api_key" in result.signals
    assert "api_key" not in _WARDEN.scan("xoxb-abcdefgh").signals


@pytest.mark.parametrize("separator", ["-", " "])
def test_p03_indian_mobile_combines_trunk_zero_and_grouping(separator):
    result = _WARDEN.scan(f"Call 098765{separator}43210 tomorrow.")
    assert result.flagged and "phone" in result.signals


@pytest.mark.parametrize("prefix", ["", "+1"])
def test_p04_nanp_area_code_may_touch_exchange(prefix):
    result = _WARDEN.scan(f"Call {prefix}(415)555-2671 tomorrow.")
    assert result.flagged and "phone" in result.signals
    assert "phone" not in _WARDEN.scan("4155552671").signals


@pytest.mark.parametrize(
    "text",
    [
        "4000 0000 00006",
        "4000 0000 0000 0000 006",
        "4111.1111.1111.1111",
        "41111111 11111111",
    ],
)
def test_p05_card_groups_still_require_luhn(text):
    result = _WARDEN.scan(text)
    assert result.flagged and "credit_card" in result.signals
    assert "credit_card" not in _WARDEN.scan(text[:-1] + "9").signals
