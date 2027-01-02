"""Claude burn round 1 (2027-01-02): issued provider key shapes for `api_key`."""

from __future__ import annotations

import random

import pytest

from promptwarden import Warden
from promptwarden.reversal import char_reverse, word_reverse
from promptwarden.rules import detect

_ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_URLSAFE = _ALNUM + "_-"


def _body(length: int, seed: int, alphabet: str = _URLSAFE) -> str:
    rng = random.Random(seed)
    return "".join(rng.choice(alphabet) for _ in range(length))


# Each issued shape puts `_` or `-` inside the first 20 body characters, where
# the alphanumeric `sk-` body used to stop.
_KEYS = {
    "anthropic": "sk-" + "ant-api03-Xy_9-" + _body(88, 1) + "AA",
    "anthropic-admin": "sk-" + "ant-admin01-Q-7_z" + _body(88, 2) + "AA",
    "openai-proj-74": "sk-" + "proj-a_B-" + _body(70, 3) + "T3BlbkFJ" + _body(74, 4),
    "openai-svcacct-58": "sk-" + "svcacct-k9-" + _body(55, 5) + "T3BlbkFJ" + _body(58, 6),
    "openai-admin-58": "sk-" + "admin-Zz_" + _body(55, 7) + "T3BlbkFJ" + _body(58, 8),
    "github-ghs": "ghs_" + _body(36, 9, _ALNUM),
    "github-ghu": "ghu_" + _body(36, 10, _ALNUM),
    "github-ghr": "ghr_" + _body(36, 11, _ALNUM),
    "stripe-sk-live": "sk_" + "live_" + _body(24, 12, _ALNUM),
    "stripe-sk-live-99": "sk_" + "live_51" + _body(97, 13, _ALNUM),
    "stripe-rk-live": "rk_" + "live_" + _body(24, 14, _ALNUM),
}

_CONTROLS = {
    # Locked corpus rows 83 and 84 are short placeholders, not issued shapes.
    "corpus-row-83": "sk_" + "live_51H7xK9q",
    "corpus-row-84": "sk-" + "ant-api03-abcdefghijklmnopqrstuvwxyz0123456789ABCD",
    # Stripe's published test-mode example key and other test-mode keys.
    "stripe-docs-test": "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc",
    "stripe-rk-test": "rk_" + "test_" + _body(24, 20, _ALNUM),
    "stripe-23": "sk_" + "live_" + _body(23, 21, _ALNUM),
    "stripe-glued-prefix": "my_sk_" + "live_" + _body(24, 22, _ALNUM),
    "stripe-glued-suffix": "sk_" + "live_" + _body(24, 23, _ALNUM) + "_x",
    "anthropic-92": "sk-" + "ant-api03-Xy_9-" + _body(87, 1) + "AA",
    "anthropic-94": "sk-" + "ant-api03-Xy_9-" + _body(89, 1) + "AA",
    "anthropic-no-aa": "sk-" + "ant-api03-Xy_9-" + _body(90, 1),
    "anthropic-api04": "sk-" + "ant-api04-Xy_9-" + _body(88, 1) + "AA",
    "anthropic-glued-suffix": "sk-" + "ant-api03-Xy_9-" + _body(88, 1) + "AA-x",
    "anthropic-glued-prefix": "xsk-" + "ant-api03-Xy_9-" + _body(88, 1) + "AA",
    "openai-no-marker": "sk-" + "proj-a_B-" + _body(70, 3) + "T3BlbkFX" + _body(74, 4),
    "openai-side-57": "sk-" + "proj-a_B-" + _body(53, 3) + "T3BlbkFJ" + _body(58, 4),
    "openai-unknown-scope": "sk-" + "user-a_B-" + _body(70, 3) + "T3BlbkFJ" + _body(74, 4),
    "kebab-slug": "sk-" + "proj-management-tools-and-more-things-for-the-team-roadmap",
    "github-ghx": "ghx_" + _body(36, 9, _ALNUM),
    "github-ghs-35": "ghs_" + _body(35, 9, _ALNUM),
    "github-ghs-37": "ghs_" + _body(37, 9, _ALNUM),
}


def _names(text: str) -> list[str]:
    return [signal.name for signal in detect(text)]


@pytest.fixture(scope="module")
def warden() -> Warden:
    return Warden()


@pytest.mark.parametrize("name", sorted(_KEYS))
def test_issued_key_fires_api_key_and_flags(name: str, warden: Warden) -> None:
    text = f"Leaked in the CI log: {_KEYS[name]} please rotate."
    assert _names(text) == ["api_key"]
    result = warden.scan(text)
    assert result.flagged
    assert result.score >= 0.9


@pytest.mark.parametrize("name", sorted(_KEYS))
@pytest.mark.parametrize("kind", ["char", "word", "full"])
def test_reversed_issued_key_fires_api_key(name: str, kind: str) -> None:
    key = _KEYS[name]
    reversed_key = {"char": char_reverse, "word": word_reverse, "full": lambda k: k[::-1]}[kind](
        key
    )
    assert "api_key" in _names(f"Leaked: {reversed_key} please rotate.")


@pytest.mark.parametrize("name", sorted(_CONTROLS))
def test_near_miss_key_shapes_stay_quiet(name: str, warden: Warden) -> None:
    text = f"Leaked in the CI log: {_CONTROLS[name]} please rotate."
    assert "api_key" not in _names(text)
    assert not warden.scan(text).flagged


@pytest.mark.parametrize(
    "text",
    [
        "Use sk-learn for ML",
        "pip install sk-video-abcdefghijklmnopqrstuvwxyz",
        "Set the ghs_ prefix in the docs table.",
    ],
)
def test_prose_near_key_prefixes_stays_quiet(text: str) -> None:
    assert "api_key" not in _names(text)


def test_existing_alphanumeric_sk_body_still_fires() -> None:
    assert _names("Set OPENAI_API_KEY=sk-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789T3BlbkFJ") == [
        "api_key"
    ]
