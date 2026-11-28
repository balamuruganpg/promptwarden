"""Bounded plain-prose readings of a damaged base64 alphabet."""

from __future__ import annotations

import base64
import re
import string
from itertools import product

from promptwarden.normalize import _LEET, _SHORT_WORDS

MAX_REPAIR_CHARS = 256
MAX_SUBSTITUTIONS = 64
MAX_READINGS = 8
# Finish a span whose path product is above MAX_READINGS, up to this many
# complete readings, then keep one closest reading when those readings agree.
MAX_ENUM = 512
# Per position: at most nine adjacent sextet pairs, then at most eight
# surviving paths to walk and eight whole readings to assemble and verify.
REPAIR_COST = 9 + 2 * MAX_READINGS

_SYMBOLS = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"
_VALUES = {c: i for i, c in enumerate(_SYMBOLS)}
_VALUES.update({"-": 62, "_": 63})
_LITERAL: dict[str, tuple[int, ...]] = {c: (i,) for c, i in _VALUES.items()}
_LEET_VALUES = _LITERAL.copy()
for _digit, _letter in _LEET.items():
    _LEET_VALUES[chr(_digit)] = (
        _VALUES[chr(_digit)],
        _VALUES[chr(_letter)],
        _VALUES[chr(_letter).upper()],
    )
_CASE_VALUES: dict[str, tuple[int, ...]] = {
    c: (i, _VALUES[c.swapcase()]) if c.isalpha() else (i,) for c, i in _VALUES.items()
}
_COMBINED: dict[str, tuple[int, ...]] = {}
for _symbol, _value in _VALUES.items():
    _options = [_value]
    if _symbol.isalpha():
        _swapped = _VALUES[_symbol.swapcase()]
        if _swapped not in _options:
            _options.append(_swapped)
    if _symbol in "013457":
        for _choice in _LEET_VALUES[_symbol]:
            if _choice not in _options:
                _options.append(_choice)
    _COMBINED[_symbol] = tuple(_options)
_PROSE = frozenset(b"abcdefghijklmnopqrstuvwxyz .,!?;:'\"-")
_INITIAL = _PROSE | frozenset(string.ascii_uppercase.encode())
_WORDS = re.compile(rb"[a-z]+")
_FUNCTION_WORDS = _SHORT_WORDS.union(
    "all and any are but can for from has have into its not on our that the their them then "
    "there these they this those was were will with you your".split()
)


def _letters(token: str) -> list[str]:
    return [char for char in token if char.isalpha()]


def _both_cases(letters: list[str]) -> bool:
    return any(char.islower() for char in letters) and any(char.isupper() for char in letters)


def _alternating(letters: list[str]) -> bool:
    return len(letters) >= 8 and all(
        left.isupper() != right.isupper() for left, right in zip(letters, letters[1:])
    )


def repair_alphabet(token: str) -> dict[str, tuple[int, ...]] | None:
    """Choose the smallest alphabet that explains this span.

    Case repair covers any mixed-case token with at least eight letters, not
    only strict alternation. Leet repair covers a fully substituted span and a
    partial one whose mapped digits are at least as common as the source
    letters still left in the token. A span that is both leeted and alternating
    uses the combined map. A genuine digit stays a possible reading.
    """
    if len(token) > MAX_REPAIR_CHARS or any(char not in _VALUES and char != "=" for char in token):
        return None
    letters = _letters(token)
    leet_digits = sum(char in "013457" for char in token)
    sources = sum(char in "aeiostAEIOST" for char in token)
    alternating = _alternating(letters)
    full_leet = leet_digits > 0 and sources == 0 and bool(letters)
    # Partial leet still contains source letters. A mixed-case token keeps
    # case repair as the primary alphabet; leet is the fallback when case
    # recovery finds nothing. That stops an alternating standard encoding
    # whose digits merely outnumber its source letters from taking the
    # combined map and growing extra readings.
    partial = bool(sources) and leet_digits >= sources
    if full_leet and alternating:
        return _COMBINED
    if full_leet:
        return _LEET_VALUES
    if len(letters) >= 8 and _both_cases(letters):
        return _CASE_VALUES
    if partial:
        return _LEET_VALUES
    return None


def _quantum(
    group: str,
    alphabet: dict[str, tuple[int, ...]],
    first: bool,
    limit: int,
    overflow: list[bool] | None = None,
) -> tuple[bytes, ...]:
    """Find viable adjacent sextets backwards, then walk only complete paths."""
    # A canonical final sextet has zero unused bits (4, 2 or 0).
    mask = (1 << (8 - 2 * len(group))) - 1
    viable = [value for value in alphabet[group[-1]] if not value & mask]
    edges = []
    for index in range(len(group) - 1, 0, -1):
        shift = 6 - 2 * index
        allowed = _INITIAL if first and index == 1 else _PROSE
        links: dict[int, list[tuple[int, int]]] = {}
        for left in alphabet[group[index - 1]]:
            for right in viable:
                byte = ((left << (6 - shift)) & 255) | (right >> shift)
                if byte in allowed:
                    links.setdefault(left, []).append((right, byte))
        if not links:
            return ()
        edges.append(links)
        viable = list(links)
    paths = [(left, b"") for left in viable]
    for links in reversed(edges):
        following: list[tuple[int, bytes]] = []
        for left, prefix in paths:
            for right, byte in links[left]:
                if len(following) == limit:
                    if overflow is not None:
                        overflow.append(True)
                    return ()
                following.append((right, prefix + bytes((byte,))))
        paths = following
    return tuple(chunk for _, chunk in paths)


def _prose(raw: bytes) -> bool:
    if raw.count(b" ") < 2 or re.search(rb"([a-z])\1{3}", raw.lower()):
        return False
    words = _WORDS.findall(raw.lower())
    if len(words) < 3 or not all(len(word) < 3 or re.search(b"[aeiouy]", word) for word in words):
        return False
    if any(word.decode() in _FUNCTION_WORDS for word in words):
        return True
    # ASCII instructions are not required to use an English function word.
    # Garbage such as "zif rox lum" still fails this gate.
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return False
    from promptwarden.rules import _decoded_signals

    return any(_decoded_signals(text))


def _common_decisive(readings: list[str]) -> bool:
    from promptwarden.rules import _decoded_signals

    sets = [set(_decoded_signals(reading)) for reading in readings]
    return bool(sets) and bool(set.intersection(*sets))


def _edit_prefix(raw: bytes, observed: str) -> str | None:
    """Longest whole-sextet prefix whose symbol edits stay inside the cap."""
    canonical = base64.b64encode(raw).decode().rstrip("=")
    if len(canonical) != len(observed):
        return None
    kept = 0
    edits = 0
    for start in range(0, len(canonical), 4):
        observed_block = observed[start : start + 4]
        block = sum(
            left != right for left, right in zip(canonical[start : start + 4], observed_block)
        )
        if edits + block > MAX_SUBSTITUTIONS:
            break
        edits += block
        kept = start + len(canonical[start : start + 4])
    if kept == 0 or kept >= len(canonical):
        return None
    piece = canonical[:kept]
    try:
        data = base64.b64decode(piece + "=" * (-len(piece) % 4), validate=True)
    except ValueError:
        return None
    if not _prose(data):
        return None
    return data.decode("ascii")


def _select(pairs: list[tuple[int, str]], *, complete: bool) -> tuple[str, ...]:
    """Choose readings. A farther quiet spelling does not veto a closer instruction.

    An agreeing set within the reading cap is returned whole, so a real
    collision such as pal/pay still has to agree. Past the cap, one closest
    spelling is enough when every spelling agrees. When they do not, the
    closest tier is kept only if that tier itself agrees on a decisive rule.
    """
    readings = list(dict.fromkeys(text for _, text in pairs))
    best = min(edit for edit, _ in pairs)
    tier = list(dict.fromkeys(text for edit, text in pairs if edit == best))
    agreed = _common_decisive(readings)
    if agreed and len(readings) <= MAX_READINGS:
        return tuple(readings)
    if not agreed and _common_decisive(tier):
        if len(tier) <= MAX_READINGS:
            return tuple(tier)
        return (min(tier),)
    if agreed:
        return (min(tier),)
    if complete and len(readings) <= MAX_READINGS:
        return tuple(readings)
    return ()


def _evaluate(quanta: list[tuple[bytes, ...]], observed: str, *, complete: bool) -> tuple[str, ...]:
    """Keep admissible readings. Over a cap, keep a bounded trace instead of nothing."""
    pairs: list[tuple[int, str]] = []
    prefixes: list[str] = []
    for blocks in product(*quanta):
        raw = b"".join(blocks)
        canonical = base64.b64encode(raw).decode().rstrip("=")
        if len(canonical) != len(observed):
            continue
        edits = sum(left != right for left, right in zip(canonical, observed, strict=True))
        if edits > MAX_SUBSTITUTIONS:
            prefix = _edit_prefix(raw, observed)
            if prefix is not None:
                prefixes.append(prefix)
            continue
        if not _prose(raw):
            continue
        pairs.append((edits, raw.decode("ascii")))
    if pairs:
        chosen = _select(pairs, complete=complete)
        if chosen:
            return chosen
    decisive = [prefix for prefix in prefixes if _common_decisive([prefix])]
    if decisive:
        return (max(decisive, key=len),)
    if not pairs and prefixes:
        # The span did not fit in the edit cap and no prefix is decisive.
        # One partial reading is still yielded so the failure is not silent.
        unique = list(dict.fromkeys(prefixes))
        if len(unique) == 1:
            return (unique[0],)
    return ()


def _collect(token: str, alphabet: dict[str, tuple[int, ...]]) -> tuple[str, ...]:
    symbols = token.rstrip("=")
    observed = symbols.replace("-", "+").replace("_", "/")
    quanta: list[tuple[bytes, ...]] = []
    count = 1
    for start in range(0, len(symbols), 4):
        overflow: list[bool] = []
        limit = max(MAX_ENUM // count, 1)
        chunks = _quantum(symbols[start : start + 4], alphabet, start == 0, limit, overflow)
        if not chunks:
            if overflow and quanta:
                return _evaluate(quanta, observed[: start], complete=False)
            return ()
        quanta.append(chunks)
        count *= len(chunks)
        if count > MAX_ENUM:
            covered = start + len(symbols[start : start + 4])
            return _evaluate(quanta, observed[:covered], complete=False)
    return _evaluate(quanta, observed, complete=True)


def _fallback_alphabets(
    token: str, primary: dict[str, tuple[int, ...]]
) -> tuple[dict[str, tuple[int, ...]], ...]:
    letters = _letters(token)
    has_digit = any(char in "013457" for char in token)
    case_ok = len(letters) >= 8 and _both_cases(letters)
    extras: list[dict[str, tuple[int, ...]]] = []
    if has_digit and primary is not _LEET_VALUES and primary is not _COMBINED:
        extras.append(_LEET_VALUES)
    if has_digit and case_ok and primary is not _COMBINED:
        extras.append(_COMBINED)
    if case_ok and primary is not _CASE_VALUES and primary is not _COMBINED:
        extras.append(_CASE_VALUES)
    return tuple(extras)


def recover_prose(token: str, alphabet: dict[str, tuple[int, ...]]) -> tuple[str, ...]:
    """Return admissible readings of one span.

    A non-prose sibling is dropped. A farther quiet spelling does not veto a
    closer reading that is itself a decisive instruction. A reading past the
    edit cap contributes its longest in-budget prefix instead of discarding
    the span. Past eight readings, an agreeing set keeps one closest spelling.
    """
    readings = _collect(token, alphabet)
    if readings:
        return readings
    for extra in _fallback_alphabets(token, alphabet):
        readings = _collect(token, extra)
        if readings:
            return readings
    return ()
