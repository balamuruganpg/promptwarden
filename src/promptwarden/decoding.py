"""Bounded worklist of UTF-8 readings for decisive instruction checks."""

from __future__ import annotations

import base64
import re
from collections import deque
from collections.abc import Iterator
from itertools import islice
from typing import NamedTuple
from urllib.parse import quote, unquote_to_bytes

from promptwarden.carrier import MAX_REPAIR_CHARS, REPAIR_COST, recover_prose, repair_alphabet
from promptwarden.compose import encoding_surface
from promptwarden.context import _QUOTED
from promptwarden.normalize import delete_ignorables
from promptwarden.reversal import char_reverse, masked_surface, word_reverse

# Four layers cover three transport wrappers around an already encoded input.
# Tokens are ASCII: charging input length before each attempt upper-bounds
# decoded bytes too, including failed/overlapping parses of base64 and hex.
MAX_DEPTH = 4
TOKEN_CHARS = 4096
SURFACE_CHARS = 16 * 1024
TOTAL_BYTES = 32 * 1024
MAX_ATTEMPTS = 64

_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/_=-])")
_B64_GAP = re.compile(
    r"(?<![A-Za-z0-9+/_=-])(?=([A-Za-z0-9+/_-]{8,}+)[ \t]"
    r"([A-Za-z0-9+/_-]{8,}+={0,2})(?![A-Za-z0-9+/_=-]))"
)
_B32 = re.compile(r"(?<![\w=])[A-Z2-7]{32,}+={0,6}(?![\w=])")
_HEX = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{32,}(?![0-9A-Za-z])")
_URL_TOKEN = re.compile(r"[A-Za-z0-9._~+%/-]+")
_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
_BROKEN_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_FORM_SPACE = re.compile(r"(?<=[A-Za-z0-9])\+(?=[A-Za-z0-9%])")
_URI_SEPARATORS = frozenset("/?&=#")
# Unicode whitespace that compatibility-folds to one ASCII space.
_COMPAT_SPACES = dict.fromkeys((0x00A0, *range(0x2000, 0x200B), 0x202F, 0x205F, 0x3000), " ")


def _base64(token: str) -> bytes:
    # Padding can be omitted, but a supplied pad must be complete and valid.
    missing = -len(token) % 4
    if missing and "=" in token:
        raise ValueError("incomplete base64 padding")
    token += "=" * missing
    return base64.b64decode(token, altchars=b"-_", validate=True)


def _base32(token: str) -> bytes:
    if "=" not in token:
        token += "=" * (-len(token) % 8)
    raw = base64.b32decode(token)
    if base64.b32encode(raw).decode("ascii") != token:
        raise ValueError("noncanonical base32 payload")
    return raw


def _percent(token: str) -> str:
    return unquote_to_bytes(token).decode("utf-8")


def _preserve_escape_order(match: re.Match[str]) -> str:
    """Reserve intact percent syntax for the source-order decoder.

    Reassigning a valid escape to a different word can detach an instruction
    from its reported quote. Keep the punctuation slots for other codecs.
    Damaged escape syntax can still be restored by reversing the carrier.
    """
    token = match[0]
    if "%" in token and not _BROKEN_ESCAPE.search(token):
        return token.replace("%", "!")
    return token


def _surfaces(text: str, *, root: bool) -> Iterator[tuple[str, bool]]:
    """Yield strict views with a flag for source-order alphabet repair."""

    masked = masked_surface(text)
    # Intact tokens can occur anywhere in a document. Cap the extra copies
    # for case-preserving repair/reversal, including when one token is huge.
    sample = masked[:SURFACE_CHARS]
    rejoined = delete_ignorables(sample)
    if not rejoined.isascii():
        rejoined = rejoined.translate(_COMPAT_SPACES)
    # Use this view for repair order so raw fragments cannot compete with
    # their carrier. Keep it separate from other changes such as padding joins
    # and lookalike folding, which can change an otherwise complete spelling.
    eligible = sample if rejoined == sample else masked_surface(rejoined)
    yield masked, eligible == sample
    if eligible != sample:
        yield eligible, True

    seen = {sample, eligible}
    repaired = encoding_surface(rejoined)
    if repaired != rejoined and (repaired := masked_surface(repaired)) not in seen:
        seen.add(repaired)
        yield repaired, True

    if not root:
        return
    reversible = _URL_TOKEN.sub(_preserve_escape_order, sample) if "%" in sample else sample
    for transform in (char_reverse, word_reverse):
        view = masked_surface(transform(reversible))
        if view in seen:
            continue
        seen.add(view)
        yield view, False
        repaired = encoding_surface(view)
        if repaired != view:
            repaired = masked_surface(repaired)
            if repaired not in seen:
                seen.add(repaired)
                yield repaired, False


class _Base64Gap(NamedTuple):
    token: str
    start: int
    right_start: int
    equal_halves: bool


def _base64_gaps(text: str) -> Iterator[_Base64Gap]:
    for match in _B64_GAP.finditer(text, 0, SURFACE_CHARS + 1):
        start, end = match.start(), match.end(2)
        if end <= SURFACE_CHARS and 32 <= end - start - 1 <= TOKEN_CHARS:
            left, right = match.groups()
            yield _Base64Gap(left + right, start, match.start(2), left == right)


def _candidates(text: str, gaps: list[_Base64Gap]) -> Iterator[tuple[str, str]]:
    """Yield ``(kind, token)`` in codec order."""

    for kind, pattern in (("hex", _HEX), ("base64", _B64), ("base32", _B32)):
        for match in pattern.finditer(text):
            start, end = match.span()
            yield kind, text[start : min(end, start + TOKEN_CHARS)]
    if "%" in text or "+" in text:
        for match in _URL_TOKEN.finditer(text):
            start, end = match.span()
            token = text[start : min(end, start + TOKEN_CHARS)]
            escapes = _ESCAPE.search(token)
            if escapes:
                yield "percent", token
            if (
                end - start <= TOKEN_CHARS
                and "+" in token
                and "/" not in token
                and not _BROKEN_ESCAPE.search(token)
                and len(_FORM_SPACE.findall(token)) >= (1 if escapes else 2)
                and _whole_percent_value(text, start, end)
            ):
                yield "form", token
    for gap in gaps:
        yield "base64", gap.token


class _RepairSpan(NamedTuple):
    token: str
    start: int
    gap: _Base64Gap | None = None


def _repair_tokens(spans: list[_RepairSpan], failed: set[str] | None = None) -> Iterator[str]:
    """Order repairs on one surface and exclude competing halves of a join."""

    eligible = spans if failed is None else [span for span in spans if span.token in failed]
    # Any eligible fragment of a join with unequal halves competes with that join.
    # Only these occurrences are excluded, so a standalone copy can still be repaired.
    suppressed: set[int] = set()
    for span in eligible:
        if (gap := span.gap) is not None and not gap.equal_halves:
            suppressed.update((gap.start, gap.right_start))
    for span in eligible:
        if span.gap is not None or span.start not in suppressed:
            yield span.token


def _whole_percent_value(text: str, start: int, end: int) -> bool:
    left = text[start - 1 : start] if start else ""
    right = text[end : end + 1]
    if (not left or left.isspace()) and (not right or right.isspace()):
        return True
    if not left or not right:
        return False
    # Literal quotes can frame a value. URI separators touching the quotes
    # still make it part of a path or query.
    before_quote = text[start - 2 : start - 1] if start >= 2 else ""
    after_quote = text[end + 1 : end + 2]
    if before_quote in _URI_SEPARATORS or after_quote in _URI_SEPARATORS:
        return False
    quoted = _QUOTED.match(text, start - 1)
    return quoted is not None and quoted.end() == end + 1


def _failed_root_percent(text: str, surface: str, parses: dict[str, str | None]) -> Iterator[str]:
    if not parses:
        return
    # Masking can shorten the text after a token while preserving its offsets.
    for match in _URL_TOKEN.finditer(text, 0, SURFACE_CHARS):
        start, end = match.span()
        if end - start > TOKEN_CHARS:
            continue
        token = match[0]
        if (
            token in parses
            and parses[token] is None
            and surface[start:end] == token
            and not _BROKEN_ESCAPE.search(token)
            and len(_ESCAPE.findall(token)) >= 2
            and _whole_percent_value(text, start, end)
        ):
            yield token


def decoded_groups(text: str) -> Iterator[tuple[str, ...]]:
    """Yield strict singletons first, then complete groups of possible repairs.

    Depth, attempted bytes and candidate count are shared across codecs,
    orientations and repairs. Intermediate carriers need only be UTF-8.
    Deleet and casefold of a decoded payload happen after this generator
    returns and do not add attempts, depth, or candidate bytes. The bounds
    above are the whole decoding budget. Base64 alphabet recovery follows
    all strict readings. Root percent reversal uses the allowance left
    after both.
    """
    alphabets: dict[str, dict[str, tuple[int, ...]] | None] = {}

    def alphabet_for(token: str) -> dict[str, tuple[int, ...]] | None:
        # Reject impossible lengths before a join can reserve a repair slot
        # or displace a fragment. Alphabet substitutions leave padding intact.
        remainder = len(token) % 4
        if remainder == 1 or (remainder and token.endswith("=")):
            return None
        if token not in alphabets:
            alphabets[token] = repair_alphabet(token)
        return alphabets[token]

    def prepared_surfaces(
        parent: str, *, root: bool
    ) -> Iterator[tuple[str, list[_Base64Gap], list[_RepairSpan]]]:
        for surface, repair in _surfaces(parent, root=root):
            gaps = list(_base64_gaps(surface))
            spans: list[_RepairSpan] = []
            if repair:
                # Inspect one character past the window so a token cut by it
                # cannot look complete.
                for match in _B64.finditer(surface, 0, SURFACE_CHARS + 1):
                    start, end = match.span()
                    if end <= SURFACE_CHARS and end - start <= MAX_REPAIR_CHARS:
                        token = match[0]
                        if alphabet_for(token) is not None:
                            spans.append(_RepairSpan(token, start))
                for gap in gaps:
                    if len(gap.token) <= MAX_REPAIR_CHARS and alphabet_for(gap.token) is not None:
                        spans.append(_RepairSpan(gap.token, gap.start, gap))
                # Identical halves share a slot and retain their priority if
                # the budget only fits one repair at this position.
                spans.sort(key=lambda span: (span.start, span.gap is None or span.gap.equal_halves))
            yield surface, gaps, spans

    root_surfaces = list(prepared_surfaces(text, root=True))
    # Reserve strict attempts and repair charges for the first two distinct
    # eligible spellings on the source-order root views.
    root_repairs = dict.fromkeys(
        token for _, _, spans in root_surfaces for token in _repair_tokens(spans)
    )
    root_protected = set(islice(root_repairs, 2))
    untried_protected = root_protected.copy()
    queue = deque([(text, 0)])
    seen = {text}
    attempted: set[tuple[str, str]] = set()
    failed_base64_utf8: set[str] = set()
    failed_repairs: dict[str, None] = {}
    percent_parses: dict[str, str | None] = {}
    failed_percent: dict[str, None] = {}
    bytes_left = TOTAL_BYTES

    def filler_limit(pending_count: int) -> int:
        still = len(untried_protected)
        possible = min(2, pending_count + still)
        need = possible * REPAIR_COST + still
        if possible == 0 or need >= MAX_ATTEMPTS:
            return MAX_ATTEMPTS
        return MAX_ATTEMPTS - need

    while queue and len(attempted) < MAX_ATTEMPTS:
        parent, depth = queue.popleft()
        surfaces = root_surfaces if depth == 0 else list(prepared_surfaces(parent, root=False))
        possible_repairs = {token for _, _, spans in surfaces for token in _repair_tokens(spans)}
        pending_repairs = set(failed_repairs)
        pending_repairs.update(possible_repairs & failed_base64_utf8)
        for index, (surface, gaps, spans) in enumerate(surfaces):
            if len(attempted) >= MAX_ATTEMPTS:
                break
            skipped: dict[tuple[str, str], None] = {}
            yielded: list[str] = []
            filler_ceiling = filler_limit(len(pending_repairs))

            def consider(kind: str, token: str) -> None:
                nonlocal bytes_left, filler_ceiling
                attempted.add((kind, token))
                bytes_left -= len(token)
                try:
                    if kind == "base64":
                        untried_protected.discard(token)
                        child = _base64(token).decode("utf-8")
                    elif kind == "base32":
                        child = _base32(token).decode("utf-8")
                    elif kind == "hex":
                        child = bytes.fromhex(token[: len(token) // 2 * 2]).decode("utf-8")
                    elif kind == "form":
                        child = _percent(token.replace("+", " "))
                    else:
                        child = percent_parses[token] = _percent(token)
                except UnicodeDecodeError:
                    if kind == "percent":
                        percent_parses[token] = None
                    if kind == "base64":
                        failed_base64_utf8.add(token)
                        if token in possible_repairs:
                            pending_repairs.add(token)
                except ValueError:
                    pass
                else:
                    if child not in seen:
                        seen.add(child)
                        yielded.append(child)
                        if depth + 1 < MAX_DEPTH:
                            queue.append((child, depth + 1))
                filler_ceiling = filler_limit(len(pending_repairs))

            for kind, token in _candidates(surface, gaps):
                if len(attempted) >= MAX_ATTEMPTS:
                    break
                if (kind, token) in attempted or len(token) > bytes_left:
                    continue
                protected = kind == "base64" and token in root_protected
                if not protected and len(attempted) >= filler_ceiling:
                    skipped[kind, token] = None
                    continue
                consider(kind, token)
            for kind, token in skipped:
                if len(attempted) >= MAX_ATTEMPTS or len(attempted) >= filler_ceiling:
                    break
                if (kind, token) not in attempted and len(token) <= bytes_left:
                    consider(kind, token)
            failed_repairs.update(dict.fromkeys(_repair_tokens(spans, failed_base64_utf8)))
            if depth == 0 and index == 0:
                failed_percent = dict.fromkeys(_failed_root_percent(text, surface, percent_parses))
            for child in yielded:
                yield (child,)

    attempts_left = MAX_ATTEMPTS - len(attempted)
    for token in failed_repairs:
        if attempts_left < REPAIR_COST:
            break
        charge = REPAIR_COST * len(token)
        if charge > bytes_left:
            continue
        alphabet = alphabet_for(token)
        if alphabet is None:
            continue
        attempts_left -= REPAIR_COST
        bytes_left -= charge
        readings = recover_prose(token, alphabet)
        if readings and (len(readings) > 1 or readings[0] not in seen):
            if len(readings) == 1:
                seen.add(readings[0])
            yield readings

    for token in failed_percent:
        inverses = dict.fromkeys((word_reverse(token), char_reverse(token)))
        inverses.pop(token, None)
        untried = [inverse for inverse in inverses if inverse not in percent_parses]
        charge = sum(map(len, untried))
        # Budget for the complete comparison, even when the first looks decisive.
        if len(untried) > attempts_left or charge > bytes_left:
            continue
        attempts_left -= len(untried)
        bytes_left -= charge
        for inverse in untried:
            try:
                percent_parses[inverse] = _percent(inverse)
            except UnicodeDecodeError:
                percent_parses[inverse] = None
        restored = {
            reading
            for inverse in inverses
            if (reading := percent_parses[inverse]) is not None
            and quote(reading, safe="") == _ESCAPE.sub(lambda match: match[0].upper(), inverse)
        }
        if len(restored) == 1:
            (child,) = restored
            if child not in seen:
                seen.add(child)
                yield (child,)


def decoded_views(text: str) -> Iterator[str]:
    """Yield distinct, individually determined texts in decoding order."""
    for readings in decoded_groups(text):
        if len(readings) == 1:
            yield readings[0]
