"""Bounded worklist of UTF-8 readings for decisive instruction checks."""

from __future__ import annotations

import base64
import re
from bisect import bisect_left, bisect_right
from collections import deque
from collections.abc import Iterator
from itertools import islice
from typing import NamedTuple
from urllib.parse import quote, unquote_to_bytes

from promptwarden.carrier import MAX_REPAIR_CHARS, REPAIR_COST, recover_prose, repair_alphabet
from promptwarden.compose import encoding_surface
from promptwarden.context import _QUOTED
from promptwarden.normalize import _is_ignorable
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
# A 0x / 0X prefix is allowed, so `0x` + hex of an instruction is still a candidate.
_HEX = re.compile(
    r"(?:(?<![0-9A-Za-z])|(?<=0[xX])(?<![0-9A-Za-z]0[xX]))[0-9A-Fa-f]{32,}(?![0-9A-Za-z])"
)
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


class _Surface(NamedTuple):
    text: str
    positions: list[int] | None = None
    repair: bool = True
    bounded: bool = False

    def window(self) -> int:
        return (
            SURFACE_CHARS if self.positions is None else bisect_left(self.positions, SURFACE_CHARS)
        )

    def source_span(self, start: int, end: int) -> tuple[int, int]:
        if self.positions is None:
            return start, end
        return self.positions[start], self.positions[end - 1] + 1


def _surfaces(text: str, *, root: bool) -> Iterator[_Surface]:
    """Yield strict views and keep the source offsets of forward repairs."""

    masked = masked_surface(text)
    # Keep a separator and a following character visible while repairing a
    # boundary. Offset checks below still exclude bytes outside the window.
    end = SURFACE_CHARS + 2
    raw_positions = None
    if len(masked) == len(text):
        sample = masked[:end]
        offsets: range | list[int] = range(len(sample))
    else:
        # Context masking can remove ignorables before applying its masks.
        raw_positions = [index for index, char in enumerate(text[:end]) if not _is_ignorable(char)]
        sample = masked[: len(raw_positions)]
        offsets = raw_positions
    kept = [index for index, char in enumerate(sample) if not _is_ignorable(char)]
    positions = [offsets[index] for index in kept]
    rejoined = "".join(sample[index] for index in kept).translate(_COMPAT_SPACES)
    eligible = sample if rejoined == sample else masked_surface(rejoined)
    # Once removed marks or folded spaces restore a carrier, only its
    # rejoined spelling is eligible. The masked source still feeds strict codecs.
    raw = _Surface(masked, raw_positions, repair=eligible == sample)
    yield raw
    if eligible != sample:
        yield _Surface(eligible, positions.copy(), bounded=True)

    seen = {sample, eligible}
    repaired = encoding_surface(rejoined, positions)
    if repaired != rejoined and (repaired := masked_surface(repaired)) not in seen:
        seen.add(repaired)
        yield _Surface(repaired, positions, bounded=True)

    if not root:
        return
    sample = masked[: raw.window()]
    seen.add(sample)
    reversible = _URL_TOKEN.sub(_preserve_escape_order, sample) if "%" in sample else sample
    for transform in (char_reverse, word_reverse):
        view = masked_surface(transform(reversible))
        if view in seen:
            continue
        seen.add(view)
        yield _Surface(view, repair=False)
        repaired = encoding_surface(view)
        if repaired != view:
            repaired = masked_surface(repaired)
            if repaired not in seen:
                seen.add(repaired)
                yield _Surface(repaired, repair=False)


class _Base64Gap(NamedTuple):
    token: str
    start: int
    end: int
    right_start: int
    equal_halves: bool


def _base64_gaps(text: str, limit: int) -> Iterator[_Base64Gap]:
    for match in _B64_GAP.finditer(text, 0, limit + 1):
        start, end = match.start(), match.end(2)
        if end <= limit and 32 <= end - start - 1 <= TOKEN_CHARS:
            left, right = match.groups()
            yield _Base64Gap(left + right, start, end, match.start(2), left == right)


def _candidates(text: str, gaps: list[_Base64Gap], limit: int | None) -> Iterator[tuple[str, str]]:
    """Yield ``(kind, token)`` in codec order."""

    for kind, pattern in (("hex", _HEX), ("base64", _B64), ("base32", _B32)):
        for match in pattern.finditer(text):
            start, end = match.span()
            if limit is None or end <= limit:
                yield kind, text[start : min(end, start + TOKEN_CHARS)]
    if "%" in text or "+" in text:
        for match in _URL_TOKEN.finditer(text):
            start, end = match.span()
            if limit is not None and end > limit:
                continue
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
    end: int
    gap: _Base64Gap | None = None


class _PreparedSurface(NamedTuple):
    view: _Surface
    gaps: list[_Base64Gap]
    spans: list[_RepairSpan]


def _surface_repairs(spans: list[_RepairSpan], failed: set[str] | None) -> Iterator[_RepairSpan]:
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
            yield span


def _repair_tokens(
    surfaces: list[_PreparedSurface], failed: set[str] | None = None
) -> Iterator[str]:
    """Rank repairs by source offset across all forward views of a parent."""

    candidates: list[tuple[int, int, str]] = []
    restored: list[list[tuple[int, int]]] = []
    for index in range(len(surfaces) - 1, -1, -1):
        view, _, spans = surfaces[index]
        for span in _surface_repairs(spans, failed):
            start, end = view.source_span(span.start, span.end)
            if any(_contained_fragment(start, end, whole) for whole in restored):
                continue
            candidates.append((start, index, span.token))
        if view.bounded:
            restored.append(
                [view.source_span(span.start, span.end) for span in spans if span.gap is None]
            )
    # Keep the per-view tie order for identical halves of a one-gap join.
    candidates.sort(key=lambda candidate: candidate[:2])
    yield from (token for _, _, token in candidates)


def _contained_fragment(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    index = bisect_right(spans, start, key=lambda span: span[0]) - 1
    if index < 0:
        return False
    left, right = spans[index]
    return end <= right and (start, end) != (left, right)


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

    def prepared_surfaces(parent: str, *, root: bool) -> Iterator[_PreparedSurface]:
        for view in _surfaces(parent, root=root):
            limit = view.window()
            gaps = list(_base64_gaps(view.text, limit))
            spans: list[_RepairSpan] = []
            if view.repair:
                # Inspect one character past the window so a token cut by it
                # cannot look complete.
                for match in _B64.finditer(view.text, 0, limit + 1):
                    start, end = match.span()
                    if end <= limit and end - start <= MAX_REPAIR_CHARS:
                        token = match[0]
                        if alphabet_for(token) is not None:
                            spans.append(_RepairSpan(token, start, end))
                for gap in gaps:
                    if len(gap.token) <= MAX_REPAIR_CHARS and alphabet_for(gap.token) is not None:
                        spans.append(_RepairSpan(gap.token, gap.start, gap.end, gap))
                # Identical halves share a slot and retain their priority if
                # the budget only fits one repair at this position.
                spans.sort(key=lambda span: (span.start, span.gap is None or span.gap.equal_halves))
            yield _PreparedSurface(view, gaps, spans)

    root_surfaces = list(prepared_surfaces(text, root=True))
    # Reserve strict attempts and repair charges for the first two distinct
    # eligible spellings on the source-order root views.
    root_repairs = dict.fromkeys(_repair_tokens(root_surfaces))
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
        possible_repairs = root_repairs.keys() if depth == 0 else set(_repair_tokens(surfaces))
        pending_repairs = set(failed_repairs)
        pending_repairs.update(possible_repairs & failed_base64_utf8)
        for index, (view, gaps, _) in enumerate(surfaces):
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

            for kind, token in _candidates(
                view.text, gaps, view.window() if view.bounded else None
            ):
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
            if depth == 0 and index == 0:
                failed_percent = dict.fromkeys(
                    _failed_root_percent(text, view.text, percent_parses)
                )
            for child in yielded:
                yield (child,)
        failed_repairs.update(dict.fromkeys(_repair_tokens(surfaces, failed_base64_utf8)))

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
