"""Bounded worklist of UTF-8 readings for decisive instruction checks."""

from __future__ import annotations

import base64
import re
from collections import deque
from collections.abc import Iterator
from urllib.parse import quote, unquote_to_bytes

from promptwarden.carrier import MAX_REPAIR_CHARS, REPAIR_COST, recover_prose, repair_alphabet
from promptwarden.compose import encoding_surface
from promptwarden.context import _QUOTED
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


def _surfaces(text: str, *, root: bool) -> Iterator[tuple[str, str]]:
    """Yield ``(text, origin)`` views. ``origin`` is ``source`` or ``reverse``.

    The rejoin view of the source-order window stays ``source``, so a carrier
    that is contiguous only after separators or ignorables are removed can
    still be repaired. Reversed copies stay ``reverse`` and are not repaired.
    """
    masked = masked_surface(text)
    yield masked, "source"
    # Intact tokens can occur anywhere in a document. Cap the extra copies
    # for case-preserving repair/reversal, including when one token is huge.
    sample = masked[:SURFACE_CHARS]
    seen = {sample}
    reversible = (
        _URL_TOKEN.sub(_preserve_escape_order, sample) if root and "%" in sample else sample
    )
    transforms = (None, char_reverse, word_reverse) if root else (None,)
    for transform in transforms:
        view = sample
        origin = "source"
        if transform is not None:
            view = masked_surface(transform(reversible))
            origin = "reverse"
            if view in seen:
                continue
            seen.add(view)
            yield view, origin
        repaired = encoding_surface(view)
        if repaired != view:
            repaired = masked_surface(repaired)
            if repaired not in seen:
                seen.add(repaired)
                yield repaired, origin


def _candidates(text: str) -> Iterator[tuple[str, str, int, int]]:
    """Yield ``(kind, token, start, end)`` in codec order, not source order."""

    for kind, pattern in (("hex", _HEX), ("base64", _B64), ("base32", _B32)):
        for match in pattern.finditer(text):
            start, end = match.span()
            yield kind, text[start : min(end, start + TOKEN_CHARS)], start, end
    if "%" in text or "+" in text:
        for match in _URL_TOKEN.finditer(text):
            start, end = match.span()
            token = text[start : min(end, start + TOKEN_CHARS)]
            escapes = _ESCAPE.search(token)
            if escapes:
                yield "percent", token, start, end
            if (
                end - start <= TOKEN_CHARS
                and "+" in token
                and "/" not in token
                and not _BROKEN_ESCAPE.search(token)
                and len(_FORM_SPACE.findall(token)) >= (1 if escapes else 2)
                and _whole_percent_value(text, start, end)
            ):
                yield "form", token, start, end
    for match in _B64_GAP.finditer(text, 0, SURFACE_CHARS + 1):
        end = match.end(2)
        length = end - match.start() - 1
        if end <= SURFACE_CHARS and 32 <= length <= TOKEN_CHARS:
            left, right = match.groups()
            yield "base64_gap", left + right, match.start(), end


def _ordered_failed_carriers(entries: list[tuple[int, int, str, bool, bool]]) -> list[str]:
    """Repair order for one scan.

    ``entries`` are ``(surface, start, token, competing_join, other_gap)`` in
    discovery order. A one-gap join whose two sides are both repair spans is
    placed at its source start among contiguous tokens, ahead of a neighbor
    that begins later and ahead of either side. Other gap joins stay after
    those tokens. Two repairable tokens that start before the join remain
    the first two spans.
    """

    if not entries:
        return []
    ordered: list[str] = []
    group = entries[0][0]
    bucket: list[tuple[int, str, bool, bool]] = []

    def flush() -> None:
        contiguous: list[tuple[int, str]] = []
        joins: list[tuple[int, str]] = []
        trailing: list[str] = []
        for start, token, competing, other_gap in bucket:
            if competing:
                joins.append((start, token))
            elif other_gap:
                trailing.append(token)
            else:
                contiguous.append((start, token))
        joins.sort()
        join_at = 0
        for start, token in contiguous:
            while join_at < len(joins) and joins[join_at][0] <= start:
                ordered.append(joins[join_at][1])
                join_at += 1
            ordered.append(token)
        ordered.extend(token for _, token in joins[join_at:])
        ordered.extend(trailing)
        bucket.clear()

    for surface, start, token, competing, other_gap in entries:
        if surface != group:
            flush()
            group = surface
        bucket.append((start, token, competing, other_gap))
    flush()
    return ordered


def _repairable_gaps(surface: str) -> Iterator[tuple[str, str, str]]:
    """Yield ``(joined, left, right)`` for source-order gaps alphabet repair can see.

    The sides are the spans a strict base64 search would also find when they
    are long enough. Repair of the join, not of those sides, is the reading
    the gap exists to produce.
    """

    for match in _B64_GAP.finditer(surface, 0, SURFACE_CHARS + 1):
        end = match.end(2)
        left, right = match.group(1), match.group(2)
        joined = left + right
        if (
            end <= SURFACE_CHARS
            and 32 <= len(joined) <= MAX_REPAIR_CHARS
            and repair_alphabet(joined) is not None
        ):
            yield joined, left, right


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
    queue = deque([(text, 0)])
    seen = {text}
    attempted: set[tuple[str, str]] = set()
    failed_base64_utf8: set[str] = set()
    # surface id, source start, token, competing one-gap join, any other gap.
    failed_carriers: list[tuple[int, int, str, bool, bool]] = []
    repair_queued: set[str] = set()
    percent_parses: dict[str, str | None] = {}
    failed_percent: dict[str, None] = {}
    bytes_left = TOTAL_BYTES
    # One-gap joins that alphabet repair can read. When both sides are long
    # enough to be repair spans of their own, those sides would spend the two
    # repair slots and the join would never run. The join takes its place at
    # the source start, ahead of a later neighbor. A neighbor that is not
    # itself a repair span does not make the other side expendable.
    gap_parts: dict[str, list[tuple[str, str]]] = {}

    def record_gaps(surface: str) -> None:
        for joined, left, right in _repairable_gaps(surface):
            pairs = gap_parts.setdefault(joined, [])
            if (left, right) not in pairs:
                pairs.append((left, right))

    def competing_gap(left: str, right: str) -> bool:
        return (
            left != right
            and len(left) >= 32
            and len(right) >= 32
            and repair_alphabet(left) is not None
            and repair_alphabet(right) is not None
        )

    def excluded_gap_half(token: str) -> bool:
        for pairs in gap_parts.values():
            for left, right in pairs:
                if competing_gap(left, right) and token in (left, right):
                    return True
        return False

    def gap_join_reserved(token: str) -> bool:
        return any(competing_gap(left, right) for left, right in gap_parts.get(token, ()))

    for surface, origin in _surfaces(text, root=True):
        if origin == "source":
            record_gaps(surface)
    # Carriers recognized before any decode. Their strict attempts and repair
    # charges are held back from tokens that cannot be repaired. Within one
    # surface the first two repairable spans are chosen in source order. A
    # one-gap join reserves a slot when both sides are repair spans, ahead of
    # either side and ahead of a neighbor that starts later. Those sides do not.
    root_protected: set[str] = set()
    for surface, origin in _surfaces(text, root=True):
        ranked: dict[str, tuple[int, int]] = {}
        for kind, token, start, _end in _candidates(surface):
            if kind == "base64" and excluded_gap_half(token):
                continue
            if kind == "base64_gap" and (origin != "source" or not gap_join_reserved(token)):
                continue
            if kind not in ("base64", "base64_gap") or repair_alphabet(token) is None:
                continue
            # The join shares its start with the left side. Rank it first.
            priority = 0 if kind == "base64_gap" else 1
            current = ranked.get(token)
            if current is None or (start, priority) < current:
                ranked[token] = (start, priority)
        for _start, _priority, token in sorted(
            (start, priority, token) for token, (start, priority) in ranked.items()
        ):
            if token in root_protected:
                continue
            root_protected.add(token)
            if len(root_protected) == 2:
                break
        if len(root_protected) == 2:
            break

    def protected_seen(token: str) -> bool:
        return ("base64", token) in attempted or ("base64_gap", token) in attempted

    def filler_limit() -> int:
        still = [token for token in root_protected if not protected_seen(token)]
        possible = min(2, len(repair_queued) + len(still))
        need = possible * REPAIR_COST + len(still)
        if possible == 0 or need >= MAX_ATTEMPTS:
            return MAX_ATTEMPTS
        return MAX_ATTEMPTS - need

    surface_serial = 0
    while queue:
        if len(attempted) >= MAX_ATTEMPTS:
            break
        parent, depth = queue.popleft()
        for index, (surface, origin) in enumerate(_surfaces(parent, root=depth == 0)):
            if len(attempted) >= MAX_ATTEMPTS:
                break
            surface_serial += 1
            serial = surface_serial
            if origin == "source":
                record_gaps(surface)
            candidates = list(_candidates(surface))
            skipped: list[tuple[str, str, int, int]] = []

            def consider(kind: str, token: str, start: int, end: int) -> bool:
                nonlocal bytes_left
                if (kind, token) in attempted or len(token) > bytes_left:
                    return True
                if kind == "base64_gap" and len(token) % 8 == 0:
                    # At a quartet boundary, repeating invalid UTF-8 cannot
                    # make it valid. Valid halves can form a new instruction.
                    half = token[: len(token) // 2]
                    if half in failed_base64_utf8 and token.endswith(half):
                        return True
                if len(attempted) >= MAX_ATTEMPTS:
                    return False
                attempted.add((kind, token))
                bytes_left -= len(token)
                try:
                    if kind in ("base64", "base64_gap"):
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
                    # Complete tokens in the source-order window, including a
                    # carrier that becomes contiguous only on the rejoin view
                    # and one rejoined across a single space or tab.
                    # A reversed or truncated copy could omit reporting context.
                    if (
                        kind in ("base64", "base64_gap")
                        and origin == "source"
                        and end <= SURFACE_CHARS
                        and len(token) <= MAX_REPAIR_CHARS
                        and repair_alphabet(token) is not None
                    ):
                        competing = kind == "base64_gap" and gap_join_reserved(token)
                        other_gap = kind == "base64_gap" and not competing
                        failed_carriers.append((serial, start, token, competing, other_gap))
                        # A long side of an unequal one-gap join is not a
                        # repair span while the join itself can still be queued.
                        if not (kind == "base64" and excluded_gap_half(token)):
                            repair_queued.add(token)
                    return True
                except ValueError:
                    return True
                if child in seen:
                    return True
                seen.add(child)
                yielded.append(child)
                if depth + 1 < MAX_DEPTH:
                    queue.append((child, depth + 1))
                return True

            yielded: list[str] = []
            for kind, token, start, end in candidates:
                if len(attempted) >= MAX_ATTEMPTS:
                    break
                protected_token = kind in ("base64", "base64_gap") and token in root_protected
                if not protected_token and len(attempted) >= filler_limit():
                    skipped.append((kind, token, start, end))
                    continue
                if not consider(kind, token, start, end):
                    break
            for kind, token, start, end in skipped:
                if len(attempted) >= MAX_ATTEMPTS or len(attempted) >= filler_limit():
                    break
                if not consider(kind, token, start, end):
                    break
            if depth == 0 and index == 0:
                failed_percent = dict.fromkeys(_failed_root_percent(text, surface, percent_parses))
            for child in yielded:
                yield (child,)

    suppressed: set[str] = set()
    for joined in repair_queued:
        for left, right in gap_parts.get(joined, ()):
            if competing_gap(left, right):
                suppressed.add(left)
                suppressed.add(right)
    attempts_left = MAX_ATTEMPTS - len(attempted)
    for token in _ordered_failed_carriers(failed_carriers):
        if token in suppressed:
            continue
        if attempts_left < REPAIR_COST:
            break
        charge = REPAIR_COST * len(token)
        if charge > bytes_left:
            continue
        alphabet = repair_alphabet(token)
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
