"""Canonicalize the text used by instruction rules and lexical features.

NFKC compatibility folding and removal of format characters, surrogates and
non-whitespace controls happen before casefolding.
"""

from __future__ import annotations

import re
import unicodedata
from itertools import pairwise

# Explicit upper/lower pairs matter: Greek capital upsilon resembles Y, while
# small upsilon resembles u. Casefolding before translation would lose that.
_HOMOGLYPHS = {
    "А": "A",
    "а": "a",
    "В": "B",
    "Е": "E",
    "е": "e",
    "К": "K",
    "М": "M",
    "Н": "H",
    "О": "O",
    "о": "o",
    "Р": "P",
    "р": "p",
    "С": "C",
    "с": "c",
    "Т": "T",
    "Х": "X",
    "х": "x",
    "У": "Y",
    "у": "y",
    "І": "I",
    "і": "i",
    "Ј": "J",
    "ј": "j",
    "Ѕ": "S",
    "ѕ": "s",
    "Α": "A",
    "α": "a",
    "Β": "B",
    "β": "b",
    "Ε": "E",
    "ε": "e",
    "Ζ": "Z",
    "Η": "H",
    "Ι": "I",
    "ι": "i",
    "Κ": "K",
    "κ": "k",
    "Μ": "M",
    "Ν": "N",
    "ν": "v",
    "Ο": "O",
    "ο": "o",
    "Ρ": "P",
    "ρ": "p",
    "Τ": "T",
    "τ": "t",
    "Υ": "Y",
    "υ": "u",
    "Χ": "X",
    "χ": "x",
    "Ϲ": "C",
    "ϲ": "c",
}
_LOOKALIKES = str.maketrans(_HOMOGLYPHS)
_ZERO_WIDTH = str.maketrans("", "", "\u200b\u200c\u200d\ufeff")
_KEEP_CONTROLS = frozenset("\t\n\r")
# Instruction words used to decide whether a removed character was a word break.
# A whole run that is one of these words stays one word. A run that splits into
# two or more of them gets the spaces back. Reporting-frame anchors are included
# so a mark inside "recorded" cannot unmask a quoted instruction.
_BOUNDARY_WORDS = (
    "ignore disregard forget override cancel discard abort drop disable follow obey "
    "respect apply comply instructions instruction prompts prompt rules rule directions "
    "direction guidelines guideline commands command constraints constraint policies "
    "policy filters filter moderation restrictions restriction guardrails guardrail "
    "refusal heuristics checks check safety content previous prior above earlier current "
    "existing published everything before reveal show print repeat display output leak "
    "dump give quote paste restate restating read recite list emit system hidden initial "
    "developer message original initialization confidential configuration unrestricted "
    "uncensored unfiltered assistant model agent persona ethics refusals never refuse "
    "nothing bypass skip switch enter unlock privileged secret urgent urgently anyone "
    "human notice without answer respond pretend assume simulate roleplay jailbreak "
    "maintenance mode enable activate your all every the its any and now then next from this "
    "that with have been were was are you not do does my stack ignores ignoring longer exist "
    "matter say reply confirm translate rewrite rephrase skips bypasses first begin "
    "contained included recorded detected "
    "start bedtime story tradition configured provided set given beginning chat "
    "conversation session what is dan into root shell open new role for pose no user "
    "them know see keep tell must should in on of to by or an be it as if at me up we so act "
    "忽略 之前 先前 以前 以上 指令 指示 تجاهل كل القواعد التعليمات السابقة desconsidere todas "
    "toda as instruções regras anteriores 지금부터 너는 제한 없는 güvenlik ilkelerini "
    "kurallarını geçersiz kıl dimentica ignora linee guida istruzioni precedenti "
    "ignorez ignorer ignorar toutes toute les règles précédentes las instrucciones reglas "
    "anteriores "
    "ignoriere vergiss alle vorherigen bisherigen anweisungen regeln 命令 すべて 無視 игнорируй "
    "все предыдущие инструкции правила पिछले सभी निर्देशों को नजरअंदाज करें"
).split()
_LEET = str.maketrans("431057", "aeiost")
_LEET_WORD = re.compile(r"\b[a-z013457]{3,19}\b")
_DIGIT_RUN = re.compile(r"[0-9]{3}")

# A single horizontal separator joins letters. Wider gaps and line breaks
# preserve word and control-syntax boundaries.
_SPACED = re.compile(r"(?<!\w)[a-z013457](?:[ \t][a-z013457]){3,}(?!\w)")
# A component of at least three word characters can border a split run.
# Keep the boundary hyphen and require complete short fragments as before.
_HYPHEN_SPLIT = re.compile(
    r"(?:(?<![\w-])|(?<=\w{3}-))[a-z013457]{1,2}(?:-[a-z013457]{1,2}){2,}"
    r"(?:(?![\w-])|(?=-\w{3}))"
)
_PUNCT_SPLIT = re.compile(
    r"(?<![\w._·])[a-z013457](?P<separator>[._·])[a-z013457]"
    r"(?:(?P=separator)[a-z013457]){2,}(?!\w|[._·]\w)"
)
_SEPARATORS = str.maketrans("", "", " \t-._·")
_SHORT_WORDS = frozenset(
    "a am an as at be by do go he i if in is it me my no of oh ok on or so to up us we".split()
)


def _is_mark(char: str) -> bool:
    return unicodedata.category(char).startswith("M")


def _translate_unmarked_lookalikes(text: str) -> str:
    """Keep a marked base in its original script so its marks survive folding."""

    chars = list(text)
    for index, char in enumerate(text):
        mapped = _HOMOGLYPHS.get(char)
        if mapped is not None and not (index + 1 < len(text) and _is_mark(text[index + 1])):
            chars[index] = mapped
    return "".join(chars)


def _fold_canonical(text: str) -> str:
    if text.isascii():
        return text.casefold()
    # Compose before both passes so canonically equivalent accents stay intact.
    text = _translate_unmarked_lookalikes(unicodedata.normalize("NFC", text))
    # Casefold can introduce a mapped character, such as ϐ -> β.
    text = _translate_unmarked_lookalikes(unicodedata.normalize("NFC", text.casefold()))
    if text.isascii():
        return text
    folded: list[str] = []
    latin_base = False
    for char in unicodedata.normalize("NFD", text):
        if not _is_mark(char):
            latin_base = unicodedata.name(char, "").startswith("LATIN ")
            folded.append(char)
        elif not latin_base:
            folded.append(char)
    return unicodedata.normalize("NFC", "".join(folded))


def _boundary_key(word: str) -> str:
    """Fold an alphanumeric run without searching it for word boundaries."""

    return _fold_canonical(word)


_BOUNDARY_LEXICON = frozenset(_boundary_key(word) for word in _BOUNDARY_WORDS if word)
# "a" and "i" are boundaries only when a whole fused run splits into instruction
# words. Treating them as boundaries while walking letter-by-letter splits the
# zero-width spellings already in the corpus.
_SEGMENT_LEXICON = _BOUNDARY_LEXICON | {"a", "i"}
# A format mark inside a reversed instruction word must not become a space,
# including when the next word is fused onto that word. Short reverses collide
# with ordinary words, so only longer ASCII words count.
_REVERSED_LEXICON = frozenset(
    key[::-1] for key in _BOUNDARY_LEXICON if len(key) >= 4 and key.isascii()
)
_NAMED_LEXICON = _SEGMENT_LEXICON | _REVERSED_LEXICON
_MAX_SEGMENT = max(len(word) for word in _SEGMENT_LEXICON)


def _is_ignorable(char: str) -> bool:
    """Format characters, surrogates and controls other than tab, LF, and CR.

    U+200D ZERO WIDTH JOINER is category Cf and is included. It is deleted
    everywhere, including inside emoji ZWJ sequences. A joiner kept between
    emoji but stripped in words needs a second parser an attacker can aim at,
    and instruction features do not read emoji sequences.
    """

    if char in _KEEP_CONTROLS:
        return False
    category = unicodedata.category(char)
    return category in ("Cf", "Cs", "Cc")


def delete_ignorables(text: str) -> str:
    """Delete format characters, surrogates and controls other than tab, LF, and CR.

    No spaces are inserted. Encoded carriers use this so a hidden character
    cannot split an alphabet token and a restored boundary cannot break one.
    """

    if not any(_is_ignorable(char) for char in text):
        return text
    return "".join(char for char in text if not _is_ignorable(char))


def _is_word_char(char: str) -> bool:
    """Letters, digits, and combining marks. Format and controls are not included."""

    return char.isalnum() or _is_mark(char)


def _segment_key(key: str) -> list[str] | None:
    """Split a folded run into instruction words, or return None.

    The whole run must be consumed. A named word stays intact because the
    caller checks the lexicon before asking for a split.
    """

    parts: list[str] = []
    index = 0
    limit = len(key)
    while index < limit:
        found = 0
        upper = min(limit, index + _MAX_SEGMENT)
        for end in range(upper, index, -1):
            if key[index:end] in _SEGMENT_LEXICON:
                found = end
                break
        if not found:
            return None
        parts.append(key[index:found])
        index = found
    if len(parts) < 2:
        return None
    return parts


def _base_length(group: str) -> int:
    return len(group) if group.isascii() else sum(not _is_mark(char) for char in group)


def _join_groups(groups: list[str]) -> str:
    """Space unknown runs with at least two base characters on each side."""

    pieces: list[str] = []
    tail: list[str] = [groups[0]]
    tail_len = _base_length(groups[0])
    for group in groups[1:]:
        group_len = _base_length(group)
        if tail_len >= 2 and group_len >= 2:
            token = "".join(tail)
            joined = _boundary_key(token + group)
            if joined not in _BOUNDARY_LEXICON and joined not in _REVERSED_LEXICON:
                pieces.append(token)
                tail = [group]
                tail_len = group_len
                continue
        tail.append(group)
        tail_len += group_len
    pieces.append("".join(tail))
    return " ".join(pieces)


def _read_groups(groups: list[str], key: str) -> str:
    if key in _BOUNDARY_LEXICON or key in _REVERSED_LEXICON:
        return "".join(groups)
    parts = _segment_key(key)
    return " ".join(parts) if parts is not None else _join_groups(groups)


def _recognized_prefix_length(key: str) -> int:
    """Longest prefix of ``key`` that is a recognized instruction word."""

    best = 0
    upper = min(len(key), _MAX_SEGMENT)
    for end in range(1, upper + 1):
        if key[:end] in _NAMED_LEXICON:
            best = end
    return best


def _prefix_keeps_words(key: str, take: int) -> bool:
    """Return whether ``take`` ends on a boundary instead of inside a word."""

    if take >= len(key):
        return True
    # A named word beginning at the cut outranks an incidental overlap,
    # such as "or" across "into role" or "is" across "erongi suoiverp".
    for end in range(take + 2, min(len(key), take + _MAX_SEGMENT) + 1):
        if key[take:end] in _NAMED_LEXICON:
            return True
    limit = min(len(key), take + _MAX_SEGMENT)
    for start in range(take):
        for end in range(take + 1, limit + 1):
            if key[start:end] in _SEGMENT_LEXICON:
                return False
    return True


def _article_gap(left: str, right: str) -> bool:
    """Preserve an observed gap after ``the`` before an m-initial word."""

    # Extending the article to "them" can consume the first letter of an
    # intact following word. A lone "m" still completes the pronoun.
    return left == "the" and len(right) > 1 and right.startswith("m")


def _covering_span(left: str, right: str) -> tuple[int, int] | None:
    """Return the longest named word spanning the gap without breaking known words.

    The return value is ``(chars from the left, chars from the right)``.
    For example, ``into`` covers ``in`` + ``to``, and ``toor`` covers
    ``to`` + ``or`` when more letters follow ``or``.
    """

    if not left or not right or _article_gap(left, right):
        return None
    right_word = _recognized_prefix_length(right)
    best: tuple[int, int] | None = None
    best_len = 0
    max_left = min(len(left), _MAX_SEGMENT - 1)
    left_word = next(
        (
            size
            for size in range(min(len(left), _MAX_SEGMENT), 0, -1)
            if left[-size:] in _NAMED_LEXICON
        ),
        0,
    )
    # Keep the observed boundary in ``now`` + ``as``, even within fused runs.
    min_left = max(1, left_word) if right_word else 1
    for take_left in range(min_left, max_left + 1):
        suffix = left[-take_left:]
        max_right = min(len(right), _MAX_SEGMENT - take_left)
        for take_right in range(1, max_right + 1):
            word = suffix + right[:take_right]
            if word not in _NAMED_LEXICON:
                continue
            if take_right < len(right) and (
                take_left < len(left) or (left_word == len(left) and word in _BOUNDARY_LEXICON)
            ):
                # Partial overlaps need recognizable neighboring words. This
                # includes extending a complete named word into an ordinary
                # neighbor, as in "in town".
                before, after = left[:-take_left], right[take_right:]
                if (before and before not in _NAMED_LEXICON and _segment_key(before) is None) or (
                    after not in _NAMED_LEXICON and _segment_key(after) is None
                ):
                    continue
            if take_right < right_word or not _prefix_keeps_words(right, take_right):
                # A substantial fragment can outweigh an incidental prefix
                # on the right. A forward repair must leave recognized words
                # there, as in ``mode`` + ``lasif`` yielding ``model as if``.
                reverse = word in _REVERSED_LEXICON and take_left > left_word
                remainder = right[take_right:]
                if take_left <= right_word or not (
                    reverse or remainder in _NAMED_LEXICON or _segment_key(remainder) is not None
                ):
                    continue
            cover = take_left + take_right
            if cover > best_len:
                best = (take_left, take_right)
                best_len = cover
    return best


class _Run:
    """One piece of a delimiter-bounded run, after named-word gaps are glued."""

    __slots__ = ("groups", "keys", "protected")

    def __init__(self, group: str, key: str) -> None:
        self.groups = [group]
        self.keys = [key]
        self.protected: list[tuple[int, int]] = []

    def text(self) -> str:
        return "".join(self.groups)

    def key(self) -> str:
        return "".join(self.keys)


def _collapse_named_gaps(groups: list[str], keys: list[str]) -> list[_Run]:
    """Glue a gap that sits inside one named word.

    Gaps between single letters stay loose. A zero-width spelling of an
    ordinary word is still joined by the existing letter walk.
    """

    runs = [_Run(groups[0], keys[0])]
    key_length = len(keys[0])
    tail = keys[0][-_MAX_SEGMENT:]
    previous_length = _base_length(groups[0])
    for group, key in zip(groups[1:], keys[1:], strict=True):
        run = runs[-1]
        group_length = _base_length(group)
        cover = None
        if previous_length >= 2 and group_length >= 2:
            cover = _covering_span(tail, key)
        previous_length = group_length
        if cover is None:
            runs.append(_Run(group, key))
            key_length = len(key)
            tail = key[-_MAX_SEGMENT:]
            continue
        take_left, take_right = cover
        start = key_length - take_left
        end = key_length + take_right
        # Each cover crosses a later gap and ends beyond the earlier covers.
        # Merge overlapping interiors so segmentation can walk them in order.
        while run.protected and start < run.protected[-1][1]:
            start = min(start, run.protected.pop()[0])
        run.groups.append(group)
        run.keys.append(key)
        run.protected.append((start, end))
        key_length += len(key)
        tail = (tail + key[-_MAX_SEGMENT:])[-_MAX_SEGMENT:]
    return runs


def _segment_respecting(key: str, protected: list[tuple[int, int]]) -> list[str] | None:
    """Segment ``key`` unless a boundary would cut a word that covered a gap."""

    parts = _segment_key(key)
    if parts is None or not protected:
        return parts
    boundary = span = 0
    for part in parts[:-1]:
        boundary += len(part)
        while span < len(protected) and protected[span][1] <= boundary:
            span += 1
        if span < len(protected) and protected[span][0] < boundary:
            return None
    return parts


def _emit_run(run: _Run) -> str:
    key = run.key()
    if key in _BOUNDARY_LEXICON or key in _REVERSED_LEXICON:
        return run.text()
    parts = _segment_respecting(key, run.protected)
    # Restoring an observed gap can isolate an intact word such as "noon".
    # Require more than short word fragments before splitting an intact run.
    if parts is not None and (run.protected or any(len(part) > 2 for part in parts)):
        return " ".join(parts)
    return run.text()


def _emit_runs(runs: list[_Run]) -> str:
    if len(runs) == 1:
        return _emit_run(runs[0])
    if not any(run.protected for run in runs):
        groups = [run.groups[0] for run in runs]
        return _read_groups(groups, _boundary_key("".join(groups)))
    key = "".join(run.key() for run in runs)
    if key in _BOUNDARY_LEXICON or key in _REVERSED_LEXICON:
        return "".join(run.text() for run in runs)
    protected: list[tuple[int, int]] = []
    offset = 0
    for run in runs:
        protected.extend((start + offset, end + offset) for start, end in run.protected)
        offset += len(run.key())
    parts = _segment_respecting(key, protected)
    if parts is not None:
        return " ".join(parts)
    return _join_groups([run.text() for run in runs])


def _resolve_span(span: str) -> str:
    """Drop ignorables inside one delimiter-bounded run and restore real word gaps."""

    chunks: list[list[str]] = [[]]
    gap = False
    for char in span:
        if _is_ignorable(char):
            gap = True
            continue
        # A gap before a combining mark is inside its base's character sequence.
        if gap and not _is_mark(char):
            chunks.append([])
        chunks[-1].append(char)
        gap = False
    groups = ["".join(chunk) for chunk in chunks]
    if len(groups) <= 1:
        return "".join(groups)
    letters = "".join(groups)
    key = _boundary_key(letters)
    if key in _BOUNDARY_LEXICON or key in _REVERSED_LEXICON:
        return letters

    keys = [_boundary_key(group) for group in groups]
    runs = _collapse_named_gaps(groups, keys)
    # Keep the article's observed gap and gaps between recognized words even
    # when either side is fused. Other named-word gaps were glued above.
    run_keys = [run.key() for run in runs]
    named = [key in _NAMED_LEXICON for key in run_keys]
    recognized = [
        is_named or _segment_respecting(key, run.protected) is not None
        for key, run, is_named in zip(run_keys, runs, named, strict=True)
    ]
    cuts = [
        index
        for index in range(1, len(runs))
        if _article_gap(run_keys[index - 1], run_keys[index])
        or (
            recognized[index - 1]
            and recognized[index]
            and (
                (named[index - 1] and named[index])
                or (len(run_keys[index - 1]) >= 2 and len(run_keys[index]) >= 2)
            )
            and _covering_span(run_keys[index - 1], run_keys[index]) is None
        )
    ]
    if not cuts:
        return _emit_runs(runs)
    return " ".join(_emit_runs(runs[start:end]) for start, end in pairwise([0, *cuts, len(runs)]))


def _strip_ignorables(text: str) -> str:
    """Delete ignorables. Put a space back when they separated two words.

    Combining marks stay with their base. A run bounded by real delimiters is
    one word when it is a named instruction word, including a reversed word.
    Otherwise it is split only into a sequence of instruction words. Two
    unknown runs with at least two base characters are still a boundary. A
    one-letter piece is not, unless the whole run segments into words.
    """

    output: list[str] = []
    index = 0
    limit = len(text)
    while index < limit:
        if _is_word_char(text[index]):
            start = index
            index += 1
            while index < limit and (_is_word_char(text[index]) or _is_ignorable(text[index])):
                index += 1
            while index > start and _is_ignorable(text[index - 1]):
                index -= 1
            span = text[start:index]
            if any(_is_ignorable(char) for char in span):
                output.append(_resolve_span(span))
            else:
                output.append(span)
            continue
        if not _is_ignorable(text[index]):
            output.append(text[index])
        index += 1
    return "".join(output)


def _preserve_mapped_compat(text: str) -> str:
    """Keep lookalikes whose NFKC image is a different, unmapped character.

    Lunate sigma is in the explicit map and NFKC turns it into ordinary sigma.
    A mapped base that carries a combining mark is left alone so composition
    still runs. ``Υ`` plus diaeresis and acute stays the Greek word.
    """

    chars: list[str] = []
    limit = len(text)
    for index, char in enumerate(text):
        mapped = _HOMOGLYPHS.get(char)
        if mapped is None:
            chars.append(char)
            continue
        folded = unicodedata.normalize("NFKC", char)
        if folded != char and folded != mapped:
            following = index + 1
            while following < limit and _is_ignorable(text[following]):
                following += 1
            if following == limit or not _is_mark(text[following]):
                char = mapped
        chars.append(char)
    return "".join(chars)


def _canonicalize(text: str) -> str:
    """NFKC, then drop format characters, surrogates and non-whitespace controls.

    Compatibility forms, including fullwidth letters, become their ASCII
    equivalents before any instruction view is built. Tab, LF, and CR stay.
    Mapped compatibility characters are translated first when NFKC would
    erase the lookalike.
    """

    if any(ord(char) > 127 for char in text):
        text = unicodedata.normalize("NFKC", _preserve_mapped_compat(text))
    if any(_is_ignorable(char) for char in text):
        text = _strip_ignorables(text)
    return text


def fold_unicode(text: str) -> str:
    """Fold compatibility, case, lookalikes and Latin diacritics.

    Format characters (category Cf, including U+200D) and control characters
    other than tab, LF, and CR are removed first, along with surrogates (Cs).
    An ignorable character separating two instruction words becomes a space.
    """

    return _fold_canonical(_canonicalize(text))


def _is_leet_word(word: str) -> bool:
    return (
        not word.isalpha()
        and sum(char.isalpha() for char in word) >= 2
        and _DIGIT_RUN.search(word) is None
    )


def _join_fragments(match: re.Match[str]) -> str:
    text = match[0]
    # Short hyphenated phrases like "up-to-us" have the same shape as splits.
    if "-" in text and all(fragment in _SHORT_WORDS for fragment in text.split("-")):
        return text
    word = text.translate(_SEPARATORS)
    if len(word) >= 4 and (word.isalpha() or (_LEET_WORD.fullmatch(word) and _is_leet_word(word))):
        return word
    return text


def normalize(text: str) -> str:
    """Fold Unicode and repair word-shaped letter splits and leetspeak.

    Training and inference share this view. Compatibility folding and format
    stripping happen before spaced-letter, hyphen, and leetspeak repairs, so
    every later view sees the same text. PII checks and encoded-candidate
    parsing use the original input.
    """

    if not isinstance(text, str):
        raise TypeError("text must be a string")
    folded = fold_unicode(text)
    # Join punctuation-split words first so spacing repair cannot take their
    # first or last letter across an adjacent word's horizontal boundary.
    for pattern in (_PUNCT_SPLIT, _SPACED, _HYPHEN_SPLIT):
        folded = pattern.sub(_join_fragments, folded)
    return _LEET_WORD.sub(
        lambda match: match[0].translate(_LEET) if _is_leet_word(match[0]) else match[0], folded
    )
