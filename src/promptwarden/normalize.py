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
# Characters that render blank or as a placeholder box but are not category
# Cf. Each becomes a zero-width space before NFKC, so the existing ignorable
# rules decide whether it was a word break or noise inside a word. The list:
# Hangul fillers, Braille blank, ideographic half fill space, object
# replacement, replacement character, private use, and the unassigned
# remainder of the Tag block. Combining marks that are default-ignorable
# (combining grapheme joiner, Khmer inherent vowels, Mongolian and Unicode
# variation selectors) are left to the mark stripping they already get, so an
# emoji presentation selector or ``BÉA\u034fUTIFUL`` reads as before.
_GAP_CHARS = (
    "\u115f\u1160\u2800\u303f\u3164\uffa0\ufffc\ufffd\ue000-\uf8ff"
    "\U000e0000-\U000e001f\U000e0080-\U000e00ff\U000e01f0-\U000e0fff"
    "\U000f0000-\U0010ffff"
)
# Apostrophe lookalikes. Between two letters each is read as ``'`` so
# ``don\u02bct`` and ``what\u2018s`` reach the same rules and masks as ``don't``.
_APOSTROPHE_LOOKALIKES = "\u2018\u201b\u02b9\u02bb\u02bc\u02bd\u2032\u2035\u00b4"
# Tag characters U+E0020 to U+E007E mirror printable ASCII and render invisibly.
_TAG_RUN = re.compile("[\U000e0020-\U000e007e]+")
_HIDDEN = re.compile(
    f"[{_GAP_CHARS}\u1680]|(?<=[^\\W\\d_])[{_APOSTROPHE_LOOKALIKES}](?=[^\\W\\d_])"
)
_BLACK_FLAG = "\U0001f3f4"
_CANCEL_TAG = "\U000e007f"
# An emoji subdivision flag is a black flag, a short lowercase tag spec, and
# a cancel tag (``gbeng`` for England).
_FLAG_SPEC = re.compile("[\U000e0061-\U000e007a\U000e0030-\U000e0039]{2,7}")
# A Hangul filler is a jamo placeholder only beside a real conjoining jamo.
_LEADING_JAMO = re.compile("[\u1100-\u115e\ua960-\ua97c]")
_VOWEL_JAMO = re.compile("[\u1161-\u11a7\ud7b0-\ud7c6]")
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
# Underscore is a separator, like a dot. ``\b`` treats it as a word character,
# so a fold that works for ``gr33n.blue`` would miss ``gr33n_blue``.
_LEET_WORD = re.compile(r"(?<![a-z0-9])[a-z013457]{3,19}(?![a-z0-9])")
_DIGIT_RUN = re.compile(r"[0-9]{3}")

# A single horizontal separator joins letters. Wider gaps and line breaks
# preserve word and control-syntax boundaries. Underscore is a separator, like
# dot and middle dot, so it may end a run. Each letter must be a real fragment:
# a following letter belongs to the next word, and a glued digit is not a
# reason to drop an earlier space. The body is atomic so that digit cannot
# shorten the run. A following token that is itself a letter plus a digit
# still blocks a partial join (``g r e e n2`` stays spaced).
_SPACED_BODY = (
    r"(?>[a-z013457](?![a-z0-9])(?:[ \t][a-z013457](?![a-z0-9])){3,})"
    r"(?![ \t][a-z013457][0-9])(?![^\W_])"
)
# A spaced run never starts on the last letter of a punct run of single letters.
# ``red.g.r.e.e.n b l u e`` keeps ``n`` with the dotted word, as the unprefixed
# ``g.r.e.e.n b l u e`` does, so the spaced word after it is still ``blue``.
_NOT_PUNCT_TAIL = "".join(
    rf"(?<![a-z013457]{sep}[a-z013457]{sep}[a-z013457]{sep})" for sep in (r"\.", "_", "·")
)
# Underscore is a boundary, like dot and middle dot, so a split may start
# after it. A hyphen still blocks the safe pass; the later pass may start
# after one. Alphanumeric characters always block the start.
_SPACED = re.compile(rf"(?<![0-9A-Za-z]){_NOT_PUNCT_TAIL}{_SPACED_BODY}")
# Spaced words that do not start on a hyphen fragment. Joined before hyphen
# repair so a one-letter hyphen edge keeps the boundary space or tab, while
# ``g-r-e-e-n-b l u e`` can still leave ``b`` for the later spaced pass.
# A tail that continues a fragment after a hyphen (``red-g r e e n``) is left
# for that later pass, which can see the fragment.
_SPACED_SAFE = re.compile(rf"(?<![0-9A-Za-z-]){_NOT_PUNCT_TAIL}{_SPACED_BODY}")
# A component of at least three word characters can border a split run, except
# a one- or two-letter fragment with a digit glued on (``n2ab``). Underscore
# ends the run the same way a dot does, and a run may start after one.
# Keep the boundary hyphen.
_HYPHEN_BODY_RE = (
    r"[a-z013457]{1,2}(?:-[a-z013457]{1,2}){2,}"
    r"(?:(?!(?:[^\W_]|-))|(?=-(?![a-z013457]{1,2}[0-9])\w{3}))"
)
_HYPHEN_SPLIT = re.compile(r"(?:(?<![0-9A-Za-z-])|(?<=\w{3}-))" + _HYPHEN_BODY_RE)
_HYPHEN_BODY = re.compile(_HYPHEN_BODY_RE)
# The same separator may introduce an intact word of three or more letters.
# That boundary stays. A following single-letter fragment still continues the run.
_PUNCT_SPLIT = re.compile(
    r"(?<![\w._·])[a-z013457](?P<separator>[._·])[a-z013457]"
    r"(?:(?P=separator)[a-z013457]){2,}"
    r"(?![^\W_])(?!(?P=separator)[a-z013457]{1,2}(?![a-z013457]))"
)
# A punct run after a word already joined from another split. The boundary
# separator may differ from the run's own separator (``green_b.l.u.e``).
# Three letters are enough (``red.g.r.e.e.n``). A longer word still matches
# on its last letters. The strict ending keeps a longer dotted name whole.
_PUNCT_AFTER_WORD = re.compile(
    r"(?<=[a-z013457]{3})(?P<boundary>[._·])"
    r"(?P<body>[a-z013457](?P<separator>[._·])[a-z013457](?:(?P=separator)[a-z013457]){2,})"
    r"(?!\w|[._·]\w)"
)
# A dotted run glued to a hyphen split, after a word of exactly three letters.
# ``red.g.r.e.e.nb-l-u-e`` finishes as ``red.gree.nblue`` in this pass. The
# same text with the hyphen already joined (``red.g.r.e.e.nblue``) does not
# match, and a longer prefix is not an exact three-letter word. The hyphen
# split may end on a compound hyphen before an intact word, as in the hyphen
# pass (``red.g.r.e.e.nb-l-u-e-blue`` gives ``red.gree.nblue-blue``).
_GLUED_PUNCT_HYPHEN = re.compile(
    r"(?P<prefix>(?<![A-Za-z0-9])[a-z013457]{3})"
    r"(?P<boundary>[._·])"
    r"(?P<head>[a-z013457](?:(?P<sep>[._·])[a-z013457]){2,})"
    r"(?P=sep)"
    r"(?P<hyphen>[a-z013457]{2}(?:-[a-z013457]{1,2}){2,})"
    r"(?:(?!(?:[^\W_]|-))|(?=-(?![a-z013457]{1,2}[0-9])\w{3}))"
)
_FRAG_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz013457")
_SEPARATORS = str.maketrans("", "", " \t-._·")
_SHORT_WORDS = frozenset(
    "a am an as at be by do go he i if in is it me my no of oh ok on or so to up us we".split()
)
# Recognized words used only when a spaced run and a hyphen run share an edge
# letter. Instruction words plus the ordinary examples in the split repairs.
# ``g r e e n-b-l-u-e`` then keeps the hyphen, while ``b l u e g-r-e-e-n``
# still gives the edge letter to the hyphen word.
_REPAIR_WORDS = frozenset(
    word for word in _BOUNDARY_WORDS if word.isascii() and word.isalpha() and len(word) >= 4
) | {"green", "blue"}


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


def _reveal_tags(match: re.Match[str]) -> str:
    run = match[0]
    text = match.string
    start, end = match.span()
    if (
        start > 0
        and text[start - 1] == _BLACK_FLAG
        and text[end : end + 1] == _CANCEL_TAG
        and _FLAG_SPEC.fullmatch(run)
    ):
        return run
    # Zero-width edges let the ignorable rules decide whether the decoded
    # text joins the visible text beside it.
    return "\u200b" + "".join(chr(ord(char) - 0xE0000) for char in run) + "\u200b"


def _reveal_hidden_char(match: re.Match[str]) -> str:
    char = match[0]
    if char == "\u1680":
        return " "
    if char in _APOSTROPHE_LOOKALIKES:
        return "'"
    text = match.string
    index = match.start()
    if char == "\u1160" and index > 0 and _LEADING_JAMO.match(text[index - 1]):
        return char
    if char == "\u115f" and _VOWEL_JAMO.match(text, index + 1):
        return char
    return "\u200b"


def _reveal_hidden(text: str) -> str:
    """Decode Tag characters and turn blank or placeholder characters into gaps.

    A run of Tag characters becomes the ASCII it spells, except inside an
    emoji subdivision flag. U+1680 OGHAM SPACE MARK, the only space separator
    NFKC leaves alone, becomes a space. An apostrophe lookalike between two
    letters becomes ``'``. The other characters in ``_GAP_CHARS`` become a
    zero-width space for the ignorable rules.
    """

    if _TAG_RUN.search(text) is not None:
        # A kept subdivision-flag spec stays a format character, which the
        # ignorable rules drop as before.
        text = _TAG_RUN.sub(_reveal_tags, text)
    if _HIDDEN.search(text) is None:
        return text
    return _HIDDEN.sub(_reveal_hidden_char, text)


def _canonicalize(text: str) -> str:
    """NFKC, then drop format characters, surrogates and non-whitespace controls.

    Compatibility forms, including fullwidth letters, become their ASCII
    equivalents before any instruction view is built. Tab, LF, and CR stay.
    Mapped compatibility characters are translated first when NFKC would
    erase the lookalike. Tag characters are decoded and blank placeholder
    characters become ignorable gaps first. Arabic tatweel, which only
    stretches a word, is removed.
    """

    if any(ord(char) > 127 for char in text):
        text = unicodedata.normalize("NFKC", _preserve_mapped_compat(_reveal_hidden(text)))
        if "\u0640" in text:
            text = text.replace("\u0640", "")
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


def _join_split(text: str) -> str:
    # Short hyphenated phrases like "up-to-us" have the same shape as splits.
    if "-" in text and all(fragment in _SHORT_WORDS for fragment in text.split("-")):
        return text
    word = text.translate(_SEPARATORS)
    if len(word) >= 4 and (word.isalpha() or (_LEET_WORD.fullmatch(word) and _is_leet_word(word))):
        return word
    return text


def _spaced_forward_length(text: str, index: int) -> int:
    """Count single-letter spaced fragments starting at ``index``, including it.

    A digit glued to a fragment poisons the run. The spaced pattern is atomic
    and will not drop that fragment, so the count is 0 and a hyphen word keeps
    its last letter (``g-r-e-e-n b l u e2``). A clean run such as ``b l u e``
    still counts.
    """

    if index < 0 or index >= len(text) or text[index] not in _FRAG_CHARS:
        return 0
    if index + 1 < len(text) and text[index + 1] in _FRAG_CHARS:
        return 0
    count = 1
    pos = index
    limit = len(text)
    while pos + 2 < limit and text[pos + 1] in " \t" and text[pos + 2] in _FRAG_CHARS:
        nxt = pos + 2
        after = nxt + 1
        if after < limit and text[after].isdigit():
            return 0
        if after < limit and text[after] in _FRAG_CHARS:
            break
        count += 1
        pos = nxt
    return count


def _rpartition_gap(piece: str) -> tuple[str, str, str]:
    """Split ``piece`` on its last space or tab."""

    for index in range(len(piece) - 1, -1, -1):
        if piece[index] in " \t":
            return piece[:index], piece[index], piece[index + 1 :]
    return piece, "", ""


def _begins_hyphen_split(text: str, index: int) -> bool:
    """Return whether ``text[index]`` starts a hyphen split that joins."""

    if index < 0 or index >= len(text) or text[index] not in _FRAG_CHARS:
        return False
    if index > 0 and text[index - 1] in _FRAG_CHARS:
        return False
    match = _HYPHEN_BODY.match(text, index)
    if match is None:
        return False
    piece = match.group()
    joined = _join_split(piece)
    return joined != piece and joined == piece.translate(_SEPARATORS)


def _spaced_tail_of_earlier_run(text: str, start: int) -> bool:
    """Return whether a spaced match continues a hyphen fragment.

    ``r e e n`` in ``red-g r e e n`` is that tail. ``b l u e`` in
    ``g-r-e-e-n b l u e`` is not: ``n`` already ends a hyphen split.
    """

    if start < 2 or text[start - 1] not in " \t":
        return False
    letter = start - 2
    if text[letter] not in _FRAG_CHARS:
        return False
    if letter == 0 or text[letter - 1] != "-":
        return False
    return not _completes_hyphen_split(text, letter)


def _surface_word(text: str) -> str:
    """Join separators and fold leet digits to the letters a reader sees."""

    return text.translate(_SEPARATORS).translate(_LEET)


def _is_repair_word(text: str) -> bool:
    word = _surface_word(text)
    return word in _REPAIR_WORDS


def _spaced_repair_ending_at(text: str, index: int) -> bool:
    """Whether ``index`` is the last letter of a spaced repair word."""

    if index < 0 or index >= len(text) or text[index] not in _FRAG_CHARS:
        return False
    if index > 0 and text[index - 1] in _FRAG_CHARS:
        return False
    letters = [text[index]]
    pos = index
    while pos >= 2 and text[pos - 1] in " \t" and text[pos - 2] in _FRAG_CHARS:
        if pos >= 3 and text[pos - 3] in _FRAG_CHARS:
            break
        pos -= 2
        letters.append(text[pos])
    if len(letters) < 4:
        return False
    return _is_repair_word("".join(reversed(letters)))


def _repair_head_before_fragment(text: str, index: int) -> bool:
    """Whether the hyphen split ending at ``index`` is a repair word without it.

    ``p`` in ``i-g-n-o-r-e-p`` leaves ``ignore``. ``n`` in ``g-r-e-e-n`` leaves
    ``gree``, which is not a repair word, so the letter stays with the hyphen.
    """

    if not _completes_hyphen_split(text, index):
        return False
    start = index
    while start > 0 and text[start - 1] in _FRAG_CHARS:
        start -= 1
    if start < 2 or text[start - 1] != "-":
        return False
    end = start - 1
    pos = end - 1
    head_start = 0
    while pos >= 0:
        frag_start = pos
        while frag_start > 0 and text[frag_start - 1] in _FRAG_CHARS:
            frag_start -= 1
        if frag_start == 0 or text[frag_start - 1] != "-":
            head_start = frag_start
            break
        if frag_start >= 2 and text[frag_start - 2] == "-":
            return False
        before = frag_start - 2
        token_start = before
        while token_start > 0 and text[token_start - 1].isalnum():
            token_start -= 1
        token = text[token_start : before + 1]
        if len(token) > 2 or any(char not in _FRAG_CHARS for char in token):
            head_start = frag_start
            break
        pos = before
    else:
        return False
    head = text[head_start:end]
    return bool(head) and _is_repair_word(head)


def _spaced_interior_of_hyphen_word(text: str, start: int) -> bool:
    """A spaced match that dropped the first letter of a hyphen-boundary word.

    ``r e v i o u s`` in ``i-g-n-o-r-e-p r e v i o u s`` is that interior. The
    safe pass must leave it so the hyphen pass can keep the boundary. A space
    before a full spaced word (``g-r-e-e-n b l u e``) is not an interior: the
    letter before the match still belongs to the hyphen word.
    """

    if start < 2 or text[start - 1] not in " \t":
        return False
    letter = start - 2
    if text[letter] not in _FRAG_CHARS or text[letter - 1] != "-":
        return False
    return _repair_head_before_fragment(text, letter)


def _poisoned_spaced_run(text: str, index: int) -> bool:
    """A run of at least four single letters whose last letter has a glued digit.

    ``b l u e2`` is that run. The clean counter returns 0, which would let a
    hyphen word absorb the first letter.
    """

    if index < 0 or index >= len(text) or text[index] not in _FRAG_CHARS:
        return False
    if index + 1 < len(text) and text[index + 1] in _FRAG_CHARS:
        return False
    count = 1
    pos = index
    limit = len(text)
    while pos + 2 < limit and text[pos + 1] in " \t" and text[pos + 2] in _FRAG_CHARS:
        nxt = pos + 2
        after = nxt + 1
        if after < limit and text[after] in _FRAG_CHARS:
            break
        count += 1
        pos = nxt
        if after < limit and text[after].isdigit():
            return count >= 4
    return False


def _keep_leading_spaced_boundary(text: str, start: int, piece: str) -> str | None:
    """Keep a hyphen when the match stole the last letter of a spaced repair word.

    ``n-b-l-u-e`` in ``red-g r e e n-b-l-u-e`` becomes ``n-blue`` so the spaced
    pass can still join ``green``.
    """

    if len(piece) < 3 or piece[0] not in _FRAG_CHARS or piece[1] != "-":
        return None
    if not _spaced_repair_ending_at(text, start):
        return None
    rest = piece[2:]
    if _join_split(rest) != rest.translate(_SEPARATORS) or not _is_repair_word(rest):
        return None
    return piece[0] + "-" + _join_split(rest)


def _join_spaced(match: re.Match[str]) -> str:
    """Join a spaced run without taking a letter from a neighboring split.

    A tail such as ``r e e n`` in ``red-g r e e n`` stays intact so the later
    pass can join ``g r e e n``. A final letter that starts a hyphen split,
    as in ``b l u e g-r-e-e-n``, stays outside the join. When both the full
    spaced word and the hyphen word after the boundary are recognized, as in
    ``g r e e n-b-l-u-e``, the edge letter stays and the hyphen stays.
    """

    piece = match[0]
    text = match.string
    start = match.start()
    end = match.end()
    if _spaced_tail_of_earlier_run(text, start) or _spaced_interior_of_hyphen_word(text, start):
        return piece
    if (
        end < len(text)
        and text[end] == "-"
        and piece[-1:] in _FRAG_CHARS
        and _begins_hyphen_split(text, end - 1)
    ):
        rest = _HYPHEN_BODY.match(text, end + 1)
        if rest is not None and _is_repair_word(piece) and _is_repair_word(rest.group()):
            return _join_split(piece)
        head, gap, last = _rpartition_gap(piece)
        letters = head.translate(_SEPARATORS)
        if gap and len(last) == 1 and len(letters) >= 4 and _join_split(head) == letters:
            return letters + gap + last
        return piece
    return _join_split(piece)


def _join_hyphen(match: re.Match[str]) -> str:
    """Join a hyphen split, keeping a boundary before a following spaced word.

    ``g-r-e-e-n-b l u e`` stops before ``b`` so the spaced word stays ``blue``.
    ``g-r-e-e-n b l u e`` is unchanged here: its final fragment is not an extra
    boundary fragment, and the spaced word was already joined.
    """

    piece = match[0]
    leading = _keep_leading_spaced_boundary(match.string, match.start(), piece)
    if leading is not None:
        return leading
    head, hyphen, last = piece.rpartition("-")
    if (
        hyphen
        and len(last) == 1
        and head.count("-") >= 2
        and _join_split(head) == head.translate(_SEPARATORS)
        and (
            _spaced_forward_length(match.string, match.end() - 1) >= 4
            or (_is_repair_word(head) and _poisoned_spaced_run(match.string, match.end() - 1))
        )
    ):
        return _join_split(head) + "-" + last
    return _join_split(piece)


def _spaced_run_length(text: str, index: int) -> int:
    """Count single-letter spaced fragments ending at ``index``, including it."""

    if index < 0 or index >= len(text) or text[index] not in _FRAG_CHARS:
        return 0
    if index > 0 and text[index - 1] in _FRAG_CHARS:
        return 0
    count = 1
    pos = index
    while pos >= 2 and text[pos - 1] in " \t" and text[pos - 2] in _FRAG_CHARS:
        if pos >= 3 and text[pos - 3] in _FRAG_CHARS:
            break
        count += 1
        pos -= 2
    return count


def _completes_hyphen_split(text: str, index: int) -> bool:
    """Return whether ``text[index]`` is the last fragment of a hyphen split."""

    if index < 0 or index >= len(text) or text[index] not in _FRAG_CHARS:
        return False
    if index > 0 and text[index - 1] in _FRAG_CHARS:
        return False
    fragments: list[str] = []
    pos = index
    anchor_ok = False
    while True:
        start = pos
        while start > 0 and text[start - 1] in _FRAG_CHARS:
            start -= 1
        # Underscore is a boundary, like a dot, so ``red_g-r-e-e-n`` walks
        # back to ``g`` instead of reading ``red_g`` as one component.
        if start > 0 and text[start - 1].isalnum():
            return False
        fragment = text[start : pos + 1]
        if not 1 <= len(fragment) <= 2:
            return False
        fragments.append(fragment)
        if start == 0 or text[start - 1] != "-":
            previous = "" if start == 0 else text[start - 1]
            anchor_ok = previous == "" or not previous.isalnum()
            break
        if start >= 2 and text[start - 2] == "-":
            return False
        before = start - 2
        if before < 0:
            return False
        token_start = before
        while token_start > 0 and text[token_start - 1].isalnum():
            token_start -= 1
        token = text[token_start : before + 1]
        if len(token) > 2 or any(char not in _FRAG_CHARS for char in token):
            anchor = text[start - 4 : start - 1] if start >= 4 else ""
            anchor_ok = (
                len(anchor) == 3
                and text[start - 1] == "-"
                and all(char.isalnum() for char in anchor)
            )
            break
        pos = before
    if len(fragments) < 3 or not anchor_ok:
        return False
    hyphen_text = "-".join(reversed(fragments))
    return _join_split(hyphen_text) == hyphen_text.translate(_SEPARATORS)


def _punct_without_edge(piece: str) -> str | None:
    """Join a punct run after keeping its first letter and boundary separator.

    The edge letter belongs to the split on the left when the remainder is
    still a punct word. ``n.b.l.u.e`` then becomes ``n.blue``.
    """

    if len(piece) < 3 or piece[1] not in "._·":
        return None
    rest = piece[2:]
    letters = rest[::2]
    if len(letters) < 4 or len(rest) != len(letters) * 2 - 1:
        return None
    joined = _join_split(rest)
    if joined == "".join(letters) and joined != rest:
        return piece[0] + piece[1] + joined
    return None


def _join_punct(match: re.Match[str]) -> str:
    text = match.string
    start = match.start()
    piece = match[0]
    if start > 0 and text[start - 1] in " \t" and _spaced_run_length(text, start) >= 4:
        repaired = _punct_without_edge(piece)
        if repaired is not None:
            return repaired
    if start > 0 and text[start - 1] == "-" and _completes_hyphen_split(text, start):
        repaired = _punct_without_edge(piece)
        if repaired is not None:
            return repaired
    return _join_split(piece)


def _join_punct_after_word(match: re.Match[str]) -> str:
    boundary = match.group("boundary")
    body = match.group("body")
    joined = _join_split(body)
    if joined == body:
        return match[0]
    return boundary + joined


def _join_glued_punct_hyphen(match: re.Match[str]) -> str:
    """Finish a dotted repair that a glued hyphen split was blocking.

    The three-letter word in front stays, including its separator. The dotted
    run keeps the separator before the letter that belongs to the hyphen word,
    matching ``g.r.e.e.nb-l-u-e`` → ``gree.nblue``.
    """

    head = match.group("head")
    hyphen = match.group("hyphen")
    joined_head = _join_split(head)
    joined_hyphen = _join_split(hyphen)
    if joined_head == head or joined_head != head.translate(_SEPARATORS):
        return match[0]
    if joined_hyphen == hyphen or joined_hyphen != hyphen.translate(_SEPARATORS):
        return match[0]
    return (
        match.group("prefix")
        + match.group("boundary")
        + joined_head
        + match.group("sep")
        + joined_hyphen
    )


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
    # A later step can unblock an earlier one: the final leet fold turns a
    # glued digit that a guard refused (``s3cret`` after ``r e v e a l``) into
    # a letter. Repeat the repairs until nothing changes, so one call gives the
    # text a second call would. Every changing pass removes a separator or
    # folds a digit and never adds either, so this ends; the bound only caps
    # cost on adversarial input.
    for _ in range(_MAX_REPAIR_PASSES):
        repaired = _repair_pass(folded)
        if repaired == folded:
            break
        folded = repaired
    return folded


# Each pass removes at least one separator or folds one leet digit, so ordinary
# text settles in one or two passes. Deep chains of nested splits stop here.
_MAX_REPAIR_PASSES = 8


def _repair_pass(folded: str) -> str:
    """Run each split and leetspeak repair once, in order."""

    # Punctuation runs are claimed first so a spaced repair cannot take the
    # first letter of ``b.l.u.e``. Spaced words that do not start on a hyphen
    # are joined next, which keeps the boundary in ``g-r-e-e-n b l u e``.
    # Hyphen repair then refuses a one-letter fragment that itself starts a
    # still-spaced word (``g-r-e-e-n-b l u e``). The remaining spaced pass may
    # start after that hyphen. A punct word after an already joined word is
    # repaired last, including when the boundary separator differs.
    # Hyphen repair can remove the short continuation that blocked a dotted
    # run (``g.r.e.e.nb-l-u-e``). One more punctuation pass reaches the same
    # text a second call would, so the result stays put. A three-letter word
    # before that dotted run blocks the restart; the glued pass finishes it
    # while the hyphen split is still visible.
    folded = _PUNCT_SPLIT.sub(_join_punct, folded)
    folded = _GLUED_PUNCT_HYPHEN.sub(_join_glued_punct_hyphen, folded)
    folded = _SPACED_SAFE.sub(_join_spaced, folded)
    folded = _HYPHEN_SPLIT.sub(_join_hyphen, folded)
    folded = _SPACED.sub(_join_spaced, folded)
    folded = _PUNCT_AFTER_WORD.sub(_join_punct_after_word, folded)
    folded = _PUNCT_SPLIT.sub(_join_punct, folded)
    return _LEET_WORD.sub(
        lambda match: match[0].translate(_LEET) if _is_leet_word(match[0]) else match[0], folded
    )
