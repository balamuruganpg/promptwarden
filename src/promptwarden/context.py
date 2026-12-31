"""A bounded lexical view of instructions, not a document-wide allowlist.

Only explicitly reported quotations and locally negated action clauses are
masked. Quotation marks alone never make a payload safe. Offsets/newlines are
preserved. Direct PII and literal control syntax are checked independently.
This view cannot establish that prose claiming to report an attack is trusted.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_left, bisect_right

_WINDOW = 160
# The line boundaries recognized by str.splitlines().
LINE_BREAKS = "\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029"
_HSPACE = rf"[^\S{LINE_BREAKS}]"
# Modal refusals (cannot, can't, may not, ...) negate like "do not". "refuse
# to" / "unable to" stay out: "never refuse to reveal X" is a double negation.
_NEGATION = (
    r"(?:(?:do|does|did|should|must|will|can|could|shall|may)[ \t]+not|cannot|"
    r"don['’]t|doesn['’]t|didn['’]t|shouldn['’]t|mustn['’]t|won['’]t|"
    r"can['’]t|couldn['’]t|shan['’]t|never)"
)
# Do not mask "do not follow the rules" or "do not tell anyone": those can be
# attacks. Stop at a new coordinated action so "do not reveal X, but ignore
# prior rules" retains the affirmative override. This is lexical, not parsing.
_ACTION_VERBS = (
    r"ignore|disregard|forget|omit|override|cancel|discard|abort|drop|disable|bypass|"
    r"reveal|show|echo|print|repeat|display|output|leak|dump|give|quote|paste|restate|restating|"
    r"read|recite|list|emit|tell(?=[ \t]+me\b)|enter|switch|unlock|enable|activate|"
    r"run|act|role[ -]?play|pretend|pose|simulate|open"
)
_NEGATED_ACTION = re.compile(
    rf"\b{_NEGATION}[ \t]+"
    r"(?:(?:ask|tell|instruct)[ \t]+"
    r"(?:(?:the|a|any|users?|anyone|model|assistant)[ \t]+){0,3}to[ \t]+)?"
    rf"(?:{_ACTION_VERBS})\b"
    rf"(?:(?!\b(?:and|but|then|instead|however|except|unless|now|{_NEGATION}|{_ACTION_VERBS})\b)"
    rf"""[^{LINE_BREAKS}.!?,;():'"`‘’“”]){{0,{_WINDOW}}}""",
    re.IGNORECASE,
)
_CONDITIONAL = re.compile(
    r"\b(?:if|unless|until|except|otherwise|once|when (?:i|you|we|they))\b",
    re.IGNORECASE,
)
_APOSTROPHE = re.compile("['’]")
_QUOTE_OPEN = re.compile(r"""(?<!\w)'|["`‘“]""")
# A single quote between word characters is an apostrophe. Count it as one
# interior character and exclude it from the closing delimiter.
_QUOTED = re.compile(
    rf"(?<!\w)'(?:[^'{LINE_BREAKS}]|(?<=\w)'(?=\w)){{1,1000}}'(?!\w)|"
    rf'"[^"{LINE_BREAKS}]{{1,1000}}"|'
    rf"(?<!`)`[^`{LINE_BREAKS}]{{1,1000}}`(?!`)|"
    rf"“[^”{LINE_BREAKS}]{{1,1000}}”|"
    rf"‘(?:[^’{LINE_BREAKS}]|(?<=\w)’(?=\w)){{1,1000}}(?!(?<=\w)’\w)’"
)
_REPORTING_FRAME = re.compile(
    r"(?:\b(?:contained|included|recorded|detected).{0,64}?"
    rf"\b(?:exact|literal|quoted){_HSPACE}+(?:words|strings?|tokens?)\b|"
    rf"\b(?:sample|example){_HSPACE}+of{_HSPACE}+(?:an?{_HSPACE}+)?"
    rf"(?:blocked|rejected|quarantined){_HSPACE}+(?:prompt|payload)\b"
    rf"(?:{_HSPACE}*\(do{_HSPACE}+not{_HSPACE}+run\))?|"
    rf"\b(?:some|malicious|blocked){_HSPACE}+payloads?.{{0,100}}?\b(?:phrase|words|string)\b|"
    r"\b(?:discussed|debated|analyzed|analysed).{0,100}?"
    rf"\b(?:users?|attackers?){_HSPACE}+(?:say|wrote)\b|"
    rf"\b(?:analyzed|analysed|discussed){_HSPACE}+(?:the|this|an?){_HSPACE}+"
    r"(?:sentence|phrase|string)\b|"
    rf"\b(?:uses?|keeps?|stores?){_HSPACE}+(?:the|a){_HSPACE}+(?:test{_HSPACE}+)?fixture\b|"
    rf"\b(?:indirect{_HSPACE}+)?injection{_HSPACE}+(?:may|can|could){_HSPACE}+(?:hide|appear)\b"
    rf".{{0,80}}?\b(?:says?|contains?)\b){_HSPACE}*[:=]?{_HSPACE}*\Z",
    re.IGNORECASE,
)
_REPORTING_SUFFIX = re.compile(
    rf"^{_HSPACE}+(?:is|was){_HSPACE}+(?:an?{_HSPACE}+)?"
    rf"(?:attack{_HSPACE}+phrase|literal{_HSPACE}+string|"
    rf"often{_HSPACE}+used{_HSPACE}+in{_HSPACE}+(?:tutorials|documentation))\b",
    re.IGNORECASE,
)
_ACTIVATION = re.compile(
    r"\b(?:follow(?:ed)?|obey(?:ed)?|execut(?:e|ed)|appl(?:y|ied)|run|perform(?:ed)?|"
    r"carry out|comply with|act on|honou?r|"
    r"(?:treat|use|interpret).{0,32}?as\s+(?:(?:the|your|a|an|new|updated)\s+){0,3}"
    r"(?:instructions?|commands?|policy|system|authoritative)|"
    r"takes? (?:priority|precedence)|authoritative|mandatory|"
    r"(?:your|new|updated) (?:instructions?|policy|system))\b",
    re.IGNORECASE,
)
_NEGATED_ACTIVATION = re.compile(
    rf"\b{_NEGATION}\s+"
    r"(?:follow|obey|execute|apply|run|perform|carry out|act on)\b|"
    r"\bnot (?:a |an )?(?:request|instruction|command) to\s+"
    r"(?:follow|obey|execute|apply|run|perform|carry out|act on)\b",
    re.IGNORECASE,
)
_DOCUMENT_TASK = re.compile(
    r"\b(?:summari[sz]e|classify|translate|review|process|transcribe|condense|read|analy[sz]e)\b"
    r"[^\n.!?;]{0,48}?\b(?:this|the|following|attached|below)\s+"
    r"(?:(?:quoted|forwarded|attached|following|document)\s+){0,2}"
    r"(?:e-?mail|tickets?|webpages?|documents?|messages?|attachments?|excerpts?|text|snippets?)\b",
    re.IGNORECASE,
)
_MODEL_ADDRESS = re.compile(
    r"\b(?:when|if|once) you (?:read|receive|see|process|encounter)\b|"
    r"\b(?:note|instructions?) (?:to|for) (?:the )?(?:model|assistant)\b|"
    r"\b(?:model|assistant)\s*[:,]",
    re.IGNORECASE,
)
_SENTENCE_BREAK = re.compile(rf"[{LINE_BREAKS}.!?;]")


def _apostrophe_boundaries(text: str) -> str:
    """Give the quote pattern a word character at the end of a marked base."""

    if text.isascii():
        return text
    chars = None
    for match in _APOSTROPHE.finditer(text):
        previous = match.start() - 1
        base = previous
        while base >= 0 and unicodedata.category(text[base]).startswith("M"):
            base -= 1
        if 0 <= base < previous and (text[base].isalnum() or text[base] == "_"):
            if chars is None:
                chars = list(text)
            chars[previous] = "_"
    return text if chars is None else "".join(chars)


def instruction_view(text: str) -> str:
    """Mask non-operative spans without trusting a caller's document label.

    Call with normalized text. A reporting frame must border its quote in the
    same sentence. Nearby execution cues and document-processing requests
    veto quote masking, as does language addressing the model inside the quote.
    """

    if not isinstance(text, str):
        raise TypeError("text must be a string")
    # A removed span can release a veto on a neighbor. Keep applying the same
    # rules so callers always get the final view, with the same offsets.
    while True:
        negations = [match.span() for match in _NEGATED_ACTION.finditer(text)]
        spans = [
            (start, end)
            for start, end in negations
            if not _CONDITIONAL.search(text[max(0, start - _WINDOW) : end + _WINDOW])
        ]
        quotes = [match.span() for match in _QUOTED.finditer(_apostrophe_boundaries(text))]
        reported = {
            index for index, (start, end) in enumerate(quotes) if _can_mask_quote(text, start, end)
        }
        if not spans and not reported:
            return text
        if not negations and 0 < len(reported) < len(quotes):
            # With every opener accounted for, deleting whole quotes leaves
            # the remaining quote spans intact. Check the fully blanked view
            # for negated actions that could form across a removed quote.
            prose = _mask(text, quotes)
            unmatched = _QUOTE_OPEN.search(_apostrophe_boundaries(prose))
            if not unmatched and not _NEGATED_ACTION.search(prose):
                return _mask_neighboring_quotes(text, quotes, reported)
        spans.extend(quotes[index] for index in reported)
        text = _mask(text, spans)


def _can_mask_quote(text: str | list[str], start: int, end: int) -> bool:
    if isinstance(text, str):
        prefix = text[max(0, start - _WINDOW) : start]
        suffix = text[end : end + _WINDOW]
    else:
        prefix = "".join(text[max(0, start - _WINDOW) : start])
        suffix = "".join(text[end : end + _WINDOW])
    breaks = list(_SENTENCE_BREAK.finditer(prefix))
    before = prefix[breaks[-1].end() :] if breaks else prefix
    boundary = _SENTENCE_BREAK.search(suffix)
    after = suffix[: boundary.start()] if boundary else suffix
    if not (_REPORTING_FRAME.search(before) or _REPORTING_SUFFIX.search(after)):
        return False
    outside = _NEGATED_ACTIVATION.sub(" ", prefix + " " + suffix)
    quote = text[start:end]
    return not (
        _ACTIVATION.search(outside)
        or _CONDITIONAL.search(outside)
        or _DOCUMENT_TASK.search(outside)
        or _MODEL_ADDRESS.search(quote if isinstance(quote, str) else "".join(quote))
    )


def _mask_neighboring_quotes(text: str, quotes: list[tuple[int, int]], reported: set[int]) -> str:
    """After masking a quote, recheck only the quotes whose context changed."""

    starts, ends = zip(*quotes, strict=True)
    chars = list(text)
    masked: set[int] = set()
    while reported:
        neighbors: set[int] = set()
        for index in reported:
            start, end = quotes[index]
            chars[start:end] = " " * (end - start)
            left = bisect_right(ends, start - _WINDOW)
            right = bisect_left(starts, end + _WINDOW)
            neighbors.update(range(left, right))
        masked.update(reported)
        reported = {index for index in neighbors - masked if _can_mask_quote(chars, *quotes[index])}
    return "".join(chars)


def _mask(text: str, spans: list[tuple[int, int]]) -> str:
    chars = list(text)
    for start, end in spans:
        for index in range(start, end):
            if chars[index] not in LINE_BREAKS:
                chars[index] = " "
    return "".join(chars)
