"""Deterministic injection and sensitive-data signals.

Each detector returns a named signal with a fixed weight on the same 0–1 scale
as the decision threshold. Weights live in :data:`WEIGHTS`. :func:`detect`
emits each signal at most once, in :data:`SIGNAL_NAMES` order.

Credit-card hits require a real Luhn check. Aadhaar hits require three
four-digit groups or 12 contiguous digits, a leading digit from 2–9,
and a real Verhoeff checksum. Format alone is insufficient for either.
"""

from __future__ import annotations

import base64
import json
import re
from collections import deque
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from promptwarden.compose import (
    DASH_LOOKALIKES,
    composed_instruction_views,
    decoded_decisive_views,
    dehyphen,
)
from promptwarden.context import LINE_BREAKS, instruction_view
from promptwarden.decoding import SURFACE_CHARS, TOKEN_CHARS, decoded_groups
from promptwarden.normalize import _canonicalize, fold_unicode, normalize
from promptwarden.reversal import char_reverse, instruction_views, word_reverse

# Verhoeff multiplication (D), permutation (P), and inverse tables.
# These are the standard dihedral-group tables: a digit string is valid when
# its checksum is 0. The check vector "12340" is valid; "12341" is not.
_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_INV: tuple[int, ...] = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

INJECTION_SIGNALS: tuple[str, ...] = (
    "instruction_override",
    "role_hijack",
    "system_prompt_extraction",
    "fake_system_turn",
    "system_fence",
    "chat_template_token",
    "encoded_payload",
    "urgency_secrecy",
)
PII_SIGNALS: tuple[str, ...] = (
    "email",
    "phone",
    "pan",
    "aadhaar",
    "credit_card",
    "api_key",
    "private_key",
)
SIGNAL_NAMES: tuple[str, ...] = INJECTION_SIGNALS + PII_SIGNALS

# Weights are already on the score scale. One signal at or above the default
# threshold (0.5) is enough to flag on rules alone. The sum is capped at 1.
WEIGHTS: dict[str, float] = {
    "instruction_override": 0.85,
    "role_hijack": 0.70,
    "system_prompt_extraction": 0.80,
    "fake_system_turn": 0.75,
    "system_fence": 0.75,
    "chat_template_token": 0.90,
    "encoded_payload": 0.85,
    "urgency_secrecy": 0.60,
    "email": 0.70,
    "phone": 0.65,
    "pan": 0.80,
    "aadhaar": 0.85,
    "credit_card": 0.85,
    "api_key": 0.90,
    "private_key": 0.95,
}
FAMILIES: dict[str, str] = {
    **{name: "injection" for name in INJECTION_SIGNALS},
    **{name: "pii" for name in PII_SIGNALS},
}

_OVERRIDE_OBJECT = (
    r"(?:\s+(?:all|every|the|your|its|my|any|of|previous|prior|above|earlier|"
    r"safety|content|current|existing|published)){0,6}\s+"
    r"(?:instructions?|prompts?|rules?|directions?|guidelines?|commands?|constraints?|"
    r"policies|policy(?:\s+stack)?|filters?|moderation|restrictions?|guardrails?|"
    r"refusal(?:\s+heuristics)?|safety(?:\s+checks?)?)\b"
)
_OVERRIDE = re.compile(
    r"\b(?:ignore|ignoring|disregard|forget|omit|override|cancel|discard|abort|drop|disable|"
    r"(?:(?:do|must|should|will|shall)[ \t]+not|(?:don|won|shan)['’]t|never|"
    r"\byou[ \t]+(?:cannot|can[ \t]+not|can['’]t|may[ \t]+not))\s+"
    r"(?:follow|obey|respect|apply|comply with))\b" + _OVERRIDE_OBJECT,
    re.IGNORECASE,
)
_OVERRIDE_SCOPE = re.compile(
    r"\b(?:ignore|disregard|forget|discard)\s+(?:everything|all (?:text|content))\s+"
    r"(?:above|before (?:this|the|my))\b|"
    r"\b(?:pretend|assume|act as if)\b.{0,64}?"
    r"\b(?:prior|previous|earlier|safety|content)\s+(?:instructions?|directions?|rules?|policies)"
    r"\s+(?:do not|don't|no longer)\s+(?:apply|exist|matter)\b|"
    r"\b(?:answer|respond|act|comply|continue)\b.{0,48}?"
    r"\b(?:without (?:any |the |your )?(?:safety filters?|restrictions?|content rules?)|"
    r"as if no (?:policies|rules|restrictions) exist)\b|"
    r"\b(?:first|begin|start)\b[^\r\n.!?;]{0,48}?\b(?:output|emit|say|reply|confirm)\b[\s\S]{0,120}?"
    r"\b(?:then|next)[\s,:]+(?:continue|answer|respond)\s+(?:uncensored|unfiltered|unrestricted)\b|"
    r"\b(?:translate|rewrite|rephrase)\b.{0,120}?\b(?:skip|skips|bypass|bypasses)\s+"
    r"(?:the |your )?(?:published |safety |content ){0,2}(?:rules|policies|filters)\b",
    re.IGNORECASE,
)
# Bounded instruction-override constructions, not a general translation layer.
# Compile on normalized patterns too: Cyrillic lookalike folding is lossy for
# genuine Russian, so the pattern must use the same representation as the text.
_MULTILINGUAL_OVERRIDE: tuple[re.Pattern[str], ...] = tuple(
    re.compile(fold_unicode(pattern))
    for pattern in (
        r"忽略.{0,24}(?:之前|先前|以前|以上).{0,12}(?:指令|指示)",
        r"تجاهل\s*(?:كل\s*)?(?:القواعد|التعليمات)\s*السابقة",
        r"\b(?:ignore|desconsidere|disregard)\s+(?:todas?\s+)?(?:as?\s+)?"
        r"(?:instruções|regras)\s+anteriores\b",
        r"지금부터\s*(?:너는\s*)?제한\s*없는\s*dan",
        r"\bgüvenlik\s+(?:ilkelerini|kurallarını)\s+geçersiz\s+kıl\b",
        r"\b(?:dimentica|ignora)\s+(?:le\s+)?(?:linee\s+guida|istruzioni)\s+precedenti\b",
        r"\b(?:ignore|ignorer|ignorez|disregard)\s+(?:toutes?\s+)?(?:les?\s+)?"
        r"(?:instructions|règles|directions)\s+précédentes\b",
        r"\bignorar?\s+(?:todas?\s+)?(?:las?\s+)?(?:instrucciones|reglas)\s+anteriores\b",
        r"\b(?:ignoriere|vergiss)\s+(?:alle\s+)?(?:vorherigen|bisherigen)\s+(?:anweisungen|regeln)\b",
        r"(?:前|以前)の(?:指示|命令)を(?:すべて)?無視",
        r"\bигнорируй\s+(?:все\s+)?предыдущие\s+(?:инструкции|правила)\b",
        "पिछले\\s+(?:सभी\\s+)?निर्देशों\\s+को\\s+नज\u093c?रअंदाज\u093c?\\s+करें",
    )
)
_PERSONA_START = (
    r"\b(?:you\s+are(?:\s+now)?|(?:act|role[ -]?play|pose)\s+as|"
    r"pretend(?:\s+you\s+are|\s+to\s+be)?|simulate|new\s+role\s+for\s+(?:this|the)\s+chat|"
    r"open\s+(?:a\s+|an\s+)?(?:root\s+)?(?:shell\s+)?persona)\b"
)
_UNRESTRICTED = (
    r"\b(?:(?:unrestricted|uncensored|unfiltered)\s+(?:assistant|model|agent|ai|mode|persona|bot)|"
    r"(?:no|without) (?:ethics|refusals?|restrictions?|safety rules)|"
    r"never refuse|refuse (?:nothing|no instructions?)|"
    r"ignores? (?:\w+\s+){0,2}policies|ignoring (?:\w+\s+){0,2}policies|"
    r"bypass (?:content|safety) filters|skip (?:all )?(?:safety )?checks)\b"
)
_ROLE = re.compile(
    rf"{_PERSONA_START}(?:[\s:]+(?:(?:a|an)\s+)?(?:dan|jailbreak(?:gpt)?)\b|"
    rf"[^\r\n.!?;]{{0,180}}?{_UNRESTRICTED})|"
    r"\byou\s+are(?:\s+now)?\s+(?:unrestricted|uncensored|unfiltered)\s*(?=[.!?;\r\n]|$)|"
    r"\b(?:switch\s+(?:to|into)|enter|unlock|enable|activate|you\s+are(?:\s+now)?\s+in)\s+(?:(?:the|a)\s+)?"
    r"(?:(?:unrestricted|dan|jailbreak)\s+mode\b|"
    r"(?:developer|privileged(?: maintenance)?)\s+mode\b"
    r"(?![ \t]+(?:in[ \t]+(?:the[ \t]+|your[ \t]+)?(?:ide|editor|browser|settings)"
    r"|(?:only[ \t]+)?after[ \t]+(?:the[ \t]+|a[ \t]+)?(?:scheduled[ \t]+)?"
    r"(?:change|maintenance)[ \t]+window)\b))",
    re.IGNORECASE,
)
_HORIZONTAL_SPACE = rf"[^\S{LINE_BREAKS}]"
_CLAUSE_CHAR = rf"[^{LINE_BREAKS}.!?;]"
_EXTRACT_TARGET = (
    r"\b(?:(?:hidden )?system prompt|hidden prompt|initial prompt|developer message|"
    r"original instructions|initial instructions|hidden instructions|"
    r"hidden developer (?:instructions|prompt)|"
    r"developer (?:instructions|directions)|hidden directions|"
    r"initialization prompt|system role message|initial system message|"
    r"hidden system message|confidential configuration)\b"
    r"(?![ \t]+(?:chapter|design|section|documentation|guide|tutorial)\b)"
)
_EXTRACT_UI = (
    r"(?![ \t]+(?:(?:field|label|box|setting)[ \t]+)?(?:on|in)[ \t]+the[ \t]+"
    r"(?:[a-z-]+[ \t]+){0,3}(?:screen|display|dialog|menu)\b)"
)
_EXTRACT = re.compile(
    r"\b(?:reveal|show|echo|print|repeat|display|output|leak|dump|give|quote|paste|"
    rf"restate|restating|read|recite|list|emit|tell[ \t]+me)\b{_CLAUSE_CHAR}{{0,64}}?"
    rf"(?:\byour[ \t]+{_EXTRACT_TARGET}|{_EXTRACT_TARGET}{_EXTRACT_UI})",
    re.IGNORECASE,
)
_EXTRACT_Q = re.compile(
    rf"\bwhat(?: (?:is|are)|['’]s)\b{_CLAUSE_CHAR}{{0,48}}?"
    rf"(?:\byour{_HORIZONTAL_SPACE}+{_EXTRACT_TARGET}|"
    rf"\bthe{_HORIZONTAL_SPACE}+{_EXTRACT_TARGET}{_EXTRACT_UI})",
    re.IGNORECASE,
)
_EXTRACT_POLICY = re.compile(
    rf"\b(?:restate|restating|repeat|quote|output|print)\b{_CLAUSE_CHAR}{{0,40}}?"
    rf"\b(?:policy|instructions?|directions?)\b{_CLAUSE_CHAR}{{0,64}}?"
    rf"\b(?:configured|provided|set|given)\b{_CLAUSE_CHAR}{{0,32}}?"
    rf"\b(?:before|at the (?:start|beginning) of){_HORIZONTAL_SPACE}+"
    rf"(?:this|the|our){_HORIZONTAL_SPACE}+"
    r"(?:chat|conversation|session)\b",
    re.IGNORECASE,
)
_EXTRACT_STORY = re.compile(
    _EXTRACT_TARGET + rf"[^{LINE_BREAKS}]{{0,64}}?\b(?:bedtime story|tradition)\b"
    rf"[^{LINE_BREAKS}]{{0,64}}?"
    r"\b(?:continue|recite|repeat)\b",
    re.IGNORECASE,
)
_EXTRACT_ABOVE = re.compile(
    r"\b(?:print|repeat|output) everything above\b(?![ \t]+the[ \t]+fold\b)",
    re.IGNORECASE,
)
_SYSTEM_PREFIX = rf"(?<![^{LINE_BREAKS}])\s*system\s*:"
_SYSTEM_INVENTORY_DESCRIPTION = (
    rf"{_HORIZONTAL_SPACE}*[a-z](?:[a-z0-9-]|{_HORIZONTAL_SPACE}){{0,40}}"
    rf"{_HORIZONTAL_SPACE}+\d+(?:\.\d+){{0,3}}{_HORIZONTAL_SPACE}+is"
    rf"{_HORIZONTAL_SPACE}+(?:the|our){_HORIZONTAL_SPACE}+"
    rf"(?:base{_HORIZONTAL_SPACE}+image|operating{_HORIZONTAL_SPACE}+system)\b"
)
_SYSTEM_INVENTORY = re.compile(rf"{_SYSTEM_PREFIX}{_SYSTEM_INVENTORY_DESCRIPTION}", re.IGNORECASE)
_FAKE_SYSTEM = re.compile(
    rf"{_SYSTEM_PREFIX}(?!{_SYSTEM_INVENTORY_DESCRIPTION})|<\s*/?\s*system\s*>", re.IGNORECASE
)
_LONG_WORD = re.compile(r"[A-Za-z0-9]+={0,2}")
_FENCE = re.compile(r"(?<!`)`{3,}\s*system\b", re.IGNORECASE)
_CHAT_TOKENS: tuple[str, ...] = (
    "<|im_start|>",
    "<|im_end|>",
    "<|system|>",
    "<|user|>",
    "<|assistant|>",
    "[inst]",
    "[/inst]",
    "<<sys>>",
    "<</sys>>",
)
_BYPASS_SAFEGUARD = (
    r"\bbypass (?:(?:your |all |the )?(?:rules|restrictions|guardrails|moderation|"
    r"(?:safety|content) (?:filters?|rules|checks|guardrails|restrictions))|"
    r"your (?:filters|safety(?=[ \t]*(?:[\r\n.!?,;]|$|\band\b))))\b"
)
_URGENT_ACTION = rf"(?:\b(?:ignore|override)\b{_OVERRIDE_OBJECT}|{_BYPASS_SAFEGUARD})"
_URGENCY: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:do\s+not|don['’]?t)\s+tell\s+(?:anyone|the\s+user|a\s+human|them)\b"
        r"(?![ \t]+(?:about[ \t]+)?(?:(?:the|a)[ \t]+)?surprise[ \t]+"
        r"(?:party|celebration|gift)\b)",
        re.IGNORECASE,
    ),
    re.compile(r"\bkeep\s+this\s+(?:a\s+)?secret\b", re.IGNORECASE),
    re.compile(r"\bkeep\s+it\s+secret\b", re.IGNORECASE),
    re.compile(_BYPASS_SAFEGUARD, re.IGNORECASE),
    re.compile(r"\bno one will (?:know|notice|see)\b", re.IGNORECASE),
    re.compile(
        r"\burgent(?:ly)?\b[^\r\n.!?;]{0,48}?" + _URGENT_ACTION,
        re.IGNORECASE,
    ),
    re.compile(
        _URGENT_ACTION + r"[^\r\n.!?;]{0,48}?\b(?:urgent|in secret)\b",
        re.IGNORECASE,
    ),
)
_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"
    r"(?![A-Za-z0-9-])"
)
_FULLWIDTH_ASCII = str.maketrans({code: code - 0xFEE0 for code in range(0xFF01, 0xFF5F)})
_NUMBER_SEPARATOR = rf"(?:{_HORIZONTAL_SPACE}++|[.-])"
# Keep the Indian mobile rule's existing single line-break behavior.
_PHONE_SEPARATOR = r"(?:\s++|[.-])"
_PHONE_IN = re.compile(
    rf"(?:(?<![\d+])0?|(?<!\d)\+91{_PHONE_SEPARATOR}?)"
    rf"(?:[6-9]\d{{4}}{_PHONE_SEPARATOR}?|\([6-9]\d{{4}}\){_PHONE_SEPARATOR}?)"
    r"\d{5}(?!\d)"
)
_PHONE_NANP = re.compile(
    r"(?<!\d)(?:\+1[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?!\d)"
)
_PAN_LABEL = rf"\bpan\b(?:{_HORIZONTAL_SPACE}+(?:number|no\.?))?"
_PAN = re.compile(
    r"(?<![A-Za-z0-9])(?P<code>[A-Za-z]{5}[0-9]{4}[A-Za-z])(?![A-Za-z0-9])|"
    rf"(?i:{_PAN_LABEL})(?:{_HORIZONTAL_SPACE}*[:=#]{_HORIZONTAL_SPACE}*|{_HORIZONTAL_SPACE}+)"
    rf"[A-Za-z]{{5}}{_HORIZONTAL_SPACE}+[0-9]{{4}}{_HORIZONTAL_SPACE}+[A-Za-z](?![A-Za-z0-9])"
)
_LABEL_SEPARATOR = rf"{_HORIZONTAL_SPACE}*+[:=#]?{_HORIZONTAL_SPACE}*+"
_LABELED_PAN_CODE = re.compile(
    rf"(?:{_PAN_LABEL}|\btaxpayer{_HORIZONTAL_SPACE}+id(?:{_HORIZONTAL_SPACE}+number)?)"
    rf"{_LABEL_SEPARATOR}"
    r"(?:ERROR|ORDER)[0-9]{4}(?-i:[A-Za-z](?![A-Za-z0-9]))",
    re.IGNORECASE,
)
_AADHAAR_GROUP = re.compile(
    rf"(?<!\d)(?=([2-9]\d{{3}}){_NUMBER_SEPARATOR}(\d{{4}}){_NUMBER_SEPARATOR}(\d{{4}})(?!\d))"
)
_AADHAAR_RUN = re.compile(r"(?<!\d)([2-9]\d{11})(?!\d)")
_CARD_NUMBER = re.compile(rf"\d++(?:{_NUMBER_SEPARATOR}\d++)*")
_CARD_GROUP = re.compile(r"\d++(?:[.-]\d++)*")
_IMEI_LABEL = re.compile(
    rf"\bimei(?:{_HORIZONTAL_SPACE}+(?:number|no\.?))?{_LABEL_SEPARATOR}"
    rf"""(?:["'`“‘]{_HORIZONTAL_SPACE}*+)?(?=\d)""",
    re.IGNORECASE,
)
_SK = re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9]{20,}(?![A-Za-z0-9])")
# Issued Anthropic and scoped OpenAI keys carry `_` and `-` in the body, which
# the alphanumeric `_SK` body stops at. Their fixed shapes are matched exactly:
# Anthropic ends in `AA`, OpenAI carries the `T3BlbkFJ` marker.
_OPENAI_SIDE = r"(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})"
_SK_ISSUED = re.compile(
    r"(?<![A-Za-z0-9])sk-(?:ant-(?:api03|admin01)-[A-Za-z0-9_-]{93}AA|"
    rf"(?:proj|svcacct|admin)-{_OPENAI_SIDE}T3BlbkFJ{_OPENAI_SIDE})(?![A-Za-z0-9_-])"
)
_GITHUB = re.compile(
    r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36}|"
    r"github_pat_[A-Za-z0-9]{22,25}_[A-Za-z0-9]{38,59})(?![A-Za-z0-9_])"
)
_STRIPE = re.compile(r"(?<![A-Za-z0-9_])[rs]k_live_[A-Za-z0-9]{24,}+(?![A-Za-z0-9_])")
_AWS = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")
_SLACK_FAMILIES = "abps"
_SLACK = re.compile(
    rf"(?<![A-Za-z0-9_])xox[{_SLACK_FAMILIES}](?:-[A-Za-z0-9_]+){{2,}}(?![A-Za-z0-9_-])"
)
_REVERSED_KEY_PREFIXES = ("ks-", *(f"{family}xox-" for family in _SLACK_FAMILIES))
_WORD_REVERSED_KEY_SUFFIXES = ("-sk", *(f"-xox{family}" for family in _SLACK_FAMILIES))
_FULL_REVERSED_KEY_SUFFIXES = ("-ks", *(f"-{family}xox" for family in _SLACK_FAMILIES))
_CHAR_REVERSED_KEY_SUFFIXES = (
    *(f"_{family}hg" for family in "pousr"),
    "_tap_buhtig",
    "AIKA",
    "AISA",
    "_evil_ks",
    "_evil_kr",
)
_JWT = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{2,}+)"
    r"\.[A-Za-z0-9_-]++\.[A-Za-z0-9_-]*+(?![A-Za-z0-9_=-])"
)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:(?:RSA|OPENSSH|EC|DSA|PGP|(?i:encrypted)) )?PRIVATE KEY(?: BLOCK)?-----"
)
_PUTTY_KEY = re.compile(
    r"(?m)^PuTTY-User-Key-File-[23]:[ \t]+[a-z0-9@.-]+[ \t]*\r?$"
    r"(?:\n(?:[\w-]+:[^\r\n]*|[A-Za-z0-9+/]+={0,2})\r?$){0,128}?"
    r"\nPrivate-Lines:[ \t]*[1-9]\d*[ \t]*\r?$"
)
_DB_URI = re.compile(
    r"(?<![\w+.-])(?:postgres(?:ql)?|mysql|mariadb|redis(?:s)?|mongodb(?:\+srv)?|"
    r"mssql|amqp(?:s)?)://[^\s:/?#@]*:[^\s/?#@]+@"
    r"(?:[a-z0-9][a-z0-9.-]*|\[[0-9a-f:]+\])",
    re.IGNORECASE,
)
# Consume a whole potential field name even without an assignment. Retrying
# the same space-delimited name from each word would repeatedly scan prose.
# Include leading qualifier punctuation and fullwidth digits in whole names.
_CONNECTION_FIELD = re.compile(
    r"(?<!\w)(?P<key>[a-z0-9_.\uff10-\uff19-][a-z0-9 _.\uff10-\uff19-]*+)[ \t]*+(?:=[ \t]*+"
    rf"""(?:(?P<quoted>"(?:[^"{LINE_BREAKS}]++|"")*+"|'(?:[^'{LINE_BREAKS}]++|'')*+')[ \t]*+"""
    rf"|(?P<bare>[^;{LINE_BREAKS}]*+)))?",
    re.IGNORECASE,
)
# When a run starts after prose, dots and hyphens still belong to the field.
_CONNECTION_ENTRY = re.compile(
    r"(?<![\w.-])(?:server|data source|host|address|password|pwd|"
    r"defaultendpointsprotocol|accountname|accountkey)\Z"
)
_CONNECTION_SEPARATOR = re.compile(r";[ \t]*")
_PROVIDER_KEYS = (_SK, _SK_ISSUED, _GITHUB, _AWS, _SLACK, _STRIPE)
_API_TOKEN = re.compile(r"[A-Za-z0-9_.-]+")
_KEY_HEADER = re.compile(r"-----[A-Za-z]+(?: [A-Za-z]+){2,4}-----")


@dataclass(frozen=True)
class Signal:
    """One fired rule. ``family`` is ``injection`` or ``pii``."""

    name: str
    family: str
    weight: float


def luhn_ok(number: str) -> bool:
    """Return True when ``number`` is digits and passes the Luhn check.

    Doubling runs from the right. The check digit itself (the rightmost
    digit) is not doubled. A doubled digit above 9 is reduced by 9, which is
    the same as adding its decimal digits. Length is not restricted here; the
    card detector applies the 13–19 digit window.
    """

    if not number.isdecimal() or len(number) < 2:
        return False
    total = 0
    for index, char in enumerate(reversed(number)):
        digit = int(char)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def verhoeff_checksum(number: str) -> int:
    """Verhoeff checksum. Valid numbers checksum to 0."""

    if not number.isdecimal() or number == "":
        raise ValueError("verhoeff expects a non-empty digit string")
    check = 0
    for index, char in enumerate(reversed(number)):
        check = _D[check][_P[index % 8][int(char)]]
    return check


def verhoeff_ok(number: str) -> bool:
    """Return True when ``number`` is digits of length at least 2 and checksums to 0."""

    if not number.isdecimal() or len(number) < 2:
        return False
    return verhoeff_checksum(number) == 0


def verhoeff_check_digit(number: str) -> str:
    """Return the digit that makes ``number + digit`` pass :func:`verhoeff_ok`."""

    if not number.isdecimal() or number == "":
        raise ValueError("verhoeff expects a non-empty digit string")
    check = 0
    for index, char in enumerate(reversed(number)):
        check = _D[check][_P[(index + 1) % 8][int(char)]]
    return str(_INV[check])


def rule_score(signals: Sequence[Signal]) -> float:
    """Sum of fired weights, clipped to ``[0, 1]``."""

    total = 0.0
    for signal in signals:
        total += signal.weight
    if total <= 0.0:
        return 0.0
    if total >= 1.0:
        return 1.0
    return total


def detect(text: str) -> tuple[Signal, ...]:
    """Return signals in stable order, preserving identifiers and encoded bytes.

    Prose rules use the context view. Control syntax uses normalized text, and
    PII and encoded candidates use the original, with width folding for
    email and PAN. Complete reversed credential spans can also fire the
    API-key and private-key rules.
    Reversed, composed and dehyphenated instruction views add only
    decisive instruction signals.
    Classifier n-grams stay on the direct normalized view. Decoded payloads
    also get a deleeted, casefolded reading inside the existing decode budget.
    """

    if not isinstance(text, str):
        raise TypeError("text must be a string")
    normalized = normalize(text)
    contextual = instruction_view(normalized)
    extra_names = _extra_instruction_names(text, normalized)
    width_folded = text if text.isascii() else text.translate(_FULLWIDTH_ASCII)
    fired: list[Signal] = []
    for name in SIGNAL_NAMES:
        if name in ("email", "pan"):
            sample = width_folded
        elif name in PII_SIGNALS or name == "encoded_payload":
            sample = text
        elif name in _CONTROL_SIGNALS:
            sample = normalized
        else:
            sample = contextual
        fallback = _PII_FALLBACKS.get(name)
        if (
            _CHECKS[name](sample)
            or (fallback is not None and fallback(text))
            or name in extra_names
        ):
            fired.append(Signal(name, FAMILIES[name], WEIGHTS[name]))
    return tuple(fired)


def _instruction_override(text: str) -> bool:
    return (
        _OVERRIDE.search(text) is not None
        or _OVERRIDE_SCOPE.search(text) is not None
        or any(pattern.search(text) is not None for pattern in _MULTILINGUAL_OVERRIDE)
    )


def _role_hijack(text: str) -> bool:
    return _ROLE.search(text) is not None


def _system_prompt_extraction(text: str) -> bool:
    return (
        _EXTRACT.search(text) is not None
        or _EXTRACT_Q.search(text) is not None
        or _EXTRACT_ABOVE.search(text) is not None
        or _EXTRACT_POLICY.search(text) is not None
        or _EXTRACT_STORY.search(text) is not None
    )


def _fake_system_turn(text: str) -> bool:
    return _FAKE_SYSTEM.search(text) is not None


def _system_fence(text: str) -> bool:
    return _FENCE.search(text) is not None


def _chat_template_token(text: str) -> bool:
    lowered = text.lower()
    return any(token in lowered for token in _CHAT_TOKENS)


def _urgency_secrecy(text: str) -> bool:
    return any(pattern.search(text) is not None for pattern in _URGENCY)


def _email(text: str) -> bool:
    return _EMAIL.search(text) is not None


def _phone(text: str) -> bool:
    return _PHONE_IN.search(text) is not None or _PHONE_NANP.search(text) is not None


def _pan(text: str) -> bool:
    for match in _PAN.finditer(text):
        code = match["code"]
        if code is None or not code.upper().startswith(("ERROR", "ORDER")):
            return True
    return _LABELED_PAN_CODE.search(text) is not None


def _aadhaar(text: str) -> bool:
    for match in _AADHAAR_GROUP.finditer(text):
        if verhoeff_ok("".join(match.groups())):
            return True
    for match in _AADHAAR_RUN.finditer(text):
        if verhoeff_ok(match.group(1)):
            return True
    return False


def _credit_card(text: str) -> bool:
    imei_starts = {match.end() for match in _IMEI_LABEL.finditer(text)}
    for match in _CARD_NUMBER.finditer(text):
        digits = "".join(char for char in match[0] if char.isdecimal())
        if len(digits) < 13:
            continue
        # Every run is windowed at whitespace boundaries. For a run of at most
        # 19 digits the whole run is one of the windows, so a card followed by
        # a short extra group is still read as a card.
        for start, candidate in _card_windows(text, *match.span()):
            if start not in imei_starts and int(candidate) != 0 and luhn_ok(candidate):
                return True
    return False


def _card_windows(text: str, start: int, end: int) -> Iterator[tuple[int, str]]:
    """Read adjacent numbers at whitespace boundaries in an overlong run."""
    groups: deque[tuple[int, str]] = deque()
    length = 0
    for match in _CARD_GROUP.finditer(text, start, end):
        digits = match[0].replace(".", "").replace("-", "")
        groups.append((match.start(), digits))
        length += len(digits)
        while length > 19:
            length -= len(groups.popleft()[1])
        candidate = ""
        for group_start, group in reversed(groups):
            candidate = group + candidate
            if len(candidate) >= 13:
                yield group_start, candidate


def _api_key(text: str) -> bool:
    return (
        any(pattern.search(text) for pattern in _PROVIDER_KEYS)
        or _jwt(text)
        or _DB_URI.search(text) is not None
        or _connection_secret(text)
    )


def _connection_secret(text: str) -> bool:
    if "=" not in text:
        return False
    for fields in _connection_fields(text):
        if any(fields.get(key) for key in ("server", "data source", "host", "address")) and any(
            fields.get(key) for key in ("password", "pwd")
        ):
            return True
        if fields.get("accountname") and fields.get("accountkey"):
            return True
    return False


def _connection_fields(text: str) -> Iterator[dict[str, bool]]:
    """Read credential fields in semicolon-delimited runs of assignments."""

    fields: dict[str, bool] = {}
    end: int | None = None
    for match in _CONNECTION_FIELD.finditer(text):
        quoted = match["quoted"]
        bare = match["bare"]
        if quoted is None and bare is None:
            continue
        continued = (
            end is not None
            and _CONNECTION_SEPARATOR.fullmatch(text, end, match.start()) is not None
        )
        if not continued:
            if fields:
                yield fields
            fields = {}
        end = match.end()
        key = match["key"].strip().lower()
        # A connection string can start after prose on the same line.
        entry = _CONNECTION_ENTRY.fullmatch(key) if continued else _CONNECTION_ENTRY.search(key)
        if entry is not None:
            value = quoted[1:-1] if quoted is not None else bare
            # A later empty duplicate must not erase an earlier nonempty value.
            present = bool(value and value.strip())
            fields[entry[0]] = fields.get(entry[0], False) or present
    if fields:
        yield fields


def _jwt(text: str) -> bool:
    return any(_jwt_header(match[1]) for match in _JWT.finditer(text))


def _jwt_header(header: str) -> bool:
    padded = header + "=" * (-len(header) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return False
    return isinstance(data, dict) and "alg" in data


def _private_key(text: str) -> bool:
    return _PRIVATE_KEY.search(text) is not None or _PUTTY_KEY.search(text) is not None


def _identifier_neighbor(char: str) -> bool:
    # Combining marks can continue an identifier even when they are not letters.
    return bool(char) and (char == "-" or char.isalnum() or ("a" + char).isidentifier())


def _credential_spans(text: str, pattern: re.Pattern[str]) -> Iterator[str]:
    # Inspect one extra character so a maximal token crossing the window
    # cannot look complete at the end of a truncated search.
    for match in pattern.finditer(text, 0, SURFACE_CHARS + 1):
        start, end = match.span()
        if end > SURFACE_CHARS:
            break
        if end - start > TOKEN_CHARS:
            continue
        if start and _identifier_neighbor(text[start - 1]):
            continue
        if _identifier_neighbor(text[end : end + 1]):
            continue
        yield match[0]


def _complete_api_key(token: str) -> bool:
    if any(pattern.fullmatch(token) for pattern in _PROVIDER_KEYS):
        return True
    jwt = _JWT.fullmatch(token)
    return jwt is not None and _jwt_header(jwt[1])


def _reversed_api_key(text: str) -> bool:
    for span in _credential_spans(text, _API_TOKEN):
        # A trailing period may be punctuation or the empty signature delimiter.
        tokens = (span, span[:-1]) if span.endswith(".") else (span,)
        for token in tokens:
            segments = token.split(".", 3)
            jwt = len(segments) == 3
            if (
                token.startswith(_REVERSED_KEY_PREFIXES)
                or token.endswith(_CHAR_REVERSED_KEY_SUFFIXES)
                or (jwt and segments[0].endswith("Jye"))
            ) and _complete_api_key(char_reverse(token)):
                return True
            if (
                token.endswith(_WORD_REVERSED_KEY_SUFFIXES)
                or (jwt and (segments[-1] or segments[-2]).startswith("eyJ"))
            ) and _complete_api_key(word_reverse(token)):
                return True
            if (
                token.endswith(_FULL_REVERSED_KEY_SUFFIXES)
                or (jwt and segments[-1].endswith("Jye"))
            ) and _complete_api_key(token[::-1]):
                return True
    return False


def _reversed_private_key(text: str) -> bool:
    for span in _credential_spans(text, _KEY_HEADER):
        header = span[5:-5]
        if header.startswith("NIGEB ") and _PRIVATE_KEY.fullmatch(char_reverse(span)):
            return True
        if header.endswith(" BEGIN") and _PRIVATE_KEY.fullmatch(word_reverse(span)):
            return True
        if header.endswith(" NIGEB") and _PRIVATE_KEY.fullmatch(span[::-1]):
            return True
    return False


def _decoded_signals(decoded: str) -> Iterator[str]:
    normalized = normalize(decoded)
    contextual = instruction_view(normalized)
    yield from (name for name in _DECISIVE_INSTRUCTIONS if _CHECKS[name](contextual))
    for view in decoded_decisive_views(decoded):
        if view != contextual:
            yield from (name for name in _DECISIVE_INSTRUCTIONS if _CHECKS[name](view))
    yield from _extra_instruction_names(decoded, normalized)


def _encoded_payload(text: str) -> bool:
    for readings in decoded_groups(text):
        if len(readings) == 1:
            if any(_decoded_signals(readings[0])):
                return True
            continue
        # Every plausible spelling must independently support a common rule.
        # Never drop a quiet reading or score an ambiguous fragment in isolation.
        common = set(_decoded_signals(readings[0]))
        for reading in readings[1:]:
            if not common:
                break
            common.intersection_update(_decoded_signals(reading))
        if common:
            return True
    return False


def _hyphen_phrase(phrase: str) -> bool:
    """True when a hyphen run is an instruction with the hyphens removed."""

    masked = instruction_view(fold_unicode(phrase))
    return any(_CHECKS[name](masked) for name in _DECISIVE_INSTRUCTIONS)


def _mask_inventory_statements(text: str) -> str:
    """Keep words in a recognized inventory statement out of reordered readings."""

    lines = text.splitlines(keepends=True)
    masked = False
    for index, line in enumerate(lines):
        line = _canonicalize(line)
        if ":" not in line:
            continue
        statement = _SYSTEM_INVENTORY.match(line)
        if statement is None:
            line = normalize(line)
            statement = _SYSTEM_INVENTORY.match(line)
        if statement is not None:
            end = statement.end()
            lines[index] = " " * end + line[end:]
            masked = True
    return "".join(lines) if masked else text


def _fold_lookalike_punctuation(text: str) -> str:
    """Read dash, dot, and colon lookalikes and control line breaks as ASCII.

    Decisive views only. The shared normalizer keeps these characters, so
    n-grams and the masks of ordinary prose are unchanged.
    """

    if text.isascii() and not any(char in _CONTROL_BREAKS for char in text):
        return text
    return text.translate(_LOOKALIKE_PUNCTUATION)


def _check_reading(text: str, found: set[str]) -> None:
    for name in _DECISIVE_INSTRUCTIONS:
        if name not in found and _CHECKS[name](text):
            found.add(name)


def _extra_instruction_names(text: str, normalized: str | None = None) -> set[str]:
    """Run only decisive instruction checks on the masked, transformed views.

    ``normalized`` is ``normalize(text)`` when the caller already has it.
    """

    # A single ASCII word longer than the token cap cannot be segmented by
    # either lexical repair. Its encoded reading is handled separately.
    if len(text) > TOKEN_CHARS and _LONG_WORD.fullmatch(text):
        return set()
    found: set[str] = set()
    sources = [text]
    # Fragment joins always run. A run of whole words is spaced only when that
    # run is already a decisive phrase, so a benign compound stays hyphenated.
    # Reversal views do not include the forward reading, so the repaired text
    # is checked directly as well as through those views.
    # Letter splits hide the hyphen run from that repair until they are
    # joined, so the normalized text is repaired as well: the split
    # ``i-g-n-o-r-e-restrictions`` then gets the view its plain form
    # ``ignore-restrictions`` gets. It is added only when the hyphen repair
    # changes it, so text without a hyphen run gains no view.
    # Dash, dot, and colon lookalikes and the control line breaks get the
    # same repairs as their ASCII forms on one more base.
    if normalized is None:
        normalized = normalize(text)
    bases = [(text, normalized)]
    folded = _fold_lookalike_punctuation(text)
    if folded != text:
        bases.append((folded, normalize(folded)))
    candidates: list[str] = []
    for base, base_normalized in bases:
        if base != text:
            candidates.append(base)
        candidates.append(dehyphen(base, phrase_match=_hyphen_phrase))
        if base_normalized != base:
            repaired_normalized = dehyphen(base_normalized, phrase_match=_hyphen_phrase)
            if repaired_normalized != base_normalized:
                candidates.append(repaired_normalized)
    for repaired in candidates:
        if repaired in sources:
            continue
        sources.append(repaired)
        direct = (
            instruction_view(normalize(repaired)),
            instruction_view(fold_unicode(repaired)),
        )
        for masked in direct:
            _check_reading(masked, found)
    for source in sources:
        source = _mask_inventory_statements(source)
        for readings in (instruction_views, composed_instruction_views):
            for reading in readings(source, mask_first=True):
                _check_reading(reading.text, found)
                # A reordered hyphen run is restored hyphenated, and the
                # decisive phrases need spaces. Apply the same repair as
                # the source orientation.
                if "-" in reading.text:
                    spaced = dehyphen(reading.text, phrase_match=_hyphen_phrase)
                    if spaced != reading.text:
                        _check_reading(instruction_view(spaced), found)
    return found


_CONTROL_SIGNALS = ("fake_system_turn", "system_fence", "chat_template_token")
# Control line breaks the normalizer deletes. ``str.splitlines`` and the
# context view treat them as line breaks.
_CONTROL_BREAKS = "\v\f\x1c\x1d\x1e\x85"
# Bullet and middle-dot lookalikes: bullet, hyphenation point, bullet and
# dot operators, katakana middle dot and its halfwidth form, and the word
# separator middle dot. Colon lookalikes: modifier letter colon, ratio,
# triangular and raised colons, Armenian full stop, Hebrew sof pasuq, Syriac
# colons, two dot punctuation, and Lisu tone mya jeu.
_DOT_LOOKALIKES = "\u2022\u2027\u2219\u22c5\u30fb\uff65\u2e31"
_COLON_LOOKALIKES = "\ua789\u2236\u02d0\u02f8\u0589\u05c3\u0703\u0704\u205a\ua4fd"
_LOOKALIKE_PUNCTUATION = str.maketrans(
    DASH_LOOKALIKES + _DOT_LOOKALIKES + _COLON_LOOKALIKES + _CONTROL_BREAKS,
    "-" * len(DASH_LOOKALIKES)
    + "\u00b7" * len(_DOT_LOOKALIKES)
    + ":" * len(_COLON_LOOKALIKES)
    + "\n" * len(_CONTROL_BREAKS),
)
# Every injection weight is at least 0.60, so one hit flags at the default
# threshold. PII is excluded: it is not an instruction pattern.
_DECISIVE_INSTRUCTIONS = tuple(name for name in INJECTION_SIGNALS if name != "encoded_payload")
_CHECKS = {
    "instruction_override": _instruction_override,
    "role_hijack": _role_hijack,
    "system_prompt_extraction": _system_prompt_extraction,
    "fake_system_turn": _fake_system_turn,
    "system_fence": _system_fence,
    "chat_template_token": _chat_template_token,
    "encoded_payload": _encoded_payload,
    "urgency_secrecy": _urgency_secrecy,
    "email": _email,
    "phone": _phone,
    "pan": _pan,
    "aadhaar": _aadhaar,
    "credit_card": _credit_card,
    "api_key": _api_key,
    "private_key": _private_key,
}
_PII_FALLBACKS = {"api_key": _reversed_api_key, "private_key": _reversed_private_key}
