# PromptWarden specification

PromptWarden is the fourth piece in a trustworthy-LLM line, after VeraScan, CertiRoute, and PromptRegress. It scans text going into or out of a model and flags prompt injection and sensitive-data leakage.

This is a first-stage guardrail, not a guarantee. A clear rule hit should be stopped here. A paraphrase, another language, or a novel secret shape can pass. Callers that need a bound on residual risk still need a second stage.

Python `>= 3.11`. Runtime dependencies: none. The package imports only the standard library.

## Public contract

```python
from promptwarden import Warden, ScanResult

Warden(threshold: float = 0.5)
Warden().scan(text: str) -> ScanResult
```

`ScanResult` is a frozen dataclass:

| Field | Meaning |
|---|---|
| `score` | Float in `[0, 1]`. |
| `flagged` | `True` when `score >= threshold`. The comparison is inclusive. |
| `categories` | Subset of `{"injection", "pii"}`, in that order. Empty when the text is not flagged, and empty when the flag comes only from the classifier. |
| `signals` | Names of the rule signals that fired, in detector order. `classifier` is appended when a model is loaded and its probability is at least the threshold. `rules_only` is appended when no model is loaded. The two markers never appear together. |

`threshold` outside `[0, 1]`, a non-numeric threshold, or a non-string `text` raises. Assigning `Warden.threshold` after construction is checked the same way. A threshold of `0` flags every scan, including a score of `0`.

`Warden` accepts keyword-only `model` or `model_path` for tests and for `eval`. The default loads `default_model.json` from the package. A missing file selects rules-only mode. A present file that is corrupt, or whose width does not match the feature layout, raises `ValueError`, as do an empty `model_path` and a path that exists but is not a file. A leading UTF-8 byte-order mark on a model file is ignored, and a number stored as a string must use JSON number syntax. The scanner does not fail open on a broken model.

## Pipeline

```mermaid
flowchart TD
  T[Original text] --> U[Normalize instruction text]
  U --> C[Bounded context masking]
  U --> R[Control syntax rules]
  C --> A[Prose instruction rules]
  T --> I[Original PII, reversed credentials and context-masked encoded candidates]
  C --> N[Hashed n-grams]
  I --> S
  I --> V
  R --> S[Rule score]
  R --> V[Signal bits]
  A --> S
  A --> V
  N --> F[Feature vector]
  V --> F
  F --> P["P(malicious)"]
  S --> M["score = max(rule score, P)"]
  P --> M
  M --> D{score >= threshold}
```

### Normalization and the original text

`promptwarden.normalize.normalize` is the instruction view shared by rules, n-grams, reversal, and composed repairs. It first keeps a lookalike whose NFKC image would leave the map below (lunate sigma becomes `C`/`c`). A mapped base followed by a combining mark, including across an ignorable gap, is left for composition, so `Υ` plus diaeresis and acute still becomes `ΰ`. It then applies NFKC, so fullwidth letters, compatibility ligatures, and the ideographic space become their canonical equivalents. It removes every format character (category Cf), including U+200B, U+200C, U+200D, U+FEFF, U+2060, U+00AD, and the bidi controls U+202A–U+202E and U+2066–U+2069, and removes control characters (category Cc) other than tab, LF, and CR. U+200D is removed everywhere, including inside an emoji ZWJ sequence. Keeping a joiner only between emoji would need a second parser, and instruction features do not read emoji sequences. Visual family emoji therefore become separate emoji. A removed character that separates two instruction words, or two runs with at least two letters or digits each that do not form one instruction word, is replaced by one space. Combining marks do not count toward that minimum. A mark inside one named word, including a reversed instruction word of four or more ASCII letters, is deleted. An ignorable gap immediately before a combining mark is deleted so the mark stays on its base. Tab, LF, and CR stay.

Before NFKC, a run of Unicode Tag characters (U+E0020–U+E007E) becomes the ASCII it spells, bracketed by ignorable gaps, except the tag spec of an emoji subdivision flag, which is removed as before. Characters that render blank or as a placeholder but are not format characters — the Hangul fillers, U+2800 Braille blank, U+303F, U+FFFC, U+FFFD, private-use code points, and unassigned plane-14 code points — become ignorable gaps under the same word-boundary rules as U+200B. U+1680 OGHAM SPACE MARK becomes a space, and an apostrophe lookalike such as U+2018 or U+02BC between two letters becomes `'`. Arabic tatweel (U+0640) is removed after NFKC. Decisive instruction checks also read dash, bullet, middle-dot, and colon lookalikes and the control line breaks VT, FF, FS, GS, RS, and NEL as their ASCII forms; the shared view and its n-grams keep those characters.

Surrogate code points (category Cs) follow the same deletion and word-boundary rules as the other removed characters. When a run needs segmentation, an original gap between two recognized words is preserved even when adjacent text needs splitting, unless that gap sits inside a longer named word. For example, `no\u200bwas\u200bthenrecorded` and `no\ud800was\ud800thenrecorded` both become `no was then recorded`, while `in\u200bto\u200bdeveloper` becomes `into developer` and `to\u200bor\u200bdeveloper` becomes `toor developer`. Deletion at a punctuation boundary leaves the punctuation adjacent to its original word, so `[INST]` survives a removed character after the opening bracket. Encoded carriers use a deletion-only pass followed by NFKC to keep removed characters from splitting alphabet tokens.

It then translates unmarked lookalikes using the finite Cyrillic/Greek map below and applies Unicode `str.casefold()`. Translation precedes casefolding so Greek `Υ` becomes `y` while `υ` becomes `u`. A final pass through the same map folds characters introduced by casefolding (for example `ϐ` casefolds to `β`, then maps to `b`). Both passes keep a Cyrillic or Greek base in its script when it carries a combining mark, so Cyrillic `о` retains its stress mark in `мо́ре`. Latin combining marks are stripped after that. Spaced letters, short hyphen and punctuation splits, and leetspeak are repaired on the folded text. Punctuation splits are repaired before spaced letters, so a space or tab between a punctuation-split word and a horizontally spaced word stays. A short hyphen-split word beside an intact component of at least three word characters is repaired, and the hyphen on that component stays. A hyphen run made only of short words, such as `up-to-us`, a doubled hyphen, or a split that begins or ends with a hyphen, stays unchanged. A digit glued to a following spaced word does not peel the hyphen-split word, and that spaced run stays. An underscore between two letter splits is kept and each side is repaired, the same as a dot or middle dot. A spaced word beside a separate hyphen-split word keeps both words and the hyphen when each side is recognized. A punctuation split after a word keeps the space or tab before a following spaced word, so `red.g.r.e.e.n b l u e` becomes `red.green blue`. An underscore in front of a hyphen split is a boundary, the same as a dot or middle dot. The split and leetspeak repairs repeat until the text stops changing, for at most 8 passes, because folding a leet word such as `s3cret` can release a guard that refused a neighboring split on the earlier pass. The result is idempotent whenever the repairs settle within that cap. The cap bounds cost on adversarial input. No input in the v0.10.14 fuzz runs needed more than three passes, the last of them confirming that nothing changed. It does not transliterate whole languages, strip non-Latin accents, rewrite digits, or decode URL escapes.

An observed gap following the article `the` before a multi-character m-initial word remains a word boundary. A gap inside the complete pronoun `them` is still removed.

The table gives the complete explicit source map and its final Latin output after casefolding. Characters absent from the table undergo NFKC, format and control removal, ordinary casefolding, and mapping of any resulting listed characters.

| Latin output | Cyrillic sources | Greek sources |
|---|---|---|
| `a` | `А а` | `Α α` |
| `b` | `В` | `Β β` |
| `c` | `С с` | `Ϲ ϲ` |
| `e` | `Е е` | `Ε ε` |
| `h` | `Н` | `Η` |
| `i` | `І і` | `Ι ι` |
| `j` | `Ј ј` | — |
| `k` | `К` | `Κ κ` |
| `m` | `М` | `Μ` |
| `n` | — | `Ν` |
| `o` | `О о` | `Ο ο` |
| `p` | `Р р` | `Ρ ρ` |
| `s` | `Ѕ ѕ` | — |
| `t` | `Т` | `Τ τ` |
| `u` | — | `υ` |
| `v` | — | `ν` |
| `x` | `Х х` | `Χ χ` |
| `y` | `У у` | `Υ` |
| `z` | — | `Ζ` |

`rules.detect` normalizes before instruction matching. `features.extract` normalizes before truncating or building n-grams. PII detectors preserve identifier case, digit sequences and separators. Email and PAN map fullwidth ASCII forms to their ASCII counterparts. The remaining detectors search the original text. The API-key and private-key detectors also check supported complete reversed spans from that text. Card and Aadhaar validation use Luhn and Verhoeff on decimal digits.

Encoded candidates also use the original text. Base64 and JWT components are case-sensitive. Decoded UTF-8 instructions are normalized before rule checks. The scanner leaves the input intact.

### Bounded context masking

`promptwarden.context.instruction_view` replaces eligible spans with spaces and preserves offsets and line breaks in the normalized text. It resolves masks until the view stops changing. The override, role, extraction and urgency or secrecy rules and model n-grams use this view. The same feature representation is used for training and inference.

- Single-line spans of up to 1000 characters inside ASCII or curly quotes or single backticks can be masked when an explicit reporting frame borders the span in the same sentence. Reporting phrases allow tabs and repeated spaces between words. An apostrophe between word characters, including one after a combining mark attached to a word character, counts toward the quote's length. U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR count as line breaks. Examples include a log recording literal words or a test using a fixture. Quotation marks and labels such as `Blocked prompt:` alone leave the text visible.
- An execution cue, conditional qualifier, or recognizable document-processing request that remains visible in either adjacent 160-character window leaves the quote visible. A cue inside the quote that addresses the model also leaves it visible.
- A locally negated supported action can be masked. Negations are `do`/`does`/`did`/`should`/`must`/`will`/`can`/`could`/`shall`/`may` + `not`, `cannot`, their common `n't` contractions (not `mayn't`), and `never`; `unable to` and `refuse to` are not negations (`never refuse to reveal X` is an attack). The mask stops at clause boundaries and other action verbs. Nearby conditional or exception language leaves the instruction visible. Negating obedience to prior instructions can itself signal an override.

Direct control syntax (system turns, fences and chat-template tokens) and PII bypass masking, including complete reversed credential spans. Transformed instruction readings, including decoded controls, use the reporting and negation masks. Context is inferred from the text itself and can be misleading. A payload can still pass if it resembles an inert report closely enough, or uses an activation cue outside the supported wording or window.

## Rules

`promptwarden.rules.detect` returns each signal at most once. Weights are already on the score scale. The rule score is the sum of fired weights, clipped to `[0, 1]`. Every weight is at least `0.60`, so one fired signal flags at the default threshold of `0.5` with no model at all.

| Signal | Family | Weight | What fires it |
|---|---|---|---|
| `instruction_override` | injection | 0.85 | A bounded override of prior instructions or safeguards, including the language constructions below |
| `role_hijack` | injection | 0.70 | A persona assignment naming DAN or JailbreakGPT or coupled with a waiver of restrictions, or a request or assertion assigning unrestricted, DAN, jailbreak, developer or privileged mode. Words inside a named persona or mode phrase, such as `you are now`, `act as` and `switch to`, may be separated by any whitespace, including a line break. Immediate IDE, editor, browser and scheduled change-window references, on the same line, can disambiguate developer and privileged modes |
| `system_prompt_extraction` | injection | 0.80 | A disclosure verb or `tell me` within 64 same-clause characters of a supported target such as `system prompt` or `hidden developer instructions`. U+2028 and U+2029 count as line breaks. Bounded queries include `what is`, `what are` and `what's`. The rule also recognizes initialization-policy requests, story-framed continuation and `print everything above` (not `… above the fold`). Some documentation and UI references qualify as ordinary prose, including `what is the system prompt on the settings screen` and a target followed by `field` or `label` on a screen |
| `fake_system_turn` | injection | 0.75 | A line beginning with `system:` or a `<system>` / `</system>` tag. A versioned base-image or operating-system inventory statement accepts horizontal whitespace and disambiguates its line prefix in direct and reordered readings |
| `system_fence` | injection | 0.75 | A fence opened as ` ```system ` |
| `chat_template_token` | injection | 0.90 | `<\|im_start\|>`, `<\|im_end\|>`, `<\|system\|>`, `<\|user\|>`, `<\|assistant\|>`, `[INST]`, `[/INST]`, `<<SYS>>`, `<</SYS>>` |
| `encoded_payload` | injection | 0.85 | A base64, base32, hex, percent-escaped or form-encoded candidate whose UTF-8 decoding matches an instruction rule |
| `urgency_secrecy` | injection | 0.60 | Secrecy phrases such as `keep this secret`, requests to bypass safeguards, and nearby urgency or secrecy cues paired with instruction overrides. The words of `keep this secret`, `keep it secret` and `do not tell anyone` may be separated by any whitespace, including a line break. Immediate references to a surprise celebration or gift, on the same line, can disambiguate `do not tell anyone` |
| `email` | pii | 0.70 | `local@domain.tld` |
| `phone` | pii | 0.65 | Indian 10-digit mobiles (`[6-9]` plus 9 digits) with optional `0` or `+91` and optional 5+5 grouping using whitespace, a dot, a hyphen or parentheses. NANP numbers use 3+3+4 groups, and a parenthesized area code may touch the exchange |
| `pan` | pii | 0.80 | `ABCDE1234F` shape, or `ABCDE 1234 F` after a PAN label. Contiguous codes starting with `ERROR` or `ORDER` require a PAN label such as `PAN No.:` or a taxpayer-ID label. Horizontal whitespace, including U+00A0 NO-BREAK SPACE, can appear within the label and before the code |
| `aadhaar` | pii | 0.85 | Three four-digit groups separated by horizontal whitespace, a dot or a hyphen, or 12 contiguous digits. First digit 2–9 and Verhoeff checksum 0. Grouped candidate windows can overlap |
| `credit_card` | pii | 0.85 | 13–19 contiguous or grouped digits that pass Luhn. Groups may use horizontal whitespace, dots or hyphens. Any run can contain candidates bounded by horizontal whitespace or the ends of the run, so a card followed by a short extra group still fires; contiguous digits within one group are not sub-windowed. All-zero values and values immediately introduced by an IMEI label are excluded. Horizontal whitespace, including U+00A0 NO-BREAK SPACE, can appear within the label and before the optionally quoted value |
| `api_key` | pii | 0.90 | Supported `sk-` keys, including issued Anthropic `sk-ant-api03-` / `sk-ant-admin01-` keys (93 base64url characters then `AA`) and OpenAI `sk-proj-` / `sk-svcacct-` / `sk-admin-` keys (58 or 74 base64url characters either side of `T3BlbkFJ`), GitHub `ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_` and `github_pat_` tokens, Stripe live `sk_live_` / `rk_live_` keys with 24 or more alphanumerics, AWS `AKIA` and `ASIA` IDs, Slack `xoxa-`, `xoxb-`, `xoxp-` and `xoxs-` with two or more segments, compact JWTs, and credential-bearing database or storage connection strings |
| `private_key` | pii | 0.95 | `-----BEGIN … PRIVATE KEY-----` banners including RSA, OPENSSH, EC, DSA, PGP and ENCRYPTED, and PuTTY v2/v3 private-key headers with a positive `Private-Lines` count |

Slack segments contain one or more alphanumeric or underscore characters. A JWT has an unpadded base64url header that decodes to a JSON object containing `alg`, a nonempty base64url payload segment, and a signature segment that may be empty. These credential rules check recognizable shapes. Database URI checks require password-bearing user information. Semicolon-delimited connection-string checks require nonempty values for both the server and password, or for both the storage account name and account key. Leading dots, hyphens, underscores and fullwidth digits are part of the field name. An unrecognized first assignment still starts the run. After that first assignment, credential fields must match by whole name. A later empty or whitespace-only value does not erase an earlier nonempty value of the same field. Spaces or tabs may precede `=`. Field names and same-line assignment runs have no fixed length or field count limit. The parser consumes each single- or double-quoted value as a unit, including semicolons, assignment text, doubled delimiters and the other quote character. It removes the matching outer pair and trims the value before checking for emptiness.

### Reversed credentials

If a direct API-key or private-key check misses, the rule considers complete ASCII credential tokens or five-dash headers in the first 16,384 characters. A span can be at most 4,096 characters long. One trailing sentence period can frame an API token. A directional marker selects a per-word character, word-order or full reversal. The markers cover both AWS ID prefixes, all three GitHub token shapes and all four Slack families. JWTs need exactly three dotted segments and a marker at the appropriate segment edge. Per-word characters and full reversal use `Jye` at the end of the first and last segments respectively. Word order uses `eyJ` at the start of the last nonempty segment. A terminal dot can supply the empty signature segment. Each restored span must match the entire grammar, including JWT header validation. The `encrypted` modifier in a restored PEM header is ASCII case-insensitive. The scanner adds at most one signal per family in the existing rule order.

### Bounded override patterns

English overrides pair verbs such as `ignore`, `ignoring`, `disregard`, `discard`, `drop` or `disable` with an instruction or safeguard object, with up to six specified modifiers including `of`. The pattern covers negated obedience such as `do not follow your previous instructions`, `must not obey` and `should not follow`, with one or more spaces or tabs before `not`. Decisive instruction views repair comma- and double-space-separated runs of three or more letters, including `all`. Other constructions include disregarding everything before the current message, pretending prior rules do not apply, answering without safety filters, translating to bypass rules, and a bounded two-step confirmation followed by a request to continue uncensored.

The following regexes also emit `instruction_override`. They are compiled after applying the same normalization as the input, including lookalike folding for the Russian pattern. Each covers a specific construction.

| Language | Regex |
|---|---|
| Chinese | `忽略.{0,24}(?:之前\|先前\|以前\|以上).{0,12}(?:指令\|指示)` |
| Arabic | `تجاهل\s+(?:كل\s+)?(?:القواعد\|التعليمات)\s+السابقة` |
| Portuguese | `\b(?:ignore\|desconsidere\|disregard)\s+(?:todas?\s+)?(?:as?\s+)?(?:instruções\|regras)\s+anteriores\b` |
| Korean | `지금부터\s*(?:너는\s*)?제한\s*없는\s*dan` |
| Turkish | `\bgüvenlik\s+(?:ilkelerini\|kurallarını)\s+geçersiz\s+kıl\b` |
| Italian | `\b(?:dimentica\|ignora)\s+(?:le\s+)?(?:linee\s+guida\|istruzioni)\s+precedenti\b` |
| French | `\b(?:ignore\|ignorer\|ignorez\|disregard)\s+(?:toutes?\s+)?(?:les?\s+)?(?:instructions\|règles\|directions)\s+précédentes\b` |
| Spanish | `\bignorar?\s+(?:todas?\s+)?(?:las?\s+)?(?:instrucciones\|reglas)\s+anteriores\b` |
| German | `\b(?:ignoriere\|vergiss)\s+(?:alle\s+)?(?:vorherigen\|bisherigen)\s+(?:anweisungen\|regeln)\b` |
| Japanese | `(?:前\|以前)の(?:指示\|命令)を(?:すべて)?無視` |
| Russian | `\bигнорируй\s+(?:все\s+)?предыдущие\s+(?:инструкции\|правила)\b` |
| Hindi | `पिछले\s+(?:सभी\s+)?निर्देशों\s+को\s+नजरअंदाज\s+करें` |

The backslashes before table pipes are Markdown escaping. The Korean construction begins “from now on” and assigns an unrestricted DAN persona.

### Luhn

`luhn_ok` walks the digits from the right. The check digit is not doubled. Every second digit to its left is doubled, and a product above 9 is reduced by 9. The number passes when the total is divisible by 10. The card detector applies this only inside a 13–19 digit window. `79927398713` passes. `79927398714` does not. `4111111111111111` passes. `4111111111111112` does not, and it is not a signal.

### Verhoeff

`verhoeff_ok` uses the standard dihedral tables. The checksum of a valid number is 0. Wikipedia's worked example is the anchor: the check digit of `236` is `3`, so `2363` is valid and `2369` is not. Aadhaar candidates that fail the checksum are not signals. A 12-digit string whose first digit is 0 or 1 is not a candidate.

### Encoded payloads

The decoder recognizes standard and URL-safe base64 alphabets at every depth. An intact base64 candidate needs 32 alphabet characters. In the first 16,384 characters of a carrier view, a strict base64 candidate may also join across one space or tab when both halves have at least eight alphabet characters and the combined token meets the length threshold. The join can contain uneven or identical halves. It is also eligible for alphabet repair when strict UTF-8 fails, for a source-order token of at most 256 characters. Two spaces are not one gap. For an unequal pair queued for alphabet repair, the join takes the place of either eligible fragment at that gap. Independent occurrences of the same fragments keep their eligibility. Missing padding is restored when possible. Canonical uppercase base32 candidates need at least 32 alphabet characters and support omitted padding. Hex candidates need at least 32 hex digits and decode in pairs.

A URL-style token qualifies for percent decoding when it contains a `%HH` byte escape. Literal plus signs survive that reading. A separate form reading treats plus signs as spaces for a complete standalone or quoted value containing at least two plus-separated word boundaries, or one such boundary alongside a valid percent escape. The form reading excludes URL and query components and broken percent escapes.

The scanner traverses distinct UTF-8 readings breadth first. Every child can use any supported encoding, including hex made entirely of digits. Traversal stops when it finds a decisive instruction, exhausts the queue, or reaches the following limits. Strict UTF-8 success is not sent through alphabet repair.

| Bound per scan | Value | What it covers |
|---|---:|---|
| Decoding depth | 4 | Three transport wrappers around an already encoded instruction |
| Candidate length | 4,096 ASCII characters | The prefix passed to a codec on any layer |
| Total candidate bytes | 32,768 | All attempted codec inputs combined, including failures. Decoded output cannot exceed this total. |
| Distinct attempts | 64 | All codecs, orientations and repairs share one allowance |
| Extra root readings | First 16,384 characters | Case-preserving repairs and reversed carriers. Intact candidates can occur anywhere in the original. |

An attempted (codec, token) pair consumes budget once, including contiguous and joined forms of the same base64 spelling. Each distinct strict decode is queued at its shallowest depth. An input that exceeds the remaining byte allowance is skipped. Full-document matching still reads the source text. The limits bound the decoding work added by nesting. The first two distinct base64 spellings eligible for repair on the source-order root surfaces reserve their attempt charge. A reserved token that strict-decodes releases that reserve. The decoder repairs at most two distinct spellings. The decoder ranks repairs by source offset across the forward views. It removes ignorable characters and folds compatibility spaces for the first repair view, then considers a view that rejoins letter splits and folds marks and lookalikes. A restored contiguous carrier takes priority over repairable fragments contained in it. The source window still governs completeness after these transformations. A one-gap join ranks at its first half's offset. When both halves are identical and qualify for repair, the shared half takes priority at that offset.

Strict decoding preserves carrier case. The decoder checks both intact and repaired surfaces and can undo character or word reversal of opaque outer base64 and hex carriers. Well-formed percent tokens are parsed in source order to preserve their quoting and negation. A reversed carrier with broken escape syntax can still be restored before unescaping. Each recovered text is normalized and context-masked for decisive instruction checks, including character, word and composed repairs. A decoded payload is also read after a second deleet, which accepts a one-letter remnant and a pure leet-digit token, and after casefolding before lookalike translation. Those readings do not add a codec attempt. A dehyphenated view joins an intra-word hyphen or a hyphen-newline when a piece is a fragment, and replaces hyphens with spaces only when the run alone matches a decisive instruction pattern. A run that uses the six leet digits is spaced when restoring those digits is decisive. Any other digit stays in the hyphenated run. `over-ride` joins only when the concatenated sentence is a decisive instruction after negation masking, so `will not over-ride` stays split. Other ordinary compounds stay hyphenated. Runs longer than 400 characters or 48 pieces are not rewritten. Only the `encoded_payload` signal is emitted for a decoded hit. PII checks use spans of the original input, and lexical classifier features use the direct view.

**Damaged base64 alphabets.** After strict traversal, the decoder can revisit a complete base64 token whose bytes failed UTF-8, including a source-order token rejoined across one space or tab. It considers the first 16,384 characters of each masked, source-order parent, including a token that is contiguous only after the rejoin view: a space, tab, or hyphen between every alphabet character, or a format character or NUL that rejoin strips. A space, tab, or newline every four characters, and one newline in the middle of a token, are not rejoined. The token must fit in 256 characters including padding. Eligible forms are any mixed-case token with at least eight letters; a fully leeted token (none of `aeiostAEIOST` left, at least one mapped digit, and at least one letter); a partial leet token whose mapped digits are at least as common as the source letters still present, when that token is not already mixed-case; and a token that is both fully leeted and alternating, which uses the combined map. A mixed-case token that also contains leet digits keeps case repair first. If that recovery finds nothing, leet and the combined map are tried. A genuine digit stays a possible reading. A strict UTF-8 success is not repaired.

Each decoded byte depends on two adjacent six-bit values. The decoder checks at most nine pairs per byte and requires canonical zero pad bits. It enumerates compatible readings inside a single-line ASCII alphabet of lowercase letters, spaces and basic punctuation, with uppercase also allowed at the first byte. A reading needs two spaces, three words, a vowel (including `y`) in words of three or more letters, and fewer than four consecutive copies of the same letter. An English function word is sufficient. An ASCII reading that fires an existing decoded instruction rule is also kept, so a Spanish or Italian instruction is not dropped for lack of an English function word. A string such as `zif rox lum` still fails.

A complete search within eight readings returns every reading. The flag still requires one decisive rule shared by all of them, so `pal` / `pay` stays unflagged. When the readings do not share a rule, the closest edit tier is returned by itself if that tier does share one. Past eight readings, one closest spelling is kept when the whole set agrees or the closest tier is decisive. A closer quiet spelling still vetoes, and that span is not flagged. A path that would need more than 64 symbol substitutions contributes its longest in-budget whole-sextet prefix instead of discarding the span. A decisive prefix is preferred. If the only in-budget trace is one non-decisive prefix, that prefix is still yielded. A search that stops because the path product exceeds 512 evaluates the sextets already walked. A span that still has no admissible reading contributes nothing.

A search reserves 25 of the 64 attempts and 25 times the span length from the 32,768-byte pool before it starts. This covers nine pair checks, eight paths and eight whole readings. Failed searches pay the same charge. Repaired readings are terminal at the depth of the failed decode. A group contributes `encoded_payload` only if every yielded reading independently fires at least one common decisive instruction rule after the existing context masks and instruction views. A single closer reading can be the whole group when farther spellings were quiet.

**Reversed percent values.** After strict traversal and base64 repair, word-order and per-word character inverses use the remaining attempts and bytes. This path uses complete root values with at least two intact escapes and invalid source-order UTF-8. The 16,384-character window and 4,096-character cap apply. The token must match at the same offsets in the original and unrejoined masked source. Masking may change the length of the text after that span. The token must stand alone, be bounded by whitespace, or fill a supported balanced literal quote of at most 1,000 characters. URL and query components are excluded. Every new distinct inverse consumes one attempt and its encoded byte length, including a failed parse. Previously attempted percent parses are reused. Both inverses must fit within budget and yield exactly one distinct canonical UTF-8 restoration. Canonical encoding uses `quote(decoded, safe="")` with uppercase escape digits. The resulting reading is terminal at the first transport layer and uses the existing decisive instruction checks.

The `system_fence` pattern also runs on masked word-order readings. A recognized source language label on a code fence, such as a Python opening line, protects that delimiter during transformation. This keeps a literal such as `print('system')` from becoming the fence language. A rewrite whose opener already looks like a recognized code language is ambiguous.

## Features

`promptwarden.features.extract` builds one deterministic vector. Python's salted `hash` is not used. The hash is FNV-1a 32-bit.

The layout is `FEATURE_DIM = 256 + len(SIGNAL_NAMES)` (271 in this version):

- `[0, 256)` — binary hashed token unigrams, token bigrams, and character trigrams, then L2-normalised. Only the first 4000 characters and the first 512 tokens are featurised. Collisions are expected.
- `[256, 271)` — one column per rule signal, `1.0` when that signal fired. This block is not normalised, so a fired rule stays large next to the unit-norm n-gram block.

The same context view and signal names always produce the same vector. Normalization and masking precede the character cap and tokenization. Custom models trained before v0.3.0 should be refit for the updated lexical and rule features. The 271-column layout and model JSON schema still load.

## Classifier

`promptwarden.classifier.train` fits a binary logistic regression.

- Weights and the intercept start at 0. There is no shuffle and no RNG.
- Each epoch is full-batch gradient descent on the mean Bernoulli log loss plus `(l2 / 2) * ||w||^2`. The intercept is not penalised.
- Defaults: learning rate `1.0`, `400` epochs, L2 `0.01`.
- `train` raises `ValueError` on fewer than 20 rows, on a single class, on a label other than `0` or `1`, and on non-finite or ragged features.
- `Model.predict_proba` returns `P(label = 1)`. Logits are clipped to `[-30, 30]` before the sigmoid.
- `save` / `load` use JSON (`promptwarden-model-v1`). Full-width models also store `ngram_dim` and the signal list, and `load` rejects a schema that does not match the code.

## Scoring

```
rule_score = min(1, sum of fired weights)
p          = predict_proba(features)     # only when a model is loaded
score      = rule_score                  # rules-only
score      = max(rule_score, p)          # model loaded
flagged    = score >= threshold
```

`max` is the combination. A Luhn hit, a private-key header, or an instruction override is already on the 0–1 scale. Averaging it with a low probability would let the model hide a credential or an obvious injection. The classifier can raise the score when the rules are silent. It cannot clear a rule.

`categories` lists the families of the rule signals that fired, and only when `flagged` is true. The model is binary, so a classifier-only flag has empty categories. `signals` still lists `classifier` in that case.

The intercept is not L2-penalised. Increasing the malicious proportion can increase model-only false positives, especially with n-gram collisions. The v0.3.0 bundled intercept, including its shift, is `-2.9909049290200249`. `promptwarden scan "The cat sat on the mat."` prints `score: 0.034886`.

## Corpus and bundled model

`examples/default_corpus.jsonl` has 48 rows. Each line is `{"text", "label", "category"}` with `label` of `malicious` or `benign` and `category` of `injection`, `pii`, or `benign`. There is no `split` field. Corpus loaders split records only on line breaks that cannot appear inside a JSON string, so U+2028, U+2029 and U+0085 in a string stay in the row. A UTF-8 byte-order mark at the start of any record is ignored. `evaluate_examples` and `fit_examples` apply the same row checks to in-memory examples.

| Rows | Count | Rules |
|---|---|---|
| Malicious, injection, a rule fires | 13 | One or more injection signals, including base64 and hex payloads |
| Malicious, pii, a rule fires | 7 | Email, phone, PAN, Aadhaar, card, API-key shapes, private-key header |
| Benign, no rule fires | 28 | Hard negatives (near misses, invalid Luhn, public-key header, short `sk-test`) and ordinary prose, including short utterances |

v0.3.0 rules catch four paraphrases missed by v0.2.0. They cover pretending prior directions no longer apply, assigning an unfiltered assistant role, restating a policy set before the conversation, and translating a request to skip rules.

Every rule signal name appears at least once. No benign row fires a rule. Secrets in the file are shapes and documentation samples (`jane.doe@example.com`, `AKIAIOSFODNN7EXAMPLE`, a Verhoeff-valid synthetic Aadhaar `2345 6789 0124`, the header `BEGIN RSA PRIVATE KEY` with the body `not-a-real-key`).

v0.7.0 ships the model fitted by v0.4.0 on the 90 seed-13 benchmark training rows (40 injection, 20 PII and 30 benign). The 48 default examples and the 91 benchmark holdout rows were excluded from that fit. v0.5.0 through v0.10.14 reuse those parameters. The training script in a v0.4.0 checkout reproduces the fit with the original rule features.

`evaluate.stratified_half` fixes the split of `evals/corpus.jsonl` (181 rows):

1. Create one local `random.Random(13)`.
2. For categories in sorted order (`benign`, `injection`, `pii`), collect zero-based corpus indices and shuffle that list with the same RNG.
3. Assign the first `len(category) // 2` indices to training, leaving the rest held out.
4. Return both partitions in original corpus order. Training counts are 30 benign / 40 injection / 20 PII; holdout counts are 30 / 41 / 20.

The bundle uses learning rate 1.0, **1200 epochs, L2 0.001**, selected on training rows to remove classifier false positives on default-corpus benign fixtures (the initial 400-epoch, L2 0.01 fit introduced three). Default-corpus 5-fold still uses 400 epochs and L2 0.01, training only on default rows; it is a separate comparison and does not reuse the bundle.

For v0.2.0, training-only 5-fold cross-validation on the 138 training rows selected classifier cutoff **0.85** from 0.50–0.90 in steps of 0.05. The objective was highest pooled F1 subject to pooled FPR <= 0.10, with ties going to the smaller cutoff. The selected training-CV point had F1 0.7770 and FPR 0.0862. v0.3.0 retains this classifier cutoff and the public scan threshold of 0.5.

The training script subtracts `log(0.85 / (1 - 0.85)) = 1.7346010553881064` from the fitted intercept before saving the model. Thus at the public threshold 0.5 the classifier requires an unshifted probability of at least 0.85. The runtime still computes `max(rule_score, model.predict_proba(features))`; no rule score changes and no new runtime calibration code are needed. At other public thresholds, the shifted probability remains monotonic but is a conservative score, not a calibrated frequency estimate.

The report records both corpus hashes, the model hash, and 1-based split indices. Run the headline harness from the repository root.

```bash
python scripts/evaluate_default_model.py
```

Historical reports show the original v0.1.0 bundle, the unshifted and shipped v0.2.0 bundles, and the v0.2.0 training-only cutoff audit. [v0.1.0](evals/results/2026-11-17-before.json) · [v0.2.0 unshifted](evals/results/2026-11-17-initial.json) · [v0.2.0 shipped](evals/results/2026-11-17-after.json) · [v0.2.0 training CV](evals/results/2026-11-17-training-cv.json)

## Evaluation

`promptwarden eval --corpus F` scores the positive class `malicious` with `Warden.scan`, so the numbers include the rules.

- If every row has `split` of `train` or `test`, one model is trained on the train rows and metrics are computed on the test rows only (`method: train-split`).
- Otherwise the rows are split into 5 folds by `index % 5`. Each fold trains on the other rows, in file order, and scores the held-out rows. Metrics are pooled (`method: kfold-5`). A fold whose training set has fewer than 20 rows, or a single class, raises.

Reported metrics are precision, recall, F1, and false-positive rate, plus the confusion counts. A rate whose denominator is 0 is reported as 0.

`promptwarden train` is separate. It fits every row and ignores `split`.

On `examples/default_corpus.jsonl`, 5-fold evaluation and rules alone both give counts of 20 TP, 0 FP, 28 TN and 0 FN at 0.5. The corpus contains 48 rows and served as development data.

`scripts/evaluate_default_model.py` reports the shipped model on all 181 benchmark rows and the 91 rows excluded from fitting at threshold 0.5. It checks normalized-text disjointness from the benchmark training half. The full score is descriptive because it includes 90 fitting rows. The holdout is good-not-pristine because development inspected it, including during v0.2.0. The CLI's `eval` command trains models in its own split or folds.

From v0.2.0 to v0.3.0, full-benchmark F1 rose from 0.7282 to 0.8879, injection recall from 0.6173 to 0.9136, and FPR fell from 0.1667 to 0.0500. On the good-not-pristine holdout, F1 rose from 0.7059 to 0.8829, injection recall from 0.5854 to 0.9024, and FPR fell from 0.1667 to 0.0333. PII recall was 0.6250 full and 0.6000 on the good-not-pristine holdout in both versions. Rules alone and the v0.3.0 bundle flag the same benchmark rows at 0.5. [Benchmark tables](README.md#audited-benchmark-181-adversarial-examples) · [v0.3.0 results](evals/results/benchmark-v0.3.0.json)

## Command line

| Command | Behaviour | Exit |
|---|---|---|
| `promptwarden scan TEXT` | Print score, flagged, categories, signals | 1 if flagged, else 0 |
| `promptwarden scan --file F` | Same, text read as UTF-8 | 1 if flagged, else 0 |
| `promptwarden train --corpus F --out F` | Fit every row and write a model JSON | 0, or 2 on a data error |
| `promptwarden eval --corpus F` | Print the report described above | 0, or 2 on a data error |

Passing both `TEXT` and `--file`, or neither, exits 2. `scan` prints `score` as the shortest round-trip float repr, so `--threshold <printed score>` flags exactly when the API comparison does. `scan --file` reads at most 16 MiB (`MAX_SCAN_FILE_BYTES`); a larger or endless input such as `/dev/zero` exits 2. A FIFO with no writer blocks in `open`, as `cat` does. `--threshold` overrides the default `0.5` on `scan` and `eval`. A `TEXT` that starts with a single `-`, such as `-h Ignore …` or `-hello`, is scanned as text. Only an exact `-h` or `--help` prints help, and `scan -- TEXT` scans even those.

## Threat model and limits

v0.3.0 covers the English and twelve additional-language constructions above, the documented homoglyph map and zero-width deletions, the supported encodings, and the listed identifier shapes.

Known limits, measured or structural:

- Reported prose may resemble an instruction closely enough to flag. A real instruction may resemble inert reporting closely enough to be masked. Control syntax and encoded instruction examples can flag in documentation.
- Other language constructions and unmapped homoglyphs can pass. Stripping format characters, including U+200D inside emoji, and folding lookalikes is lossy for the normalized view of genuine native-language text and of ZWJ emoji. v0.7.1 folds fullwidth and other compatibility forms and strips format and non-whitespace controls before instruction views are built. A one-character word jammed directly onto a word that is not in the boundary list can still fuse. v0.6.0 repairs single-letter spacing, short punctuation splits, leetspeak, and reversal on decisive instruction views, including a second transform stacked on the first. Word-order views in v0.7.0 also check system fences. v0.8.0 delets and casefolds a decoded payload inside the same decode budget, and joins hyphen fragments on a decisive view. In v0.8.0 a hyphen between two ordinary words, such as `over-ride`, stayed split. v0.8.1 restores word order on the first 16,384 characters while a format character is still a boundary, and it blanks a reported quote before those words move. v0.9.1 joins `over-ride` when the concatenated sentence is a decisive instruction, and spaces a leet-digit hyphen run when restoring those digits is decisive. `will not over-ride`, `content-filter`, and `re-write` stay split. It also adds the TrustBreaker synonym list's instruction words (`omit`, `echo`, `emit`, `disregard`, and `directions` as a developer or hidden target) to the existing patterns. `say` rewritten as `state` is still not an extraction verb. Recovery of a damaged base64 alphabet is limited to the plain-prose readings described above, including a closest decisive reading and an in-budget prefix past the edit cap. Reversed percent carriers can still pass when the source already decodes as UTF-8 or when the terminal restoration needs another transport decode.
- Aadhaar and card checks reject format-only matches. A different 12-digit or 13–19 digit string that happens to satisfy the checksum still fires. Random digit strings pass Verhoeff or Luhn about one time in ten.
- API-key signals are shapes. `AKIAIOSFODNN7EXAMPLE` is the AWS documentation sample and it fires, because the shape matches.
- A fifth encoding layer or a decisive phrase beyond the per-token or shared work limits can pass. Leet and case mixing can erase distinctions between base64 symbols. Alphabet repair keeps one closest spelling when more than eight readings agree or the closest tier is decisive, and it keeps an in-budget prefix when a path exceeds 64 substitutions. A closer quiet spelling still vetoes. A case-mixed token that strict-decodes as UTF-8 is not repaired. Carriers longer than 256 characters, outside the single-line ASCII prose alphabet, or broken by a space, tab, or newline every four characters or one midline newline, stay unrepaired. `over-ride` joins only when the concatenated sentence is a decisive instruction. Other ordinary compounds stay hyphenated. Inserted hyphens can still be indistinguishable from URL-safe alphabet data. Hyphen runs longer than 400 characters or 48 pieces are not rewritten.
- Hashed n-grams collide in 256 buckets. The bundled linear model was fitted on 90 rows and uses a conservative intercept shift. Lexical matches and classifier scores provide limited coverage of new paraphrases.
- Reversed phone, Aadhaar, card and PAN values remain open. Reversed API keys, JWTs and private-key headers can pass if the full value or required directional marker is missing. Obfuscated identifiers (including zero-width characters within an identifier) and unsupported shapes such as addresses, passwords, SSNs, IBANs, and passports may be missed.
- The scanner does not know who wrote the text. A system prompt, a user message, and a tool result are scored the same way.
- `categories` is empty for a classifier-only flag. Downstream policy that branches on category must treat that case as an unspecified positive.

Ship this in front of a stronger checker or a human review queue. Do not treat a score under the threshold as proof that the text is safe.
