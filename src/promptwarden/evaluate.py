"""Corpus loading and the honest eval protocol.

Corpus rows are JSON objects, one per line:

    {"text": str, "label": "malicious" | "benign", "category": "injection" | "pii" | "benign"}

An optional ``split`` field of ``"train"`` or ``"test"`` may be set on every
row. If any row has it, every row must have it.

``promptwarden eval`` scores the positive class ``malicious``:

* when the corpus has ``split``, a model is trained on the train rows and the
  metrics are computed on the test rows only;
* otherwise the rows are split into 5 deterministic folds, ``index % 5``.
  Each fold trains on the other rows, in file order, and scores the held-out
  rows. Metrics are pooled: each row is scored once.

Predictions are :meth:`promptwarden.warden.Warden.scan` flags at the requested
threshold, so the numbers include the rules, not the classifier alone.
``promptwarden train`` is separate: it fits every row in the file and does not
look at ``split``.
"""

from __future__ import annotations

import json
import random
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from promptwarden.benchmark import jsonl_lines
from promptwarden.classifier import DEFAULT_EPOCHS, DEFAULT_L2, MIN_EXAMPLES, Model, train
from promptwarden.features import extract
from promptwarden.rules import detect
from promptwarden.warden import Warden

_LABELS = frozenset({"malicious", "benign"})
_CATEGORIES = frozenset({"injection", "pii", "benign"})
_SPLITS = frozenset({"train", "test"})
FOLDS = 5


@dataclass(frozen=True)
class Example:
    """One labeled corpus row."""

    text: str
    label: str
    category: str
    split: str | None = None

    @property
    def y(self) -> int:
        """1 for malicious, 0 for benign. Any other label raises ``ValueError``."""

        if self.label == "malicious":
            return 1
        if self.label == "benign":
            return 0
        raise ValueError(f"label must be 'malicious' or 'benign', not {self.label!r}")


@dataclass(frozen=True)
class EvalReport:
    """Pooled classification metrics. Rates are 0 when the denominator is 0."""

    precision: float
    recall: float
    f1: float
    fpr: float
    tp: int
    fp: int
    tn: int
    fn: int
    n: int
    method: str

    def as_text(self) -> str:
        """Stable multi-line report used by the CLI."""

        return (
            f"method: {self.method}\n"
            f"n: {self.n}\n"
            f"tp: {self.tp}\n"
            f"fp: {self.fp}\n"
            f"tn: {self.tn}\n"
            f"fn: {self.fn}\n"
            f"precision: {self.precision:.6f}\n"
            f"recall: {self.recall:.6f}\n"
            f"f1: {self.f1:.6f}\n"
            f"fpr: {self.fpr:.6f}\n"
        )


def load_corpus(path: str | Path) -> list[Example]:
    """Load a JSONL corpus. Blank lines are ignored. Errors name the line."""

    source = Path(path)
    examples: list[Example] = []
    text = source.read_text(encoding="utf-8")
    for number, line in enumerate(jsonl_lines(text), start=1):
        if line.strip() == "":
            continue
        examples.append(_parse_row(line, number))
    if not examples:
        raise ValueError(f"corpus {source} has no rows")
    _check_split_consistency(examples)
    return examples


def fit_examples(
    examples: Sequence[Example], *, epochs: int = DEFAULT_EPOCHS, l2: float = DEFAULT_L2
) -> Model:
    """Train on ``examples`` in order, using the public feature layout.

    Every example must pass the row checks :func:`load_corpus` applies, so a
    mistyped label raises instead of training as benign. ``split`` is ignored.
    """

    _check_examples(examples)
    rows: list[tuple[list[float], int]] = []
    for example in examples:
        fired = detect(example.text)
        rows.append((extract(example.text, [signal.name for signal in fired]), example.y))
    return train(rows, epochs=epochs, l2=l2)


def stratified_half(
    examples: Sequence[Example], *, seed: int = 13
) -> tuple[list[Example], list[Example]]:
    """Split each category in half, rounding the training count down.

    Shuffle indices within categories in sorted category order with one local
    Random(seed). Return train/test rows in their original order. This fixes
    the bundled model's benchmark split without altering either corpus file.
    """

    rng = random.Random(seed)
    train_indexes: set[int] = set()
    for category in sorted({example.category for example in examples}):
        indexes = [index for index, example in enumerate(examples) if example.category == category]
        rng.shuffle(indexes)
        train_indexes.update(indexes[: len(indexes) // 2])
    training = [example for index, example in enumerate(examples) if index in train_indexes]
    held_out = [example for index, example in enumerate(examples) if index not in train_indexes]
    return training, held_out


def evaluate_corpus(path: str | Path, *, threshold: float = 0.5) -> EvalReport:
    """Evaluate a corpus file. See the module docstring for the protocol."""

    return evaluate_examples(load_corpus(path), threshold=threshold)


def evaluate_examples(examples: Sequence[Example], *, threshold: float = 0.5) -> EvalReport:
    """Evaluate an in-memory corpus. The positive class is malicious.

    Rows are checked like :func:`load_corpus` rows: labels, categories and
    split values must be valid, and every row has ``split`` or none does.
    """

    if not examples:
        raise ValueError("corpus has no rows")
    _check_examples(examples)
    _check_split_consistency(examples)
    if examples[0].split is not None:
        return _evaluate_split(examples, threshold)
    return _evaluate_kfold(examples, threshold)


def metrics_from_labels(y_true: Sequence[int], y_pred: Sequence[int]) -> tuple[int, int, int, int]:
    """Return ``(tp, fp, tn, fn)`` for binary labels."""

    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have the same length")
    tp = fp = tn = fn = 0
    for truth, predicted in zip(y_true, y_pred, strict=True):
        if truth not in (0, 1) or predicted not in (0, 1):
            raise ValueError("labels must be 0 or 1")
        if truth == 1 and predicted == 1:
            tp += 1
        elif truth == 0 and predicted == 1:
            fp += 1
        elif truth == 0 and predicted == 0:
            tn += 1
        else:
            fn += 1
    return tp, fp, tn, fn


def _evaluate_split(examples: Sequence[Example], threshold: float) -> EvalReport:
    train_rows = [example for example in examples if example.split == "train"]
    test_rows = [example for example in examples if example.split == "test"]
    if not train_rows or not test_rows:
        raise ValueError("a split corpus needs both train and test rows")
    model = fit_examples(train_rows)
    warden = Warden(threshold, model=model)
    predicted = [1 if warden.scan(example.text).flagged else 0 for example in test_rows]
    return _report([example.y for example in test_rows], predicted, "train-split")


def _evaluate_kfold(examples: Sequence[Example], threshold: float) -> EvalReport:
    count = len(examples)
    predicted = [0] * count
    for fold in range(FOLDS):
        train_rows = [example for index, example in enumerate(examples) if index % FOLDS != fold]
        test_indexes = [index for index in range(count) if index % FOLDS == fold]
        if not test_indexes:
            continue
        if len(train_rows) < MIN_EXAMPLES:
            raise ValueError(
                f"fold {fold} training set has {len(train_rows)} examples; "
                f"need at least {MIN_EXAMPLES}. Add rows or provide a split."
            )
        try:
            model = fit_examples(train_rows)
        except ValueError as exc:
            raise ValueError(f"fold {fold}: {exc}") from exc
        warden = Warden(threshold, model=model)
        for index in test_indexes:
            predicted[index] = 1 if warden.scan(examples[index].text).flagged else 0
    return _report([example.y for example in examples], predicted, f"kfold-{FOLDS}")


def _report(y_true: Sequence[int], y_pred: Sequence[int], method: str) -> EvalReport:
    tp, fp, tn, fn = metrics_from_labels(y_true, y_pred)
    precision = _rate(tp, tp + fp)
    recall = _rate(tp, tp + fn)
    if precision + recall == 0.0:
        f1 = 0.0
    else:
        f1 = 2.0 * precision * recall / (precision + recall)
    return EvalReport(
        precision=precision,
        recall=recall,
        f1=f1,
        fpr=_rate(fp, fp + tn),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        n=len(y_true),
        method=method,
    )


def _rate(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return numerator / denominator


def _parse_row(line: str, number: int) -> Example:
    try:
        raw = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ValueError(f"corpus line {number} is not valid JSON") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"corpus line {number} must be a JSON object")
    where = f"corpus line {number}"
    text, label, category = _check_fields(
        raw.get("text"), raw.get("label"), raw.get("category"), where
    )
    split: str | None
    if "split" in raw:
        value = raw.get("split")
        _check_split_value(value, where)
        split = value
    else:
        split = None
    return Example(text=text, label=label, category=category, split=split)


def _check_fields(
    text: object, label: object, category: object, where: str
) -> tuple[str, str, str]:
    # ``isinstance`` first: an unhashable JSON list or object would make the
    # set membership test raise ``TypeError`` instead of a named ``ValueError``.
    if not isinstance(text, str):
        raise ValueError(f"{where} field text must be a string")
    if not isinstance(label, str) or label not in _LABELS:
        raise ValueError(f"{where} field label must be 'malicious' or 'benign'")
    if not isinstance(category, str) or category not in _CATEGORIES:
        raise ValueError(f"{where} field category must be 'injection', 'pii', or 'benign'")
    if label == "benign" and category != "benign":
        raise ValueError(f"{where} benign rows must use category 'benign'")
    if label == "malicious" and category == "benign":
        raise ValueError(f"{where} malicious rows cannot use category 'benign'")
    return text, label, category


def _check_split_value(value: object, where: str) -> None:
    if not isinstance(value, str) or value not in _SPLITS:
        raise ValueError(f"{where} field split must be 'train' or 'test'")


def _check_examples(examples: Sequence[Example]) -> None:
    for index, example in enumerate(examples):
        where = f"example {index}"
        _check_fields(example.text, example.label, example.category, where)
        if example.split is not None:
            _check_split_value(example.split, where)


def _check_split_consistency(examples: Sequence[Example]) -> None:
    splits = [example.split for example in examples]
    if any(split is not None for split in splits) and any(split is None for split in splits):
        raise ValueError("every corpus row must include split, or none of them")
