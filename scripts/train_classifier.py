"""Train the classifier of the scanner and write its weights into app/scanner/kashif.py.

    uv run python scripts/train_classifier.py            train, grade and write the weights
    uv run python scripts/train_classifier.py --check    only grade the weights that are in the file

It learns from the code of one made-up company and is graded on the code of another one, the company
of the demo. The two share no template, no name and no wording, and nothing here looks at the second
one before the last step. Inside the training code whole templates are held out in turn: the strength
of the regularization and the calibration come from templates that the model had not seen either.

The same corpus gives the same weights, to the last digit that is written.
"""

import argparse
import random
import re
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from numpy.typing import NDArray

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.scanner import corpus, kashif

Array = NDArray[np.float64]

SNIPPETS = 12_000
FOLDS = 8
STRENGTHS = (1.0, 3.0, 10.0, 30.0, 100.0)  # of the regularization, the best one is taken
REAL_SHARE = 0.1  # of all candidates: in a repository look-alikes are far more frequent than leaks
UNNAMED_SHARE = 0.3  # of the leaks: passwords and keys that have no format of their own

# More of these speaks for a real secret, more of all others against it. A weight that wants to go the
# other way becomes zero, because the sentence that explains it would not be true.
SPEAKS_FOR = {
    "random",
    "mixed",
    "checksum",
    "known_format",
    "length",
    "secret_name",
    "admission",
    "production",
    "config_path",
    "hidden",
    "partner",
}
UNNAMED = ("generic_password", "generic_api_key")
SIGNS: Array = np.array([1.0 if key in SPEAKS_FOR else -1.0 for key in kashif.FEATURES])


# -- examples ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Candidate:
    identity: str
    features: tuple[float, ...]
    patterns: bool
    entropy: bool
    real: bool
    weight: float  # every file counts the same, however many strings it has


@dataclass(frozen=True)
class Example:
    template: str
    real: frozenset[str]  # the identities that have to be found
    candidates: tuple[Candidate, ...]


def examples(split: str, count: int, leaks: float) -> list[Example]:
    """Labelled candidates of this many files: leaks, look-alikes and one tenth ordinary code."""
    out = []
    rules = list(kashif.RULES)
    for number in range(count):
        rng = random.Random(f"kashif/{split}/{number}")
        language, draw = rng.choice(corpus.LANGUAGES), rng.random()
        if draw < leaks:
            rule = rng.choice(UNNAMED if rng.random() < UNNAMED_SHARE else rules)
            value = corpus.new_secret(rng, rule, split=split)
            snippet = corpus.leak(rng, rule, value, language=language, split=split)
        elif draw < 0.9:
            snippet = corpus.lookalike(rng, language=language, split=split)
        else:
            snippet = corpus.clean(rng, language=language, split=split)
        out.append(_example(snippet))
    return out


def _example(snippet: corpus.Snippet) -> Example:
    real = frozenset(p.identity for p in snippet.planted if p.real)
    place = kashif._place(snippet.path)
    hits = kashif._collect(snippet.text, 0, kashif._Budget())
    truth = [h.identity in real for h in hits]
    candidates = tuple(
        Candidate(
            h.identity,
            kashif._features(h, place),
            h.plain,
            h.dense,
            is_real,
            1 / truth.count(is_real),
        )
        for h, is_real in zip(hits, truth, strict=True)
    )
    return Example(snippet.template, real, candidates)


# -- logistic regression -----------------------------------------------------------------------


def probability(logits: Array) -> Array:
    out: Array = 1 / (1 + np.exp(-np.clip(logits, -35, 35)))
    return out


def log_loss(logits: Array, real: Array, weight: Array) -> float:
    return float(weight @ (np.logaddexp(0, logits) - real * logits) / weight.sum())


def fit(x: Array, real: Array, weight: Array, strength: float, signs: Array) -> Array:
    """Intercept and weights: L2, Newton's method, and no weight with the wrong sign."""
    design = np.column_stack([np.ones(len(x)), x * signs])  # now every weight has to be positive
    penalty = np.full(design.shape[1], strength)
    penalty[0] = 1e-6
    beta = np.zeros(design.shape[1])

    def cost(b: Array) -> float:
        z = design @ b
        return float(weight @ (np.logaddexp(0, z) - real * z) + penalty @ (b * b) / 2)

    for _ in range(200):
        p = probability(design @ beta)
        slope = design.T @ (weight * (p - real)) + penalty * beta
        free = (beta > 0) | (slope < 0)
        free[0] = True
        if np.abs(slope[free]).max() < 1e-7 * weight.sum():
            break
        part = design[:, free]
        curve = (part.T * (weight * p * (1 - p))) @ part + np.diag(penalty[free])
        step, size, now = np.linalg.solve(curve, slope[free]), 1.0, cost(beta)
        while True:
            trial = beta.copy()
            trial[free] -= size * step
            trial[1:] = np.maximum(trial[1:], 0)
            if cost(trial) <= now or size < 1e-6:
                break
            size /= 2
        beta = trial
    return np.concatenate([beta[:1], beta[1:] * signs])


@dataclass(frozen=True)
class Model:
    mean: Array
    spread: Array
    weights: Array  # the first one is the intercept

    def logits(self, x: Array) -> Array:
        z: Array = self.weights[0] + ((x - self.mean) / self.spread) @ self.weights[1:]
        return z


def train(x: Array, real: Array, weight: Array, strength: float) -> Model:
    mean = np.average(x, axis=0, weights=weight)
    spread = np.maximum(np.sqrt(np.average((x - mean) ** 2, axis=0, weights=weight)), 0.05)
    return Model(mean, spread, fit((x - mean) / spread, real, weight, strength, SIGNS))


def balance(real: Array, weight: Array) -> Array:
    """Weights that give real secrets the share they have in practice."""
    share = np.average(real, weights=weight)
    factor = np.where(real > 0, REAL_SHARE / share, (1 - REAL_SHARE) / (1 - share))
    out: Array = weight * factor * len(real) / weight.sum()
    return out


def folds(groups: Sequence[str]) -> NDArray[np.int64]:
    """Every template goes to one fold, the largest ones first, so that the folds have similar sizes."""
    place = {group: i % FOLDS for i, (group, _) in enumerate(Counter(groups).most_common())}
    return np.array([place[group] for group in groups])


def learn(data: list[Example]) -> tuple[Model, Array]:
    """The calibrated model, and the logits of every candidate from a model without its template."""
    rows = [(c, e.template) for e in data for c in e.candidates]
    x = np.array([c.features for c, _ in rows])
    real = np.array([float(c.real) for c, _ in rows])
    weight = balance(real, np.array([c.weight for c, _ in rows]))
    fold = folds([template for _, template in rows])
    best: tuple[float, float, Array] | None = None
    for strength in STRENGTHS:
        unseen = np.zeros(len(x))
        for number in range(FOLDS):
            out = fold == number
            model = train(x[~out], real[~out], weight[~out], strength)
            unseen[out] = model.logits(x[out])
        loss = log_loss(unseen, real, weight)
        print(f"  regularization {strength:5.0f}: loss on held-out templates {loss:.4f}")
        if best is None or loss < best[0]:
            best = loss, strength, unseen
    assert best is not None
    _, strength, unseen = best
    # Platt's calibration: one factor and one shift for the logits, from the held-out templates.
    shift, factor = fit(unseen[:, None], real, weight, 1e-6, np.ones(1))
    model = train(x, real, weight, strength)
    weights = model.weights * factor
    weights[0] += shift
    print(f"  calibration: logits x {factor:.2f} {shift:+.2f}")
    return Model(model.mean, model.spread, weights), unseen * factor + shift


# -- grading -----------------------------------------------------------------------------------


def grade(data: Iterable[Example], flagged: Callable[[Candidate], bool]) -> tuple[int, int, int]:
    """Right, false and missed: every secret counts once per file, as in the accuracy page."""
    right = false = missed = 0
    for example in data:
        found = {c.identity for c in example.candidates if flagged(c)}
        right += len(found & example.real)
        false += len(found - example.real)
        missed += len(example.real - found)
    return right, false, missed


def report(title: str, data: list[Example], chance: dict[int, float]) -> None:
    secrets = sum(len(e.real) for e in data)
    others = sum(len({c.identity for c in e.candidates} - e.real) for e in data)
    print(f"\n{title}: {len(data)} files, {secrets} real secrets, {others} look-alikes")
    methods: tuple[tuple[str, Callable[[Candidate], bool]], ...] = (
        ("patterns", lambda c: c.patterns),
        ("patterns + entropy", lambda c: c.entropy),
        ("Kashif", lambda c: chance[id(c)] >= kashif.LEAK),
    )
    for name, flagged in methods:
        right, false, missed = grade(data, flagged)
        precision, recall = right / max(1, right + false), right / max(1, right + missed)
        print(
            f"  {name:19s} precision {precision:.3f}  recall {recall:.3f}"
            f"  ({false} false alarms, {missed} missed)"
        )
    values = [(chance[id(c)], c.real) for e in data for c in e.candidates]
    print("  calibration:   said    was  candidates")
    for low, high in (
        (0, 0.05),
        (0.05, 0.15),
        (0.15, 0.5),
        (0.5, 0.85),
        (0.85, 0.95),
        (0.95, 1.01),
    ):
        part = [(p, real) for p, real in values if low <= p < high]
        if part:
            said, was = (sum(v[i] for v in part) / len(part) for i in (0, 1))
            print(f"    {low:4.2f} to {min(high, 1):4.2f}  {said:5.3f}  {was:5.3f}  {len(part):6d}")


def graded_by_file(data: list[Example]) -> dict[int, float]:
    """What the weights inside kashif.py say about every candidate."""
    return {id(c): kashif._judge(c.features)[0] for e in data for c in e.candidates}


def demo_mix(split: str) -> list[Example]:
    """Like the demo company: about sixty real secrets for every seven hundred look-alikes."""
    return examples(split, 8_000, leaks=0.07)


def speed() -> Iterator[str]:
    texts = []
    for number in range(2_000):
        rng = random.Random(f"speed/{number}")
        snippet = corpus.clean(rng, language=rng.choice(corpus.LANGUAGES))
        texts.append((snippet.text, snippet.path))
    began = time.perf_counter()
    for text, path in texts:
        kashif.scan_text(text, path)
    spent = time.perf_counter() - began
    yield f"one changed file of {sum(len(t) for t, _ in texts) // len(texts)} characters: "
    yield f"{spent / len(texts) * 1e6:.0f} microseconds"


# -- the weights in kashif.py ------------------------------------------------------------------


def write(model: Model, path: Path) -> None:
    lines = [f"INTERCEPT = {model.weights[0]:.4f}"]
    lines.append(
        "WEIGHTS: dict[str, tuple[float, float, float]] = {"
        "  # mean and spread of the feature, its weight"
    )
    for i, key in enumerate(kashif.FEATURES):
        weight = model.weights[i + 1] + 0.0  # no minus in front of a zero
        lines.append(f'    "{key}": ({model.mean[i]:.4f}, {model.spread[i]:.4f}, {weight:.4f}),')
    block = "\n".join(["# begin weights", *lines, "}", "# end weights"])
    text = path.read_text(encoding="utf-8")
    text, count = re.subn(r"# begin weights\n.*?# end weights", block, text, flags=re.DOTALL)
    assert count == 1
    path.write_text(text, encoding="utf-8", newline="\n")


def use(model: Model) -> None:
    """Let the scanner in this process use the new weights, rounded as they are in the file."""
    kashif.INTERCEPT = round(float(model.weights[0]), 4)
    for i, key in enumerate(kashif.FEATURES):
        numbers = (model.mean[i], model.spread[i], model.weights[i + 1])
        mean, spread, weight = (round(float(n), 4) for n in numbers)
        kashif.WEIGHTS[key] = (mean, spread, weight)


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the classifier of the scanner.")
    parser.add_argument("--check", action="store_true", help="grade the weights in the file")
    if not parser.parse_args().check:
        data = examples("train", SNIPPETS, leaks=0.35)
        print(f"training: {len(data)} files of {len({e.template for e in data})} templates")
        model, unseen = learn(data)
        chances = iter(probability(unseen))
        chance = {id(c): float(next(chances)) for e in data for c in e.candidates}
        report("templates of the training company, held out in turn", data, chance)
        use(model)
        write(model, Path(kashif.__file__))
        for share, key in sorted(
            ((model.weights[i + 1], key) for i, key in enumerate(kashif.FEATURES)),
            key=lambda pair: -abs(pair[0]),
        ):
            print(f"  {key:15s} {share:+.2f}")
    demo = demo_mix("demo")
    report("the company of the demo, no part of it was used above", demo, graded_by_file(demo))
    print("\n" + "".join(speed()))


if __name__ == "__main__":
    main()
