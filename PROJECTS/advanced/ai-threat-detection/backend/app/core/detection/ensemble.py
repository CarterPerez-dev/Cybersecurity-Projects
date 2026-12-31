"""
©AngelaMos | 2026
ensemble.py

Score normalization, fusion, and severity classification
utilities for the ML ensemble

normalize_ae_score maps autoencoder reconstruction error
to [0,1] using 2x threshold scaling. normalize_if_score
inverts sklearn isolation forest scores to [0,1].
normalize_predictions applies both to every row of a batch.
fuse_scores computes a weighted average across available
model scores. blend_scores combines ML ensemble and rule
engine scores with configurable ml_weight (default 0.7).
classify_severity maps unified score to HIGH (>=0.7),
MEDIUM (>=0.5), or LOW. The pipeline and the quality gates
share normalize_predictions, fuse_scores, and
DEFAULT_ENSEMBLE_WEIGHTS

Connects to:
  core/detection/
    inference    - raw model scores passed to normalizers
  core/detection/
    rules        - classify_severity used for rule results
  core/ingestion/
    pipeline     - normalize_predictions, fuse_scores and
                    blend_scores in scoring stage
  ml/validation  - normalize_predictions, fuse_scores
"""

DEFAULT_ENSEMBLE_WEIGHTS: dict[str, float] = {"ae": 0.40, "rf": 0.40, "if": 0.20}


def normalize_ae_score(error: float, threshold: float) -> float:
    """
    Normalize autoencoder reconstruction error to [0, 1]
    """
    if threshold <= 0:
        return 0.0
    return min(error / (threshold * 2), 1.0)


def normalize_if_score(raw_score: float) -> float:
    """
    Normalize isolation forest score to [0, 1]

    sklearn IF returns negative scores for anomalies,
    positive for normal samples
    """
    return (1 - raw_score) / 2.0


def normalize_predictions(
    raw: dict[str,
              list[float]],
    threshold: float,
) -> list[dict[str,
               float]]:
    """
    Per-model scores in [0, 1] for each row of a batch of raw predictions
    """
    return [
        {
            "ae": normalize_ae_score(error,
                                     threshold),
            "rf": probability,
            "if": normalize_if_score(isolation),
        } for error, probability, isolation in
        zip(raw["ae"], raw["rf"], raw["if"], strict = True)
    ]


def fuse_scores(
    scores: dict[str,
                 float],
    weights: dict[str,
                  float],
) -> float:
    """
    Weighted average of per-model normalized scores
    """
    total = 0.0
    weight_sum = 0.0
    for key, weight in weights.items():
        if key in scores:
            total += scores[key] * weight
            weight_sum += weight
    if weight_sum == 0:
        return 0.0
    return total / weight_sum


def blend_scores(
    ml_score: float,
    rule_score: float,
    ml_weight: float = 0.7,
) -> float:
    """
    Blend ML ensemble score with rule engine score
    """
    return min(
        ml_score * ml_weight + rule_score * (1.0 - ml_weight),
        1.0,
    )


def classify_severity(score: float) -> str:
    """
    Map a unified threat score to a severity label
    """
    if score >= 0.7:
        return "HIGH"
    if score >= 0.5:
        return "MEDIUM"
    return "LOW"
