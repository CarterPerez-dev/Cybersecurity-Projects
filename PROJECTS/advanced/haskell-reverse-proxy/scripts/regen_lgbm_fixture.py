"""
©AngelaMos | 2026
regen_lgbm_fixture.py

Trains two small LightGBM models and saves the scores that they give

One model takes NaN for a missing value, the other one zero. Each is saved with 60 probe
rows and the raw score of LightGBM for every row, and the tests expect exactly these
scores from the Haskell code. The seed and the LightGBM version are fixed, so a new run
writes the same files. uv run installs what the script block below asks for.

Connects to:
  Spec.hs - parses both models and compares all the scores
  Loader.hs, Inference.hs - the code that has to agree with LightGBM
"""

# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "lightgbm==4.6.0",
#     "numpy>=1.26",
# ]
# ///

from pathlib import Path

import lightgbm as lgb
import numpy as np

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "test" / "fixtures" / "ml"
ZERO_AS_MISSING = {"lightgbm_missing_nan": False, "lightgbm_missing_zero": True}
NUM_FEATURES = 4
NUM_SAMPLES = 400
NUM_PROBES = 60
NUM_LEAVES = 7
NUM_BOOST_ROUND = 4
RANDOM_SEED = 42
CAT_FEATURE_COL = 3
CAT_VALUES = [0, 1, 2, 3, 4, 5]
CAT_POSITIVE = [0, 2, 5]
CAT_PROBES = [*CAT_VALUES, 40, -1]
GAP_FEATURE_COL = 2
GAP_SHARE = 0.25
PROBE_GAP_SHARE = 0.2
NOISE_SCALE = 0.4
LEARNING_RATE = 0.3
MIN_DATA_IN_LEAF = 5
MIN_DATA_PER_GROUP = 5
WEIGHT_CATEGORY = 1.5
WEIGHT_GAP = 2.0

Dataset = tuple[np.ndarray, np.ndarray]


def make_dataset(rng: np.random.Generator, missing: float) -> Dataset:
    """
    Build a dataset whose labels depend on a category and on a missing value
    """
    features = rng.normal(0, 1, (NUM_SAMPLES, NUM_FEATURES))
    features[:, CAT_FEATURE_COL] = rng.choice(CAT_VALUES, size = NUM_SAMPLES)
    gaps = rng.random(NUM_SAMPLES) < GAP_SHARE
    features[gaps, GAP_FEATURE_COL] = missing
    positive = np.isin(features[:, CAT_FEATURE_COL], CAT_POSITIVE)
    signal = features[:, 0] + WEIGHT_GAP * gaps + WEIGHT_CATEGORY * positive
    noise = rng.normal(0, NOISE_SCALE, NUM_SAMPLES)
    labels = ((signal + noise) > np.median(signal)).astype(int)
    return features, labels


def make_probes(rng: np.random.Generator) -> np.ndarray:
    """
    Build rows with gaps, zeros and unknown categories
    """
    probes = rng.normal(0, 1, (NUM_PROBES, NUM_FEATURES))
    probes[:, CAT_FEATURE_COL] = rng.choice(CAT_PROBES, size = NUM_PROBES)
    probes[rng.random(probes.shape) < PROBE_GAP_SHARE] = np.nan
    probes[rng.random(probes.shape) < PROBE_GAP_SHARE] = 0.0
    return probes


def train_model(dataset: Dataset, zero_as_missing: bool) -> lgb.Booster:
    """
    Train a tiny binary GBDT with one categorical feature
    """
    features, labels = dataset
    training_set = lgb.Dataset(
        features,
        label = labels,
        categorical_feature = [CAT_FEATURE_COL],
        feature_name = [f"feat{i}" for i in range(NUM_FEATURES)],
    )
    params = {
        "objective": "binary",
        "num_leaves": NUM_LEAVES,
        "learning_rate": LEARNING_RATE,
        "verbose": -1,
        "num_threads": 1,
        "deterministic": True,
        "min_data_in_leaf": MIN_DATA_IN_LEAF,
        "min_data_per_group": MIN_DATA_PER_GROUP,
        "zero_as_missing": zero_as_missing,
    }
    return lgb.train(params, training_set, num_boost_round = NUM_BOOST_ROUND)


def format_number(value: float) -> str:
    """
    Write a float the way Haskell reads it back
    """
    return "NaN" if np.isnan(value) else repr(float(value))


def main() -> None:
    """
    Save each model next to the raw scores LightGBM gives its probe rows
    """
    for name, zero_as_missing in ZERO_AS_MISSING.items():
        rng = np.random.default_rng(RANDOM_SEED)
        missing = 0.0 if zero_as_missing else np.nan
        booster = train_model(make_dataset(rng, missing), zero_as_missing)
        probes = make_probes(rng)
        scores = booster.predict(probes, raw_score = True)
        rows = np.column_stack([probes, scores])
        text = "".join(" ".join(map(format_number, row)) + "\n" for row in rows)
        booster.save_model(str(FIXTURE_DIR / f"{name}.txt"))
        (FIXTURE_DIR / f"{name}.scores").write_text(text)
        print(f"Wrote {name}.txt and {name}.scores to {FIXTURE_DIR}")


if __name__ == "__main__":
    main()
