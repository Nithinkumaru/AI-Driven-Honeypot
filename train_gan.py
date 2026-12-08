"""Builds the training data, trains both GANs, tests them and saves everything.

    python train_gan.py

There is no public data set of attacks on this shop, so both data sets are synthetic
(made by the functions below). The scores printed at the end therefore show how well
the models learned this synthetic data, not how they would do against real traffic.
"""
import json
import os
import time

import numpy as np

import catalog
import gan_models
from features import FEATURE_NAMES, rule_score, vectorize

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_DIR = os.path.join(BASE_DIR, "datasets")
METRICS_FILE = os.path.join(gan_models.MODEL_DIR, "metrics.json")
THRESHOLD = 0.8


# ------------------------------------------------------------ behaviour data set

def _ri(rng, low, high):
    return int(rng.integers(low, high + 1))


def legitimate_visitor(rng):
    visitor = {
        "attempts_last_minute": rng.choice([1, 1, 1, 1, 2, 2, 3]),
        "failed_last_10min": rng.choice([0, 0, 0, 0, 1, 1, 2]),
        "distinct_usernames": rng.choice([0, 1, 1, 1, 1]),
        "requests_per_minute": _ri(rng, 1, 15),
        "seconds_on_form": float(np.clip(rng.lognormal(2.0, 0.7), 1.5, 90)),
        "input_length": _ri(rng, 5, 32),
        "special_char_ratio": rng.uniform(0, 0.08) if rng.random() < 0.05 else 0.0,
        "sql_signals": 0,
        "xss_signals": 0,
        "command_signals": 0,
        "tool_user_agent": 0,
        "missing_browser_headers": 0.5 if rng.random() < 0.08 else 0.0,
        "hidden_field_filled": 0,
        "missing_form_token": 0,
    }
    kind = rng.choice(["typical", "forgetful", "autofill", "busy", "private", "shared", "stale"],
                      p=[0.47, 0.18, 0.15, 0.09, 0.05, 0.03, 0.03])
    if kind == "stale":  # the login page was left open until its token expired
        visitor.update(missing_form_token=1, seconds_on_form=0.0)
    elif kind == "forgetful":
        visitor["failed_last_10min"] = _ri(rng, 2, 6)  # a few overlap with guessing attacks
        visitor["attempts_last_minute"] = _ri(rng, 2, 5)
    elif kind == "autofill":  # a password manager fills the form almost instantly
        visitor["seconds_on_form"] = float(rng.uniform(0.3, 2.5))
    elif kind == "busy":
        visitor["requests_per_minute"] = _ri(rng, 15, 32)
    elif kind == "private":  # privacy browsers may hide headers
        visitor["missing_browser_headers"] = float(rng.choice([0.5, 1.0]))
    elif kind == "shared":
        visitor["distinct_usernames"] = _ri(rng, 2, 3)
        visitor["attempts_last_minute"] = _ri(rng, 2, 4)
    return visitor


def attacking_visitor(rng):
    visitor = legitimate_visitor(rng)  # start normal, then add the attack's traits
    kind = rng.choice(
        ["sql", "xss", "command", "brute", "stuffing", "scanner", "script", "bot", "slow", "careful"],
        p=[0.17, 0.08, 0.07, 0.18, 0.15, 0.11, 0.09, 0.05, 0.06, 0.04])
    if kind == "careful":
        return visitor  # a patient human guess that nothing can tell apart: expect misses here

    def automated(tool_chance=0.6):
        visitor["seconds_on_form"] = float(rng.uniform(0, 0.8))
        visitor["tool_user_agent"] = int(rng.random() < tool_chance)
        if rng.random() < 0.6:
            visitor["missing_form_token"] = 1
            visitor["missing_browser_headers"] = float(rng.choice([0.5, 1.0]))

    if kind in ("sql", "xss", "command"):
        signal = {"sql": "sql_signals", "xss": "xss_signals", "command": "command_signals"}[kind]
        visitor[signal] = _ri(rng, 1, 4 if kind == "sql" else 3)
        visitor["special_char_ratio"] = float(rng.uniform(0.06, 0.45))
        visitor["input_length"] = _ri(rng, 10, 100)
        visitor["failed_last_10min"] = _ri(rng, 0, 4)
        visitor["attempts_last_minute"] = _ri(rng, 1, 6)
        if rng.random() < 0.55:
            automated()
    elif kind == "brute":
        visitor["attempts_last_minute"] = _ri(rng, 5, 25)
        visitor["failed_last_10min"] = _ri(rng, 5, 20)
        visitor["distinct_usernames"] = _ri(rng, 1, 3)
        visitor["requests_per_minute"] = _ri(rng, 10, 60)
        automated()
    elif kind == "stuffing":  # stolen username/password lists
        visitor["distinct_usernames"] = _ri(rng, 4, 12)
        visitor["failed_last_10min"] = _ri(rng, 3, 15)
        visitor["attempts_last_minute"] = _ri(rng, 4, 20)
        visitor["requests_per_minute"] = _ri(rng, 8, 60)
        automated(tool_chance=0.4)
    elif kind == "scanner":
        visitor.update(tool_user_agent=1, missing_browser_headers=1.0, missing_form_token=1,
                       seconds_on_form=0.0, requests_per_minute=_ri(rng, 20, 60),
                       attempts_last_minute=_ri(rng, 1, 6))
    elif kind == "script":  # a program posting straight to the form
        visitor.update(missing_form_token=1, seconds_on_form=0.0,
                       missing_browser_headers=float(rng.choice([0.5, 1.0])),
                       tool_user_agent=int(rng.random() < 0.7),
                       attempts_last_minute=_ri(rng, 1, 5))
    elif kind == "bot":  # fills every field, including the invisible one
        visitor.update(hidden_field_filled=1, seconds_on_form=float(rng.uniform(0, 0.5)))
    elif kind == "slow":  # patient probing that tries to look human
        visitor.update(attempts_last_minute=_ri(rng, 2, 4), failed_last_10min=_ri(rng, 4, 7),
                       distinct_usernames=_ri(rng, 3, 5), seconds_on_form=float(rng.uniform(4, 40)),
                       special_char_ratio=float(rng.uniform(0, 0.15)))
    if visitor["missing_form_token"]:
        visitor["seconds_on_form"] = 0.0  # without the token the time is unknown
    return visitor


def make_behaviour_data(count, seed):
    rng = np.random.default_rng(seed)
    labels = np.array([0, 1] * (count // 2), dtype=np.int32)
    rng.shuffle(labels)
    visitors = [attacking_visitor(rng) if label else legitimate_visitor(rng) for label in labels]
    x = np.stack([vectorize(v) for v in visitors])
    return x, labels, visitors


# -------------------------------------------------------------------- evaluation

def scores(truth, flagged):
    tp = int(np.sum(flagged & (truth == 1)))
    fp = int(np.sum(flagged & (truth == 0)))
    fn = int(np.sum(~flagged & (truth == 1)))
    tn = int(np.sum(~flagged & (truth == 0)))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "accuracy": (tp + tn) / len(truth),
        "precision": precision,
        "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "confusion": {"true_positive": tp, "false_positive": fp, "false_negative": fn, "true_negative": tn},
    }


def attack_probability(discriminator, x):
    logits = discriminator.predict(x, batch_size=512, verbose=0)
    return 1 / (1 + np.exp(np.clip(logits[:, 0] - logits[:, 1], -50, 50)))


def ks_distance(a, b):
    """Largest gap between two cumulative distributions (0 = identical, 1 = no overlap)."""
    values = np.sort(np.concatenate([a, b]))
    cdf_a = np.searchsorted(np.sort(a), values, side="right") / len(a)
    cdf_b = np.searchsorted(np.sort(b), values, side="right") / len(b)
    return float(np.max(np.abs(cdf_a - cdf_b)))


def _save_csv(name, header, rows):
    os.makedirs(DATASET_DIR, exist_ok=True)
    with open(os.path.join(DATASET_DIR, name), "w", encoding="utf-8") as f:
        f.write(",".join(header) + "\n")
        for row in rows:
            f.write(",".join(str(v) for v in row) + "\n")


# ---------------------------------------------------------------------- training

def train_behaviour(log=print):
    log("\n[1/2] Behaviour GAN (legitimate visitor or attacker?)")
    x_train, y_train, _ = make_behaviour_data(20000, seed=1)
    x_test, y_test, test_visitors = make_behaviour_data(5000, seed=2)  # never used for training
    _save_csv("behaviour_dataset.csv", FEATURE_NAMES + ["is_attacker"],
              [[round(float(v), 4) for v in row] + [int(label)] for row, label in zip(x_train, y_train)])

    discriminator, _ = gan_models.train_behaviour_gan(x_train, y_train, log=log)
    gan_models.save_model(discriminator, "behaviour_discriminator")

    gan_flags = attack_probability(discriminator, x_test) >= THRESHOLD
    rule_flags = np.array([rule_score(v)[0] >= THRESHOLD for v in test_visitors])
    results = {
        "GAN discriminator": scores(y_test, gan_flags),
        "Signature rules": scores(y_test, rule_flags),
        "Both together": scores(y_test, gan_flags | rule_flags),
    }
    log(f"\n  Results on {len(y_test)} unseen synthetic visitors (threshold {THRESHOLD})")
    log(f"  {'':20}{'accuracy':>10}{'precision':>11}{'recall':>9}{'F1':>8}{'false alarms':>14}")
    for name, r in results.items():
        log(f"  {name:20}{r['accuracy']:10.1%}{r['precision']:11.1%}{r['recall']:9.1%}"
            f"{r['f1']:8.1%}{r['false_positive_rate']:14.1%}")
    return results


def train_ecommerce(log=print):
    log("\n[2/2] E-commerce data GAN (fake products and orders)")
    rows, categories = catalog.make_seed_data(8000)
    _save_csv("ecommerce_seed.csv", ["category"] + catalog.NUMERIC,
              [[f'"{catalog.CATEGORIES[c]}"', *catalog.unscale(r).values()] for r, c in zip(rows, categories)])

    generator = gan_models.train_data_gan(rows, categories, len(catalog.CATEGORIES),
                                          catalog.STEP_WIDTHS, log=log)
    gan_models.save_model(generator, "ecommerce_generator")

    rng = np.random.default_rng(3)
    noise = rng.normal(size=(len(rows), gan_models.LATENT_DIM)).astype(np.float32)
    one_hot = np.eye(len(catalog.CATEGORIES), dtype=np.float32)[categories]
    fake = generator.predict([noise, one_hot], batch_size=512, verbose=0)

    # compare the values the honeypot would actually show
    real_values = [catalog.unscale(r) for r in rows]
    fake_values = [catalog.unscale(r) for r in fake]
    distance = {name: ks_distance(np.array([v[name] for v in real_values]),
                                  np.array([v[name] for v in fake_values])) for name in catalog.NUMERIC}
    median_price = {}
    for index, name in enumerate(catalog.CATEGORIES):
        chosen = np.flatnonzero(categories == index)
        median_price[name] = {
            "real": float(np.median([real_values[i]["price"] for i in chosen])),
            "generated": float(np.median([fake_values[i]["price"] for i in chosen])),
        }
    log("\n  Distance between real and generated values (0 is identical)")
    for name, value in distance.items():
        log(f"  {name:10}{value:.3f}")
    log("\n  Median price per category (rupees):   real   generated")
    for name, value in median_price.items():
        log(f"  {name:36}{value['real']:8.0f}{value['generated']:12.0f}")
    return {"ks_distance": distance, "median_price": median_price}


def train_all(log=print):
    started = time.time()
    metrics = {
        "threshold": THRESHOLD,
        "behaviour": train_behaviour(log),
        "ecommerce": train_ecommerce(log),
        "trained_at": time.strftime("%Y-%m-%d %H:%M"),
    }
    os.makedirs(gan_models.MODEL_DIR, exist_ok=True)
    with open(METRICS_FILE, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)
    log(f"\nDone in {time.time() - started:.0f} seconds. Models saved in {gan_models.MODEL_DIR}")
    return metrics


if __name__ == "__main__":
    train_all()
