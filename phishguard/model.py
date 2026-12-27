"""Hybrid URL classifier.

Branch A: 28 engineered lexical/host features -> Random Forest
Branch B: character 2-5-gram TF-IDF of the URL -> Logistic Regression
Fusion  : weighted average of both probabilities (weights tuned on validation)

Engineered features generalise to unseen brands/patterns and are explainable;
character n-grams catch token-level patterns the features miss. The fusion is
more robust than either branch alone (see reports/metrics.json).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from . import allowlist as _allow
from .url_features import FEATURE_NAMES, explain, extract, idn_spoof, is_defanged, refang

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "phishguard.joblib"


def canonical(url: str) -> str:
    """The part of a URL that costs an attacker something: no scheme, no leading "www.".

    In public datasets legitimate pages are mostly "https://www..." and older
    phishing mostly "http://...", so a model given those learns them as the main
    signal. Certificates and a www record are free, which makes that signal
    trivial to fake (see "https://www. trick" in reports/real_metrics.md).
    """
    return re.sub(r"^www\d*\.", "", re.sub(r"^[a-z][a-z0-9+.-]*://", "", refang(url), flags=re.I), flags=re.I)


def featurize(urls, prepare=canonical) -> pd.DataFrame:
    return pd.DataFrame([extract(prepare(u)) for u in urls], columns=FEATURE_NAMES)


@dataclass
class HybridURLModel:
    w_features: float = 0.5
    threshold: float = 0.5
    ignore_free_signals: bool = True   # False = also learn from scheme and www (only for comparison)
    rf: RandomForestClassifier = field(default_factory=lambda: RandomForestClassifier(
        n_estimators=300, min_samples_leaf=2, class_weight="balanced", n_jobs=-1, random_state=7))
    text: Pipeline = field(default_factory=lambda: Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=2, max_features=60000, sublinear_tf=True)),
        ("lr", LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced")),
    ]))

    @property
    def _prepare(self):
        return canonical if self.ignore_free_signals else refang

    def fit(self, urls, y):
        self.rf.fit(featurize(urls, self._prepare), y)
        self.text.fit([self._prepare(u) for u in urls], y)
        return self

    def branch_proba(self, urls) -> tuple[np.ndarray, np.ndarray]:
        # both preparations also refang indicators such as hxxp://evil[.]com
        return (self.rf.predict_proba(featurize(urls, self._prepare))[:, 1],
                self.text.predict_proba([self._prepare(u) for u in urls])[:, 1])

    def predict_proba(self, urls) -> np.ndarray:
        a, b = self.branch_proba(urls)
        return self.w_features * a + (1 - self.w_features) * b

    def predict(self, urls) -> np.ndarray:
        return (self.predict_proba(urls) >= self.threshold).astype(int)

    def tune(self, urls, y):
        """Grid-search fusion weight and decision threshold on a validation set (maximise F1)."""
        from sklearn.metrics import f1_score
        a, b = self.branch_proba(urls)
        best = (-1, 0.5, 0.5)
        for w in np.linspace(0, 1, 11):
            p = w * a + (1 - w) * b
            for t in np.linspace(0.3, 0.7, 9):
                # tiny penalty breaks ties toward a balanced fusion and a 0.5 threshold
                f = f1_score(y, (p >= t).astype(int)) - 1e-4 * (abs(w - 0.5) + abs(t - 0.5))
                if f > best[0]:
                    best = (f, w, t)
        _, self.w_features, self.threshold = best
        return self

    def top_features(self, k: int = 10) -> list[tuple[str, float]]:
        imp = sorted(zip(FEATURE_NAMES, self.rf.feature_importances_), key=lambda x: -x[1])
        return [(n, round(float(v), 4)) for n, v in imp[:k]]

    def analyse(self, url: str, allowlist: set[str] | None = None) -> dict:
        was_defanged = is_defanged(url)
        url = refang(url)
        a, b = self.branch_proba([url])
        p = float(self.w_features * a[0] + (1 - self.w_features) * b[0])
        feats = extract(url)
        trusted = _allow.match(url, allowlist or set())
        verdict = "phishing" if p >= self.threshold else ("suspicious" if p >= self.threshold * 0.6 else "legitimate")
        reasons = explain(feats)
        spoof = idn_spoof(url)
        if spoof and spoof["brand"] and not trusted:
            # a domain that renders as a real brand but isn't it is phishing, whatever the model says
            verdict = "phishing"
            reasons = [f"Look-alike domain: '{spoof['unicode']}' is made to look like {spoof['skeleton']} "
                       f"({' + '.join(s.title() for s in spoof['scripts'])} letters)"] + reasons
        elif spoof and spoof["mixed_scripts"]:
            reasons = [f"Domain mixes alphabets ({' + '.join(s.title() for s in spoof['scripts'])}): "
                       f"'{spoof['unicode']}'"] + reasons
            if verdict == "legitimate":
                verdict = "suspicious"
        if trusted:
            # keep the raw model score for transparency, but trust the domain
            verdict = "legitimate"
            reasons = [f"Domain {trusted} is on your allow-list" if trusted in (allowlist or ())
                       else f"{trusted} is the brand's official domain"] + reasons
        return {
            "url": url,
            "input_was_defanged": was_defanged,
            "probability": round(p, 4),
            "verdict": verdict,
            "allowlisted": trusted,
            "idn": spoof,
            "branches": {"feature_model": round(float(a[0]), 4), "char_ngram_model": round(float(b[0]), 4)},
            "reasons": reasons,
            "features": feats,
        }

    def save(self, path: Path | str = DEFAULT_MODEL_PATH):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @staticmethod
    def load(path: Path | str = DEFAULT_MODEL_PATH) -> "HybridURLModel":
        return joblib.load(path)
