"""Real phishing data: download, cleaning and splitting.

    python -m phishguard.realdata        # writes data/real_urls.csv and data/fresh_phishing.txt

Sources, each published by its own authors on GitHub and pinned to a commit.
The URLs are only ever handled as text: nothing here opens them.

  * pdd: 36,400 legitimate + 37,175 phishing URLs. Sahingoz, Buber, Demir, Diri,
    "Machine learning based phishing detection from URLs", Expert Systems with
    Applications 117, 2019. https://github.com/ebubekirbbr/pdd
  * esd: PhishTank phishing URLs (2021) + crawled legitimate pages. Aung, Yamana,
    "Segmentation-based Phishing URL Detection", WI-IAT 2021.
    https://github.com/ESDAUNG/PhishDataset
  * fresh: phishing links listed as active on 26 Dec 2026, used for testing only.
    https://github.com/mitchellkrogza/Phishing.Database (MIT)
"""
from __future__ import annotations

import hashlib
import html
import io
import json
import urllib.request
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from .url_features import _normalise, registered_domain

DATA = Path(__file__).resolve().parent.parent / "data"
REAL_CSV = DATA / "real_urls.csv"
FRESH_TXT = DATA / "fresh_phishing.txt"

_RAW = "https://raw.githubusercontent.com"
_PDD = f"{_RAW}/ebubekirbbr/pdd/90b394d8f9fb5d5dc48400e8bf46b001ce42999f/input"
_ESD = f"{_RAW}/ESDAUNG/PhishDataset/6e160a957223e0bc8639ba02c1b1c88a2e4bd05b"
FILES = {
    "pdd_legitimate": (f"{_PDD}/data_legitimate_36400.json", "5e8fbcc88d6ba25f46bd85ed48d8aed9f56e2afc9deb712d13496112b8158ab4"),
    "pdd_phishing": (f"{_PDD}/data_phishing_37175.json", "c513d1f11b0ce159d43a23b465af2a65f752c6f65a816c2a8084f2a2adf2ebf6"),
    "esd_balanced": (f"{_ESD}/data_bal%20-%2020000.xlsx", "58e4654e5e10587f297a258d7b7374b609752fabe90668917f511223e8655603"),
    "esd_imbalanced": (f"{_ESD}/data_imbal%20-%2055000.xlsx", "5373af0d644bcb39b1850c2a3e90e28824f1c704c0492df3df95fc8b65ad1c92"),
    "fresh": (f"{_RAW}/mitchellkrogza/Phishing.Database/164a3ac7735b5fa568b85b61cceefedfe131a2f3/phishing-links-ACTIVE/phishing-links-ACTIVE1.txt", "864b853ebe7cbd81de97235e909d39e2055247549b73ec91a1ac98a0f2ff7d94"),
}


def _get(name: str) -> bytes:
    url, sha = FILES[name]
    print(f"[data] downloading {name}")
    with urllib.request.urlopen(url, timeout=120) as r:
        blob = r.read()
    if hashlib.sha256(blob).hexdigest() != sha:
        raise SystemExit(f"{name}: checksum mismatch, refusing to use it")
    return blob


def clean(df: pd.DataFrame) -> pd.DataFrame:
    """Undo HTML escaping left by scrapers, drop repeats, drop URLs listed as both classes."""
    df = df.assign(url=df["url"].astype(str).map(lambda s: html.unescape(s).strip()))
    df = df[df["url"] != ""]
    both = df.groupby("url")["label"].transform("nunique") > 1
    return df[~both].drop_duplicates("url").reset_index(drop=True)


def fetch(force: bool = False) -> pd.DataFrame:
    if REAL_CSV.exists() and FRESH_TXT.exists() and not force:
        return load()
    DATA.mkdir(exist_ok=True)
    parts = [pd.DataFrame({"url": json.loads(_get(f"pdd_{n}")), "label": y, "source": "pdd"})
             for n, y in (("legitimate", 0), ("phishing", 1))]
    for n in ("esd_balanced", "esd_imbalanced"):
        parts.append(pd.read_excel(io.BytesIO(_get(n))).rename(columns={"URLs": "url", "Labels": "label"}).assign(source="esd"))
    df = clean(pd.concat(parts, ignore_index=True))
    df.to_csv(REAL_CSV, index=False)
    known = set(df["url"])
    fresh = [u for u in _get("fresh").decode("utf-8", "replace").splitlines() if u.strip() and u.strip() not in known]
    FRESH_TXT.write_text("\n".join(dict.fromkeys(u.strip() for u in fresh)) + "\n", encoding="utf-8")
    return df


def load() -> pd.DataFrame:
    if not REAL_CSV.exists():
        raise SystemExit("No real data yet; run: python -m phishguard.realdata")
    return pd.read_csv(REAL_CSV, dtype={"url": str, "label": int, "source": str}, keep_default_na=False)


def domain_of(url: str) -> str:
    try:
        return registered_domain(_normalise(url).host) or url
    except ValueError:
        return url


def grouped_split(urls, y, seed: int = 1):
    """70/15/15 train/val/test indices with no registered domain in two parts.

    Phishing kits reuse one domain for dozens of URLs, so a random split lets a
    model recognise the domain instead of the attack.
    """
    y = np.asarray(y)
    groups = np.array([domain_of(u) for u in urls], dtype=object).astype(str)
    fold = np.empty(len(y), int)
    for k, (_, te) in enumerate(StratifiedGroupKFold(20, shuffle=True, random_state=seed).split(y, y, groups)):
        fold[te] = k
    return np.flatnonzero(fold < 14), np.flatnonzero((fold >= 14) & (fold < 17)), np.flatnonzero(fold >= 17)


if __name__ == "__main__":
    d = fetch()
    print(d.groupby(["source", "label"]).size().to_string())
    print("fresh phishing links:", sum(1 for _ in FRESH_TXT.open(encoding="utf-8")))
