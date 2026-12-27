"""Real-data handling, evasion resistance and official-domain recognition. No download needed."""
import numpy as np
import pandas as pd
import pytest

from phishguard import allowlist, dataset, realdata
from phishguard.model import HybridURLModel, canonical


@pytest.mark.parametrize("url, bare", [
    ("https://www.paypa1.com/Login", "paypa1.com/Login"), ("http://paypa1.com", "paypa1.com"),
    ("hxxps://www2.evil[.]com/x", "evil.com/x"), ("evil.com/?u=https://www.a.com", "evil.com/?u=https://www.a.com"),
    ("https://wwwpaypal.com", "wwwpaypal.com"),
])
def test_canonical(url, bare):
    assert canonical(url) == bare


def test_free_prefix_does_not_change_the_score():
    df = dataset.generate(800, seed=5)
    m = HybridURLModel().fit(df.url, df.label)
    p = m.predict_proba(["http://paypa1-secure.xyz/login", "https://www.paypa1-secure.xyz/login", "paypa1-secure.xyz/login"])
    assert np.allclose(p, p[0])


@pytest.mark.parametrize("url, expected", [
    ("https://www.paypal.com/signin", "paypal.com"), ("https://www.google.com/search?q=x", "google.com"),
    ("https://www.google.com", "google.com"), ("https://www.amazon.in/gp/cart/view.html", "amazon.in"),
    ("https://paypal.com.evil.xyz/signin", None), ("https://paypal.com@evil.xyz/", None), ("https://paypa1.com", None),
    ("https://evil.xyz/paypal.com", None),
    ("https://www.paypal.com/r?to=https%3A%2F%2Fevil.xyz", None),      # possible open redirect
    ("https://www.google.com/url?q=https://evil.xyz", None), ("https://www.google.com/amp/s/evil.xyz", None),
    ("https://sites.google.com/view/paypal-login", None), ("https://docs.google.com/forms/d/1", None),   # anyone can publish here
])
def test_official_domains(url, expected):
    got = allowlist.match(url, set())
    assert (got and got.removeprefix("www.")) == expected


def test_clean_unescapes_and_drops_conflicts():
    df = pd.DataFrame({"url": ["http://a.com/?x=1&amp;y=2", "http://a.com/?x=1&y=2", "http://b.com", "http://b.com", " "],
                       "label": [1, 1, 0, 1, 0]})
    assert realdata.clean(df).url.tolist() == ["http://a.com/?x=1&y=2"]


def test_split_shares_no_domain():
    urls = [f"http://s{j}.site{i}.com/{j}" for i in range(200) for j in range(4)]
    parts = realdata.grouped_split(urls, [i % 2 for i in range(200) for _ in range(4)])
    doms = [{realdata.domain_of(urls[k]) for k in p} for p in parts]
    assert sum(map(len, parts)) == 800 and not (doms[0] & doms[1] or doms[0] & doms[2] or doms[1] & doms[2])
    assert all(doms)
