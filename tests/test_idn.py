import pytest

from phishguard.url_features import extract, idn_spoof


@pytest.mark.parametrize("url, unicode_form, brand", [
    ("https://аpple.com/id", "аpple.com", "apple"),              # one Cyrillic letter
    ("https://xn--pple-43d.com/login", "аpple.com", "apple"),     # same, punycode form
    ("https://xn--80ak6aa92e.com", "аррӏе.com", "apple"),         # all-Cyrillic look-alike
    ("https://раураl.com/signin", "раураl.com", "paypal"),
    ("https://gооgle-login.xyz", "gооgle-login.xyz", "google"),   # brand inside a longer name
])
def test_brand_homographs(url, unicode_form, brand):
    s = idn_spoof(url)
    assert s["unicode"] == unicode_form and s["brand"] == brand


@pytest.mark.parametrize("url", ["https://xn--mnchen-3ya.de", "https://bücher.de", "https://例え.jp"])
def test_legitimate_idn_not_flagged(url):
    s = idn_spoof(url)
    assert s["brand"] is None and s["mixed_scripts"] is False


def test_ascii_domains_skip_and_feature():
    assert idn_spoof("https://apple.com") is None
    assert extract("https://аpple.com")["has_punycode"] == 1   # raw unicode now counts too
    assert extract("https://apple.com")["has_punycode"] == 0


def test_model_forces_phishing_for_brand_homograph():
    from phishguard.model import DEFAULT_MODEL_PATH, HybridURLModel
    if not DEFAULT_MODEL_PATH.exists():
        pytest.skip("model not trained")
    m = HybridURLModel.load()
    r = m.analyse("https://аpple.com/account")
    assert r["verdict"] == "phishing" and r["idn"]["brand"] == "apple"
    assert r["reasons"][0].startswith("Look-alike domain")
