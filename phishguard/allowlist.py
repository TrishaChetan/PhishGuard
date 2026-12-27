"""Trusted-domain allow-list.

Every organisation has domains it fully trusts (its own site, SSO provider,
intranet) whose long tokenised URLs can look "phishy" to a model. Listing them
here stops those false positives.

Matching is on the *registered domain* only, so allow-listing ``example.com``
trusts ``login.example.com`` but NOT ``example.com.evil.xyz`` or
``example-login.com``.

Sources (merged):
  * ``PHISHGUARD_ALLOWLIST``       — comma-separated domains
  * ``PHISHGUARD_ALLOWLIST_FILE``  — path to a file, one domain per line (# comments)
  * ``allowlist.txt`` in the project root, if it exists
  * an explicit path passed to :func:`load_allowlist` (CLI ``--allowlist``)
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import unquote

from .url_features import _is_ip, _normalise, registered_domain

# Official domains of the brands PhishGuard protects. Real sign-in pages look like
# phishing to a URL model (brand + "signin" + "account"), so they are recognised by
# domain instead. Only sites where strangers can't publish pages belong here:
# google.com, github.com, dropbox.com or facebook.com links still go through the model.
OFFICIAL_DOMAINS = frozenset({
    "paypal.com", "apple.com", "netflix.com", "chase.com", "wellsfargo.com", "bankofamerica.com",
    "hdfcbank.com", "icicibank.com", "onlinesbi.sbi", "sbi.co.in", "paytm.com", "phonepe.com", "flipkart.com",
    "amazon.com", "amazon.in",
})
OFFICIAL_HOSTS = frozenset({"accounts.google.com", "myaccount.google.com"})

DEFAULT_FILE = Path(__file__).resolve().parent.parent / "allowlist.txt"


def _clean(entry: str) -> str | None:
    entry = entry.split("#", 1)[0].strip().lower()
    if not entry:
        return None
    entry = re.sub(r"^[a-z][a-z0-9+.-]*://", "", entry).split("/")[0].split(":")[0]
    entry = entry.lstrip("*.").removeprefix("www.")
    return registered_domain(entry) if "." in entry else None


def parse_entries(lines) -> set[str]:
    return {d for d in (_clean(l) for l in lines) if d}


def load_allowlist(path: str | Path | None = None) -> set[str]:
    domains: set[str] = set()
    env = os.getenv("PHISHGUARD_ALLOWLIST")
    if env:
        domains |= parse_entries(env.split(","))
    files = [os.getenv("PHISHGUARD_ALLOWLIST_FILE"), path]
    if DEFAULT_FILE.exists():
        files.append(DEFAULT_FILE)
    for f in files:
        if f and Path(f).exists():
            domains |= parse_entries(Path(f).read_text(encoding="utf-8").splitlines())
    return domains


def official(url: str) -> str | None:
    """Official brand domain the URL belongs to, or None."""
    u = _normalise(url)
    if "://" in unquote(unquote(u.path + "?" + u.query)):    # carries another URL: may be an open redirect
        return None
    if u.host in OFFICIAL_HOSTS or (u.host in ("google.com", "www.google.com") and u.path in ("", "/", "/search")):
        return u.host
    dom = registered_domain(u.host)
    return dom if dom in OFFICIAL_DOMAINS else None


def match(url: str, allowlist: set[str]) -> str | None:
    """Return the trusted domain the URL belongs to (yours, or a brand's official one), or None."""
    host = _normalise(url).host
    if not host or _is_ip(host):
        return None
    dom = registered_domain(host)
    return dom if dom in (allowlist or ()) else official(url)
