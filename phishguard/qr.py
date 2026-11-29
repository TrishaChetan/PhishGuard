"""QR-code phishing ("quishing"): links hidden inside images.

Email filters scan the links they can read. Put the link in a QR code and there
is nothing to read, so the mail arrives, and the victim opens it on a phone,
outside the company's web proxy. PhishGuard decodes QR codes in image
attachments, inline (cid:) images and data: images in the HTML body, and feeds
the URLs to the same URL model as every other link.

Decoding uses OpenCV (``pip install opencv-python-headless``). Without it,
:func:`available` is False and the analyser still flags mails that ask you to
scan a code, but can't read the link.
"""
from __future__ import annotations

import base64
import re

try:  # optional: ~80 MB, so a missing install degrades instead of failing
    import cv2
    import numpy as np
except ImportError:  # pragma: no cover - exercised only without OpenCV
    cv2 = None
    np = None

IMAGE_EXT = re.compile(r"\.(png|jpe?g|gif|bmp|webp|tiff?)$", re.I)
DATA_IMG = re.compile(r"""src\s*=\s*["']?data:image/(?:png|jpe?g|gif|bmp|webp);base64,([A-Za-z0-9+/=\s]+)""", re.I)
SCAN_ME = re.compile(
    r"\bscan\b.{0,40}\b(qr|code|barcode)\b|\b(qr|code)\b.{0,30}\b(scan|camera|phone)\b|\bqr[- ]?code\b", re.I | re.S)
MAX_BYTES = 8_000_000


def available() -> bool:
    return cv2 is not None


def decode(image: bytes) -> list[str]:
    """Every QR payload in an image (empty if none, unreadable, or no OpenCV)."""
    if cv2 is None or not image or len(image) > MAX_BYTES:
        return []
    arr = cv2.imdecode(np.frombuffer(image, np.uint8), cv2.IMREAD_COLOR)
    if arr is None:
        return []
    det = cv2.QRCodeDetector()
    found: list[str] = []
    # Phishing QR codes are often small inside a big "document" image, or
    # low-contrast; try the image as is, then upscaled and as clean black/white.
    gray = cv2.cvtColor(arr, cv2.COLOR_BGR2GRAY)
    attempts = [arr]
    if max(gray.shape) < 1000:
        attempts.append(cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_NEAREST))
    attempts.append(cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1])
    for img in attempts:
        try:
            ok, texts, _, _ = det.detectAndDecodeMulti(img)
        except cv2.error:
            ok, texts = False, ()
        if not ok or not any(texts):
            try:
                text, _, _ = det.detectAndDecode(img)
            except cv2.error:
                text = ""
            texts = (text,)
        for t in texts:
            if t and t not in found:
                found.append(t)
        if found:
            break
    return found


def data_images(html: str) -> list[bytes]:
    """Images embedded in HTML as data: URIs."""
    out = []
    for m in DATA_IMG.finditer(html or ""):
        try:
            out.append(base64.b64decode(re.sub(r"\s+", "", m.group(1)), validate=False))
        except (ValueError, base64.binascii.Error):
            continue
    return out


def as_url(payload: str) -> str | None:
    """The link in a QR payload, if it is one (URL, bare www., or a URLTO:/MEBKM: wrapper)."""
    p = payload.strip()
    m = re.search(r"(https?://[^\s\"'<>]+)", p, re.I)
    if m:
        return m.group(1)
    m = re.match(r"^(?:urlto:|mebkm:.*?url:)?(www\.[^\s;]+)", p, re.I)
    if m:
        return "http://" + m.group(1)
    return None


def asks_to_scan(text: str) -> bool:
    return bool(SCAN_ME.search(text or ""))
