"""QR-code phishing (quishing): links hidden in images."""
import base64
import io
from email.message import EmailMessage
from pathlib import Path

import pytest

from phishguard import qr
from phishguard.email_analyzer import analyze_email

qrcode = pytest.importorskip("qrcode")
pytest.importorskip("cv2")

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def scorer(url):
    return (0.9 if ".top" in url or "evil" in url else 0.05), []


def png(data: str, box=6) -> bytes:
    b = io.BytesIO()
    qrcode.make(data, box_size=box, border=2).save(b, format="PNG")
    return b.getvalue()


def mail(body_html=None, text="Hello", attach=None, to="sam@example.com"):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "IT <it@example.com>", to, "Notice"
    m["Authentication-Results"] = "mx; spf=pass; dkim=pass; dmarc=pass"
    m.set_content(text)
    if body_html:
        m.add_alternative(body_html, subtype="html")
    for name, data in attach or []:
        m.add_attachment(data, maintype="image", subtype="png", filename=name)
    return bytes(m)


def test_decode_and_payload_forms():
    assert qr.decode(png("https://evil.example/login")) == ["https://evil.example/login"]
    assert qr.decode(b"not an image") == [] and qr.decode(b"") == []
    assert qr.as_url("URLTO:www.evil.example/x") == "http://www.evil.example/x"
    assert qr.as_url("WIFI:S:office;T:WPA;P:secret;;") is None
    assert qr.asks_to_scan("please scan the code below with your phone")
    assert not qr.asks_to_scan("we will scan your documents")


def test_sample_quishing_email():
    r = analyze_email((SAMPLES / "quishing.eml").read_bytes(), url_scorer=scorer)
    assert r.verdict == "phishing"
    qr_link = [x for x in r.url_results if x.get("source")]
    assert qr_link and qr_link[0]["url"].startswith("https://m1crosoft-authenticator.top/")
    assert qr_link[0]["source"] == "QR code in inline image mfa-qr"
    assert any("quishing" in f for f in r.content_flags)
    assert any("carries your email address" in f for f in r.content_flags)   # base64 of the recipient


def test_qr_in_attachment_and_data_uri():
    r = analyze_email(mail(text="Scan the QR code to sign the document", attach=[("doc.png", png("https://sign.evil.top/d"))]),
                      url_scorer=scorer)
    assert [x["source"] for x in r.url_results] == ["QR code in doc.png"]
    assert r.components["urls"] == 0.9 and r.verdict != "likely safe"
    data = base64.b64encode(png("https://pay.evil.top/?e=sam@example.com")).decode()
    r = analyze_email(mail(body_html=f'<p>Scan to pay</p><img src="data:image/png;base64,{data}">'), url_scorer=scorer)
    assert r.url_results[0]["source"] == "QR code in an image embedded in the email body"
    assert any("carries your email address" in f for f in r.content_flags)


def test_plain_images_and_harmless_qr_stay_quiet():
    from PIL import Image
    b = io.BytesIO()
    Image.new("RGB", (120, 80), "white").save(b, format="PNG")
    r = analyze_email(mail(text="Photos from the team lunch", attach=[("lunch.png", b.getvalue())]), url_scorer=scorer)
    assert r.url_results == [] and not any("QR" in f for f in r.content_flags)
    r = analyze_email(mail(text="Guest Wi-Fi details attached", attach=[("wifi.png", png("WIFI:S:guest;T:WPA;P:x;;"))]),
                      url_scorer=scorer)
    assert r.url_results == [] and r.verdict == "likely safe"


def test_asks_to_scan_without_readable_code(monkeypatch):
    monkeypatch.setattr(qr, "decode", lambda data: [])
    r = analyze_email(mail(text="Scan the QR code with your phone to keep access", attach=[("x.png", b"\x89PNG")]),
                      url_scorer=scorer)
    assert any(f.startswith("Asks you to scan a QR code") for f in r.content_flags)
