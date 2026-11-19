"""Business email compromise: link-free payment fraud."""
from phishguard.email_analyzer import analyze_email, bec_signals

AUTH_OK = "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n"


def eml(sender, subject, body, reply_to=None):
    rt = f"Reply-To: {reply_to}\n" if reply_to else ""
    return (f"From: {sender}\nTo: accounts@acme.in\n{rt}Subject: {subject}\n{AUTH_OK}\n{body}").encode()


def test_ceo_gift_card_scam():
    r = analyze_email(eml('"Ravi Mehta (CEO)" <ravi.mehta.office@gmail.com>', "Quick favour",
                          "Are you available? I'm in a meeting and can't take calls. I need you to buy 5 Google Play "
                          "gift cards for a client today and send me the codes. Keep this confidential for now."))
    assert r.verdict == "phishing", (r.score, r.content_flags)
    flags = " ".join(r.content_flags)
    assert "gift card request" in flags and "secrecy request" in flags and "personal gmail.com" in flags


def test_invoice_bank_change_from_lookalike_reply_to():
    r = analyze_email(eml("Priya <billing@supplier-co.com>", "Updated bank details for invoice #4471",
                          "Please note our bank details have changed. Kindly process the payment of the outstanding "
                          "invoice to the new account number and IFSC below by today.",
                          reply_to="billing.supplierco@outlook.com"))
    assert r.verdict == "phishing", (r.score, r.content_flags)
    assert any("different or personal mailbox" in f for f in r.content_flags)


def test_payroll_diversion():
    r = analyze_email(eml("Anil Kumar <anil.k.personal@yahoo.com>", "Salary account",
                          "Hi, I changed banks. Can you update my direct deposit details before this month's payroll? "
                          "New account number below."))
    assert r.verdict in ("suspicious", "phishing")
    assert r.components["bec"] >= 0.45


def test_normal_finance_mail_is_not_bec():
    # a real reminder from the supplier's own domain, no change of details, no secrecy
    r = analyze_email(eml("Accounts <accounts@supplier-co.com>", "Invoice #4471",
                          "Hi team, attached is invoice #4471 for October. Payment terms are 30 days as usual. Thanks!"))
    assert r.components["bec"] == 0 and r.verdict == "likely safe"
    # one weak tactic on its own stays low
    flags, risk = bec_signals("Lunch?", "Are you available at 1?", "Sam", "acme.in", False)
    assert risk <= 0.2


def test_title_on_company_domain_is_fine():
    flags, risk = bec_signals("Board pack", "Please review before Friday.", "Meera Iyer, CFO", "acme.in", False)
    assert flags == [] and risk == 0
