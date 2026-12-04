"""
Comprehensive regression and unit tests for the improved PhishGuard detection engine.

Covers header analysis, authentication states, Received chain & timezone checks,
PSL-aware URL parsing, redirect extraction, Unicode/IDN homographs, brand/identity
correlation, contextual content analysis, cross-analyzer correlation, and false-positive
prevention on legitimate emails.
"""

from analyzer.brand_analyzer import BrandAnalyzer
from analyzer.content_analyzer import ContentAnalyzer
from analyzer.domain_utils import parse_domain
from analyzer.email_analyzer import EmailAnalyzer
from analyzer.email_parser import EmailParser
from analyzer.header_analyzer import HeaderAnalyzer
from analyzer.url_analyzer import URLAnalyzer
from analyzer.url_extractor import URLExtractor


SUPPLIED_2020_PHISHING_EMAIL = """Received: from mail.nnwifi.com ([173.46.174.49]) by [removed] for brad@malware-traffic-analysis.net; Tue, 05 May 2020 13:30:50 +0000 (UTC)
Received: from localhost (localhost [127.0.0.1]) by mail.nnwifi.com (Postfix) with ESMTP id 29423C1D2BF3 for brad@malware-traffic-analysis.net; Tue, 5 May 2020 08:44:33 -0400 (EDT)
Received: from mail.nnwifi.com ([127.0.0.1]) by localhost (mail.nnwifi.com [127.0.0.1]) (amavisd-new, port 10032) with ESMTP id jGWpVa6pJp_9 for brad@malware-traffic-analysis.net; Tue, 5 May 2020 08:44:32 -0400 (EDT)
Received: from localhost (localhost [127.0.0.1]) by mail.nnwifi.com (Postfix) with ESMTP id 58618C1D3543 for brad@malware-traffic-analysis.net; Tue, 5 May 2020 05:58:55 -0400 (EDT)
Received: from mail.nnwifi.com ([127.0.0.1]) by localhost (mail.nnwifi.com [127.0.0.1]) (amavisd-new, port 10026) with ESMTP id ACdB6zUvbNRn for brad@malware-traffic-analysis.net; Tue, 5 May 2020 05:58:55 -0400 (EDT)
Received: from nnwifi.com (94-100-31-27.static.hvvc.us [94.100.31.27]) by mail.nnwifi.com (Postfix) with ESMTPA id 900EBC20064A for brad@malware-traffic-analysis.net; Tue, 5 May 2020 03:20:19 -0400 (EDT)
Date: 05 May 2020 07:58:44 -0700
Subject: =?UTF-8?B?V2FybmluZzogRmluYWwgbm90aWNl?=
From: malware-traffic-analysis.net Support <sues@nnwifi.com>
To: brad@malware-traffic-analysis.net
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Dear brad,</p>
<p>To continue using your address confirm your ownership,</p>
<p><a href="https://servervirto.com.co/ed/trn/update?email=brad@malware-traffic-analysis.net" data-saferedirecturl="http://em.osanewsletter.com/admin/includes/00/update?email=brad@malware-traffic-analysis.net">Confirm ownership</a></p>
<p>admin@malware-traffic-analysis.net setup team.</p>
</body></html>
"""


def test_regression_supplied_2020_phishing_sample():
    """Regression test: supplied May 5, 2020 sample must be classified PHISHING with explainable evidence."""
    result = EmailAnalyzer().analyze_email(SUPPLIED_2020_PHISHING_EMAIL)

    assert result.classification == "Phishing"
    assert result.risk_level == "HIGH"
    assert result.risk_score >= 60.0
    assert result.is_phishing is True

    # URLs extracted accurately (both href and data-saferedirecturl)
    assert "https://servervirto.com.co/ed/trn/update?email=brad@malware-traffic-analysis.net" in result.extracted_urls
    assert "http://em.osanewsletter.com/admin/includes/00/update?email=brad@malware-traffic-analysis.net" in result.extracted_urls

    # Missing authentication headers must be NOT_FOUND, not FAIL
    auth = result.header_findings["authentication"]
    assert auth["spf"]["status"] == "NOT_FOUND"
    assert auth["dkim"]["status"] == "NOT_FOUND"
    assert auth["dmarc"]["status"] == "NOT_FOUND"
    assert auth["has_auth_failure"] is False

    # Explainable findings cover identity, destination, pretext, urgency, timestamp, and correlation
    indicator_names = {f["indicator"] for f in result.explainable_findings}
    assert "sender_identity_mismatch" in indicator_names
    assert "unrelated_url_destination" in indicator_names
    assert "account_verification_pretext" in indicator_names
    assert "urgency_language" in indicator_names
    assert "timestamp_inconsistency" in indicator_names
    assert "cross_analyzer_impersonation_phishing" in indicator_names

    # Every explainable finding includes required metadata
    for finding in result.explainable_findings:
        assert finding["indicator"]
        assert finding["severity"] in ("low", "medium", "high", "critical")
        assert finding["description"]
        assert isinstance(finding["evidence"], list)
        assert finding["source_analyzer"]
        assert finding["score_contribution"] >= 0


def test_psl_domain_parsing_handles_multi_label_suffixes():
    dom1 = parse_domain("servervirto.com.co")
    assert dom1.registrable_domain == "servervirto.com.co"
    assert dom1.public_suffix == "com.co"
    assert dom1.subdomain == ""

    dom2 = parse_domain("portal.mail.example.co.uk")
    assert dom2.registrable_domain == "example.co.uk"
    assert dom2.public_suffix == "co.uk"
    assert dom2.subdomain == "portal.mail"


def test_legitimate_third_party_esp_email_is_safe():
    """Legitimate marketing/service email sent via SendGrid with links to matching brand must stay Safe."""
    raw = (
        "Received: from o1.ptr123.sendgrid.net ([149.72.10.5]) by mx.example.org with ESMTPS; "
        "Mon, 23 Nov 2026 10:01:00 +0000\n"
        "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=bounce@sendgrid.net; "
        "dkim=pass header.d=acmeshop.com; dmarc=pass header.from=acmeshop.com\n"
        "Return-Path: <bounce@sendgrid.net>\n"
        "From: AcmeShop Newsletter <news@acmeshop.com>\n"
        "To: customer@example.org\n"
        "Subject: November Product Digest\n"
        "Date: Mon, 23 Nov 2026 10:00:00 +0000\n"
        'Content-Type: text/html; charset="utf-8"\n\n'
        '<html><body><p>Check out our latest updates at '
        '<a href="https://www.acmeshop.com/releases">AcmeShop Releases</a>.</p>'
        "<p>Contact support@acmeshop.com with questions.</p></body></html>"
    )
    res = EmailAnalyzer().analyze_email(raw)
    assert res.classification == "Safe"
    assert res.risk_score < 30.0


def test_valid_spf_dkim_dmarc_email_is_safe():
    raw = (
        "Received: from mail.university.edu ([198.51.100.10]) by mx.recipient.org; "
        "Mon, 23 Nov 2026 12:00:10 +0000\n"
        "Authentication-Results: mx.recipient.org; spf=pass smtp.mailfrom=dean@university.edu; "
        "dkim=pass header.d=university.edu; dmarc=pass header.from=university.edu\n"
        "From: Dean Office <dean@university.edu>\n"
        "To: student@recipient.org\n"
        "Subject: Fall Semester Calendar\n"
        "Date: Mon, 23 Nov 2026 12:00:00 +0000\n\n"
        "Please review the academic calendar at https://university.edu/calendar.\n"
    )
    res = EmailAnalyzer().analyze_email(raw)
    auth = res.header_findings["authentication"]
    assert auth["spf"]["status"] == "PASS"
    assert auth["spf"]["aligned"] is True
    assert auth["dkim"]["status"] == "PASS"
    assert auth["dkim"]["aligned"] is True
    assert auth["dmarc"]["status"] == "PASS"
    assert res.classification == "Safe"
    assert res.risk_score == 0.0


def test_failed_authentication_headers_are_detected():
    raw = (
        "Authentication-Results: mx.target.org; spf=fail smtp.mailfrom=evil.org; "
        "dkim=fail header.d=bank.com; dmarc=fail header.from=bank.com\n"
        "From: Bank Security <alerts@bank.com>\n"
        "To: user@target.org\n"
        "Subject: Security Check\n"
        "Date: Mon, 23 Nov 2026 12:00:00 +0000\n\n"
        "Please visit https://evil-verify-bank.top/login to confirm your credentials.\n"
    )
    res = EmailAnalyzer().analyze_email(raw)
    auth = res.header_findings["authentication"]
    assert auth["spf"]["status"] == "FAIL"
    assert auth["dkim"]["status"] == "FAIL"
    assert auth["dmarc"]["status"] == "FAIL"
    assert auth["has_auth_failure"] is True
    assert res.classification == "Phishing"
    assert any(f["indicator"] == "auth_failure" for f in res.explainable_findings)


def test_missing_authentication_headers_not_treated_as_failure():
    raw = (
        "From: colleague@partner.org\n"
        "To: employee@company.org\n"
        "Subject: Lunch meeting notes\n"
        "Date: Mon, 23 Nov 2026 11:00:00 +0000\n\n"
        "Hi, here are the notes from our discussion today.\n"
    )
    res = EmailAnalyzer().analyze_email(raw)
    auth = res.header_findings["authentication"]
    assert auth["spf"]["status"] == "NOT_FOUND"
    assert auth["dkim"]["status"] == "NOT_FOUND"
    assert auth["dmarc"]["status"] == "NOT_FOUND"
    assert auth["has_auth_failure"] is False
    assert res.classification == "Safe"
    assert res.risk_score == 0.0


def test_legitimate_account_verification_email_is_safe():
    """Legitimate account verification link to the exact sender domain must NOT be classified as phishing."""
    raw = (
        "Authentication-Results: mx.user.org; spf=pass smtp.mailfrom=noreply@github.com; "
        "dkim=pass header.d=github.com; dmarc=pass header.from=github.com\n"
        "From: GitHub <noreply@github.com>\n"
        "To: developer@user.org\n"
        "Subject: Please verify your email address\n"
        "Date: Mon, 23 Nov 2026 15:00:00 +0000\n\n"
        "Hello,\n"
        "Thanks for signing up! Click below to verify your email address:\n"
        "https://github.com/users/verify?token=99887766\n"
    )
    res = EmailAnalyzer().analyze_email(raw)
    assert res.classification == "Safe"
    assert res.risk_score < 30.0


def test_urgent_language_alone_in_legitimate_email_is_safe():
    """Isolated urgency words in a legitimate internal email must not cause a phishing false positive."""
    raw = (
        "From: manager@company.com\n"
        "To: team@company.com\n"
        "Subject: Urgent: Sprint demo moved to 4 PM\n"
        "Date: Mon, 23 Nov 2026 13:00:00 +0000\n\n"
        "Hi team,\n"
        "Warning: The meeting room changed. Please join on time.\n"
        "Agenda: https://intranet.company.com/sprint-demo\n"
    )
    res = EmailAnalyzer().analyze_email(raw)
    assert res.classification == "Safe"
    assert res.risk_score < 30.0


def test_nested_redirect_and_malformed_html_extraction():
    malformed_html = (
        '<p>Click <a href="https://tracker.example.net/click?redirect=https%3A%2F%2Fevil-login.xyz%2Fauth" '
        'data-saferedirecturl="http://other-redirector.top/go">https://trusted.com</a'
        '<img src="https://cdn.example.net/pixel.png">'
    )
    extractor = URLExtractor()
    extracted = extractor.extract(text="", html=malformed_html)
    urls = [e.url for e in extracted]

    assert "https://tracker.example.net/click?redirect=https%3A%2F%2Fevil-login.xyz%2Fauth" in urls
    assert "https://evil-login.xyz/auth" in urls
    assert "http://other-redirector.top/go" in urls
    assert "https://cdn.example.net/pixel.png" in urls

    url_analysis = URLAnalyzer().analyze(extracted)
    summary = url_analysis["indicator_summary"]
    assert summary.get("nested_redirect_url", 0) >= 1
    assert summary.get("redirect_destination_mismatch", 0) >= 1


def test_unicode_idn_homograph_detection():
    # Cyrillic 'а' (\u0430) disguised inside paypal domain
    homograph_url = "https://payp\u0430l.com/login"
    res = URLAnalyzer().analyze_single_url(homograph_url)
    assert res["is_suspicious"] is True
    assert any(i["rule"] == "homograph_domain" for i in res["indicators"])

    # Punycode representation of Cyrillic 'а' in paypаl -> xn--pypal-4ve.com
    puny_res = URLAnalyzer().analyze_single_url("https://xn--pypal-4ve.com/signin")
    assert any(i["rule"] in ("homograph_domain", "idn_domain") for i in puny_res["indicators"])


def test_timezone_consistent_headers_not_flagged():
    """Date in -0500 matching Received in +0000 at the exact same UTC instant must be consistent."""
    raw = (
        "Received: from mail.sender.com ([203.0.113.5]) by mx.receiver.com; "
        "Tue, 05 May 2020 15:00:10 +0000 (UTC)\n"
        "Date: Tue, 05 May 2020 10:00:00 -0500\n"
        "From: sender@sender.com\n"
        "To: user@receiver.com\n\n"
        "Timezone test.\n"
    )
    parsed = EmailParser().parse(raw)
    hdr_res = HeaderAnalyzer().analyze(parsed)
    assert hdr_res["timestamp_analysis"]["is_consistent"] is True
    assert not any(f["rule"] == "timestamp_inconsistency" for f in hdr_res["findings"])


def test_timestamp_inconsistency_detected_across_timezones():
    """Date header 2 hours in the future compared to final Received UTC must be flagged."""
    raw = (
        "Received: from mail.sender.com ([203.0.113.5]) by mx.receiver.com; "
        "Tue, 05 May 2020 12:00:00 +0000 (UTC)\n"
        "Date: Tue, 05 May 2020 07:00:00 -0700\n"  # 14:00 UTC -> 2 hours ahead of delivery!
        "From: sender@sender.com\n"
        "To: user@receiver.com\n\n"
        "Future date test.\n"
    )
    parsed = EmailParser().parse(raw)
    hdr_res = HeaderAnalyzer().analyze(parsed)
    assert hdr_res["timestamp_analysis"]["is_consistent"] is False
    assert any(f["rule"] == "timestamp_inconsistency" for f in hdr_res["findings"])


def test_localhost_amavis_hops_not_flagged_as_suspicious():
    """Normal localhost/amavisd-new internal relays should not produce false infrastructure alerts."""
    raw = (
        "Received: from localhost (localhost [127.0.0.1]) by mail.company.com (Postfix) with ESMTP; "
        "Tue, 5 May 2020 08:44:33 -0400 (EDT)\n"
        "Received: from mail.company.com ([127.0.0.1]) by localhost (mail.company.com [127.0.0.1]) (amavisd-new, port 10032); "
        "Tue, 5 May 2020 08:44:32 -0400 (EDT)\n"
        "From: info@company.com\n"
        "To: user@company.com\n"
        "Date: Tue, 5 May 2020 08:44:30 -0400\n\n"
        "Normal internal mail.\n"
    )
    parsed = EmailParser().parse(raw)
    hdr_res = HeaderAnalyzer().analyze(parsed)
    assert hdr_res["received_summary"]["internal_hop_count"] == 2
    assert hdr_res["received_summary"]["external_hop_count"] == 0
    assert len(hdr_res["findings"]) == 0


def test_suspicious_display_name_and_multiple_urls_correlation():
    raw = (
        "From: \"support@corp-portal.com\" <random@unrelated-host.net>\n"
        "To: employee@corp-portal.com\n"
        "Subject: Action required: Confirm ownership\n"
        "Date: Mon, 23 Nov 2026 10:00:00 +0000\n"
        'Content-Type: text/html; charset="utf-8"\n\n'
        "<p>To continue using your address confirm your ownership.</p>"
        '<p><a href="https://first-phish.xyz/login">Login</a> '
        '<a href="https://second-phish.top/update">Update</a></p>'
    )
    res = EmailAnalyzer().analyze_email(raw)
    assert len(res.extracted_urls) == 2
    assert res.classification == "Phishing"
    assert BrandAnalyzer().analyze(
        {"parsed_email": EmailParser().parse(raw), "url_findings": res.url_findings}
    )["three_way_identity_mismatch"] is True
    assert ContentAnalyzer().analyze(EmailParser().parse(raw))["has_social_engineering_pretext"] is True
