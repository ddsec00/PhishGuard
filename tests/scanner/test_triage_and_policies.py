"""Tests for LinkScan persistence, DomainPolicy enforcement, and User-to-Admin triage."""

from decimal import Decimal

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from scanner.models import BaseScan, DomainPolicy, EmailScan, Finding, LinkScan
from scanner.services import ScanService


SAFE_EMAIL = (
    "From: Notice <notice@sketchy-example.xyz>\n"
    "To: student@university.edu\n"
    "Subject: Newsletter update\n"
    "Date: Mon, 23 Nov 2026 09:00:00 +0000\n\n"
    "Please visit https://sketchy-example.xyz/news for details.\n"
)


class TriageAndPolicyTests(TestCase):
    def setUp(self):
        user_model = get_user_model()
        self.regular_user = user_model.objects.create_user(
            username="regular_student",
            email="student@example.test",
            password="StrongPassword!123",
        )
        self.other_user = user_model.objects.create_user(
            username="other_student",
            email="other@example.test",
            password="StrongPassword!123",
        )
        self.admin_user = user_model.objects.create_user(
            username="sec_admin",
            email="admin@example.test",
            password="StrongPassword!123",
            is_staff=True,
        )
        self.service = ScanService()

    def test_models_inherit_from_abstract_base_scan(self):
        self.assertTrue(issubclass(EmailScan, BaseScan))
        self.assertTrue(issubclass(LinkScan, BaseScan))
        self.assertTrue(BaseScan._meta.abstract)

    def test_scan_link_uses_oop_analyzer_and_persists_link_scan(self):
        self.client.force_login(self.regular_user)
        response = self.client.post(
            reverse("scanner:scan_link"),
            {"url": "http://192.168.1.105/paypal-login/verify.html"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "scanner/link_result.html")

        saved = LinkScan.objects.get(user=self.regular_user)
        self.assertEqual(saved.classification, LinkScan.Classification.PHISHING)
        self.assertGreaterEqual(saved.risk_score, Decimal("60.00"))
        self.assertGreater(len(saved.findings), 0)

        history_resp = self.client.get(reverse("scanner:link_history"))
        self.assertEqual(history_resp.status_code, 200)
        self.assertContains(history_resp, "192.168.1.105")

    def test_regular_user_cannot_access_admin_triage_views(self):
        scan = self.service.scan_and_save(user=self.regular_user, raw_email=SAFE_EMAIL)
        self.client.force_login(self.regular_user)

        triage_resp = self.client.get(reverse("scanner:admin_triage"))
        self.assertEqual(triage_resp.status_code, 403)

        review_resp = self.client.get(
            reverse("scanner:review_scan", kwargs={"pk": scan.pk})
        )
        self.assertEqual(review_resp.status_code, 403)

    def test_end_to_end_escalation_review_and_domain_policy_enforcement(self):
        # 1. Regular user scans a message and escalates it to Security Admins
        self.client.force_login(self.regular_user)
        scan = self.service.scan_and_save(user=self.regular_user, raw_email=SAFE_EMAIL)

        report_resp = self.client.post(
            reverse("scanner:report_scan", kwargs={"pk": scan.pk}),
            {"report_reason": "Looks like an impersonated newsletter."},
            follow=True,
        )
        self.assertEqual(report_resp.status_code, 200)
        scan.refresh_from_db()
        self.assertEqual(scan.review_status, EmailScan.ReviewStatus.PENDING_REVIEW)
        self.assertEqual(scan.report_reason, "Looks like an impersonated newsletter.")

        # Another regular user cannot escalate someone else's scan
        self.client.force_login(self.other_user)
        forbidden_report = self.client.post(
            reverse("scanner:report_scan", kwargs={"pk": scan.pk}),
            {"report_reason": "Unauthorized"},
        )
        self.assertEqual(forbidden_report.status_code, 404)

        # 2. Security Admin sees it in triage queue, confirms phishing, and blocks sender domain
        self.client.force_login(self.admin_user)
        triage_resp = self.client.get(reverse("scanner:admin_triage"))
        self.assertEqual(triage_resp.status_code, 200)
        self.assertContains(triage_resp, "Newsletter update")

        review_resp = self.client.post(
            reverse("scanner:review_scan", kwargs={"pk": scan.pk}),
            {
                "decision": EmailScan.ReviewStatus.CONFIRMED_PHISHING,
                "admin_verdict_note": "Confirmed malicious campaign; domain blocked.",
                "block_sender_domain": "on",
            },
            follow=True,
        )
        self.assertEqual(review_resp.status_code, 200)
        scan.refresh_from_db()
        self.assertEqual(scan.review_status, EmailScan.ReviewStatus.CONFIRMED_PHISHING)
        self.assertEqual(scan.reviewed_by, self.admin_user)
        self.assertTrue(
            DomainPolicy.objects.filter(
                domain="sketchy-example.xyz",
                policy_type=DomainPolicy.PolicyType.BLOCKED,
                is_active=True,
            ).exists()
        )

        # 3. Regular user sees the Security Admin verdict on their report detail page
        self.client.force_login(self.regular_user)
        detail_resp = self.client.get(
            reverse("scanner:scan_detail", kwargs={"pk": scan.pk})
        )
        self.assertContains(detail_resp, "Confirmed Phishing")
        self.assertContains(detail_resp, "Confirmed malicious campaign; domain blocked.")

        # 4. Future scans by ANY user hitting that blocked domain automatically flag it
        second_scan = self.service.scan_and_save(
            user=self.other_user, raw_email=SAFE_EMAIL
        )
        self.assertTrue(
            Finding.objects.filter(
                scan=second_scan, indicator_type="admin_blocked_domain"
            ).exists()
        )
        self.assertGreaterEqual(second_scan.risk_score, Decimal("50.00"))

        blocked_link = self.service.analyze_and_save_link(
            self.other_user, "https://sketchy-example.xyz/login"
        )
        self.assertEqual(blocked_link.policy_match, DomainPolicy.PolicyType.BLOCKED)
        self.assertEqual(blocked_link.classification, LinkScan.Classification.PHISHING)
