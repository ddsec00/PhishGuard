"""Integration and unit tests for ScanService."""

from decimal import Decimal
from pathlib import Path
import tempfile

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings

from analyzer.email_analyzer import EmailAnalyzer
from scanner.models import AnalysisTag, EmailScan, Finding
from scanner.services import ScanService, ScanServiceError


PHISHING_RAW_EMAIL = (
    "From: PayPal Security Alert <security-support@gmail.com>\n"
    "To: target.user@example.com\n"
    "Subject: URGENT: Your PayPal Account Has Been Suspended!\n"
    "Date: Mon, 23 Nov 2026 11:30:00 +0000\n"
    'Content-Type: text/html; charset="utf-8"\n\n'
    "<html><body>\n"
    "<p>Action required immediately: confirm your identity within 24 hours "
    "or your account will be permanently closed.</p>\n"
    "<p>Please enter your password here: "
    '<a href="http://192.168.1.105/paypal-login/verify.html">Verify Now</a></p>\n'
    "</body></html>"
)

SAFE_RAW_EMAIL = (
    "From: Professor Alan Turing <alan.turing@university.edu>\n"
    "To: student@university.edu\n"
    "Subject: OOP Project Review Session\n"
    "Date: Mon, 23 Nov 2026 09:00:00 +0000\n\n"
    "Dear Students,\n"
    "Our project review session will take place this Wednesday at 2:00 PM in Lab 301.\n"
    "Guidelines: https://cs.university.edu/courses/oop/project-guidelines.html\n"
    "Best regards,\nProfessor Alan Turing"
)


class _BrokenAnalyzer:
    def analyze_email(self, raw_email):
        raise RuntimeError("Simulated engine failure")


class ScanServiceTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="service_tester",
            email="service_tester@example.test",
            password="StrongPassword!123",
        )
        self.service = ScanService(analyzer=EmailAnalyzer())

    def test_scan_and_save_pasted_phishing_email_persists_findings_and_tags(self):
        scan = self.service.scan_and_save(
            user=self.user,
            raw_email=PHISHING_RAW_EMAIL,
        )

        self.assertIsInstance(scan, EmailScan)
        self.assertEqual(scan.user, self.user)
        self.assertEqual(scan.classification, EmailScan.Classification.PHISHING)
        self.assertGreaterEqual(scan.risk_score, Decimal("60.00"))
        self.assertEqual(
            scan.subject, "URGENT: Your PayPal Account Has Been Suspended!"
        )
        self.assertIn(
            "http://192.168.1.105/paypal-login/verify.html",
            scan.extracted_urls,
        )
        self.assertGreater(scan.findings.count(), 0)
        self.assertGreater(scan.tags.count(), 0)
        self.assertTrue(
            Finding.objects.filter(scan=scan, indicator_type="ip_address_url").exists()
        )
        self.assertTrue(
            AnalysisTag.objects.filter(
                email_scans=scan, name="Suspicious URL"
            ).exists()
        )

    def test_scan_and_save_pasted_legitimate_email_is_classified_safe(self):
        scan = self.service.scan_and_save(
            user=self.user,
            raw_email=SAFE_RAW_EMAIL,
        )

        self.assertEqual(scan.classification, EmailScan.Classification.SAFE)
        self.assertLess(scan.risk_score, Decimal("30.00"))
        self.assertEqual(scan.subject, "OOP Project Review Session")
        self.assertEqual(scan.findings.count(), 0)

    def test_scan_and_save_uploaded_eml_sample_files(self):
        phishing_sample = (
            Path(settings.BASE_DIR) / "samples" / "phishing" / "sample_suspension.eml"
        )
        legitimate_sample = (
            Path(settings.BASE_DIR) / "samples" / "legitimate" / "sample_meeting.eml"
        )

        with tempfile.TemporaryDirectory() as tmp_media:
            with override_settings(MEDIA_ROOT=tmp_media):
                phish_upload = SimpleUploadedFile(
                    "sample_suspension.eml",
                    phishing_sample.read_bytes(),
                    content_type="message/rfc822",
                )
                phish_scan = self.service.scan_and_save(
                    user=self.user,
                    uploaded_file=phish_upload,
                )
                self.assertEqual(
                    phish_scan.classification, EmailScan.Classification.PHISHING
                )
                self.assertTrue(bool(phish_scan.uploaded_file.name))
                self.assertGreater(phish_scan.findings.count(), 0)

                safe_upload = SimpleUploadedFile(
                    "sample_meeting.eml",
                    legitimate_sample.read_bytes(),
                    content_type="message/rfc822",
                )
                safe_scan = self.service.scan_and_save(
                    user=self.user,
                    uploaded_file=safe_upload,
                )
                self.assertEqual(
                    safe_scan.classification, EmailScan.Classification.SAFE
                )
                self.assertTrue(bool(safe_scan.uploaded_file.name))

    def test_extract_email_content_rejects_invalid_inputs(self):
        with self.assertRaises(ScanServiceError):
            self.service.extract_email_content(raw_email="   ")

        eml = SimpleUploadedFile("msg.eml", b"From: a@b.com\n\nHi")
        with self.assertRaises(ScanServiceError):
            self.service.extract_email_content(
                raw_email="From: a@b.com\n\nHi", uploaded_file=eml
            )

        wrong_ext = SimpleUploadedFile("msg.txt", b"From: a@b.com\n\nHi")
        with self.assertRaises(ScanServiceError):
            self.service.extract_email_content(uploaded_file=wrong_ext)

        empty_eml = SimpleUploadedFile("empty.eml", b"   ")
        with self.assertRaises(ScanServiceError):
            self.service.extract_email_content(uploaded_file=empty_eml)

    def test_unauthenticated_user_cannot_persist_scan(self):
        with self.assertRaises(ScanServiceError):
            self.service.scan_and_save(
                user=AnonymousUser(),
                raw_email=SAFE_RAW_EMAIL,
            )

    def test_analyzer_runtime_exception_is_wrapped_in_scan_service_error(self):
        broken_service = ScanService(analyzer=_BrokenAnalyzer())
        with self.assertRaises(ScanServiceError):
            broken_service.scan_and_save(
                user=self.user,
                raw_email=SAFE_RAW_EMAIL,
            )
        self.assertEqual(EmailScan.objects.count(), 0)

    def test_dashboard_summary_and_filtering_helpers(self):
        safe_scan = self.service.scan_and_save(user=self.user, raw_email=SAFE_RAW_EMAIL)
        phish_scan = self.service.scan_and_save(
            user=self.user, raw_email=PHISHING_RAW_EMAIL
        )

        summary = self.service.get_dashboard_summary(self.user)
        self.assertEqual(summary["total_scans"], 2)
        self.assertEqual(summary["safe_count"], 1)
        self.assertEqual(summary["phishing_count"], 1)
        self.assertEqual(summary["safe_percentage"], 50)
        self.assertEqual(summary["phishing_percentage"], 50)

        filtered, query, cls_filter, sort_by = self.service.filter_user_scans(
            user=self.user,
            query="PayPal",
            classification="Phishing",
            sort_by="risk_desc",
        )
        self.assertEqual(list(filtered), [phish_scan])
        self.assertEqual(query, "PayPal")
        self.assertEqual(cls_filter, "Phishing")
        self.assertEqual(sort_by, "risk_desc")

        ordered_asc, _, _, _ = self.service.filter_user_scans(
            user=self.user, sort_by="risk_asc"
        )
        self.assertEqual(list(ordered_asc), [safe_scan, phish_scan])

        guidance = self.service.build_report_guidance(phish_scan)
        self.assertTrue(guidance["explanation"])
        self.assertGreater(len(guidance["recommendations"]), 0)
