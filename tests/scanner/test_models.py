from decimal import Decimal

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.test import TestCase

from scanner.models import AnalysisTag, EmailScan, Finding


class EmailScanModelTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="analyst",
            email="analyst@example.test",
            password="not-a-real-password",
        )

    def build_scan(self, **overrides):
        values = {
            "user": self.user,
            "sender": "alerts@example.test",
            "subject": "Account notice",
            "raw_email": "From: alerts@example.test\nSubject: Account notice\n\nPlease review.",
            "classification": EmailScan.Classification.SUSPICIOUS,
            "risk_score": Decimal("62.50"),
        }
        values.update(overrides)
        return EmailScan(**values)

    def test_create_email_scan_and_user_relationship(self):
        scan = self.build_scan()
        scan.save()

        self.assertEqual(scan.user, self.user)
        self.assertEqual(list(self.user.email_scans.all()), [scan])
        self.assertIsNotNone(scan.created_at)
        self.assertEqual(str(scan), "Account notice — Suspicious")

    def test_findings_are_related_to_scan_in_risk_order(self):
        scan = self.build_scan()
        scan.save()
        high_risk = Finding.objects.create(
            scan=scan,
            indicator_type="Credential request",
            description="The message requests a password.",
            risk_points=35,
        )
        low_risk = Finding.objects.create(
            scan=scan,
            indicator_type="Urgent language",
            description="The message pressures the recipient to act.",
            risk_points=10,
        )

        self.assertEqual(list(scan.findings.all()), [high_risk, low_risk])
        self.assertEqual(high_risk.scan, scan)
        self.assertEqual(str(high_risk), "Credential request (+35pts)")

    def test_analysis_tags_have_many_to_many_relationship(self):
        scan = self.build_scan()
        scan.save()
        suspicious_url = AnalysisTag.objects.create(name="Suspicious URL")
        urgent_language = AnalysisTag.objects.create(name="Urgent Language")
        scan.tags.add(suspicious_url, urgent_language)

        self.assertSetEqual(
            set(scan.tags.all()), {suspicious_url, urgent_language}
        )
        self.assertEqual(list(suspicious_url.email_scans.all()), [scan])
        self.assertEqual(str(suspicious_url), "Suspicious URL")

    def test_risk_score_validation_rejects_values_outside_zero_to_one_hundred(self):
        for score in (Decimal("-0.01"), Decimal("100.01")):
            with self.subTest(score=score):
                scan = self.build_scan(risk_score=score)
                with self.assertRaises(ValidationError) as raised:
                    scan.full_clean()
                self.assertIn("risk_score", raised.exception.message_dict)

    def test_database_rejects_risk_score_outside_zero_to_one_hundred(self):
        for score in (Decimal("-0.01"), Decimal("100.01")):
            with self.subTest(score=score):
                with self.assertRaises(IntegrityError):
                    with transaction.atomic():
                        self.build_scan(risk_score=score).save()

    def test_classification_validation_rejects_unknown_values(self):
        scan = self.build_scan(classification="Malware")
        with self.assertRaises(ValidationError) as raised:
            scan.full_clean()
        self.assertIn("classification", raised.exception.message_dict)

    def test_database_rejects_unknown_classification(self):
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                self.build_scan(classification="Malware").save()

    def test_scan_requires_content_or_uploaded_file(self):
        scan = self.build_scan(raw_email="  ")
        with self.assertRaises(ValidationError) as raised:
            scan.full_clean()
        self.assertIn("raw_email", raised.exception.message_dict)

    def test_database_rejects_scan_without_content_or_uploaded_file(self):
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                self.build_scan(raw_email="").save()

    def test_finding_required_fields_reject_empty_strings(self):
        scan = self.build_scan()
        scan.save()
        finding = Finding(
            scan=scan,
            indicator_type="",
            description="",
            risk_points=0,
        )

        with self.assertRaises(ValidationError) as raised:
            finding.full_clean()
        self.assertIn("indicator_type", raised.exception.message_dict)
        self.assertIn("description", raised.exception.message_dict)
