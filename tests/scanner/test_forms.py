from decimal import Decimal

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings

from scanner.forms import ScanReportEditForm, ScanSubmissionForm
from scanner.models import EmailScan


class ScanSubmissionFormTests(TestCase):
    def test_accepts_pasted_email_content(self):
        form = ScanSubmissionForm(
            data={"raw_email": "From: sender@example.test\n\nHello."}
        )

        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.cleaned_data["raw_email"], "From: sender@example.test\n\nHello.")
        self.assertIsNone(form.cleaned_data["eml_file"])

    def test_accepts_nonempty_eml_upload(self):
        uploaded_file = SimpleUploadedFile(
            "message.eml", b"From: sender@example.test\n\nHello."
        )
        form = ScanSubmissionForm(data={}, files={"eml_file": uploaded_file})

        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.cleaned_data["eml_file"].name, "message.eml")

    def test_rejects_empty_submission(self):
        form = ScanSubmissionForm(data={})

        self.assertFalse(form.is_valid())
        self.assertIn("Provide either pasted email content or one .eml file.", str(form.errors))

    def test_rejects_pasted_content_and_upload_together(self):
        uploaded_file = SimpleUploadedFile("message.eml", b"email content")
        form = ScanSubmissionForm(
            data={"raw_email": "From: sender@example.test\n\nHello."},
            files={"eml_file": uploaded_file},
        )

        self.assertFalse(form.is_valid())
        self.assertIn("Choose pasted email content or one .eml file, not both.", str(form.errors))

    def test_rejects_file_with_wrong_extension(self):
        uploaded_file = SimpleUploadedFile("message.txt", b"email content")
        form = ScanSubmissionForm(data={}, files={"eml_file": uploaded_file})

        self.assertFalse(form.is_valid())
        self.assertIn("Upload an email file with the .eml extension.", str(form.errors))

    def test_rejects_empty_eml_upload(self):
        uploaded_file = SimpleUploadedFile("empty.eml", b"")
        form = ScanSubmissionForm(data={}, files={"eml_file": uploaded_file})

        self.assertFalse(form.is_valid())
        self.assertIn("The .eml file cannot be empty.", str(form.errors))

    @override_settings(MAX_EMAIL_UPLOAD_SIZE=10)
    def test_rejects_upload_over_configured_size_limit(self):
        uploaded_file = SimpleUploadedFile("large.eml", b"x" * 11)
        form = ScanSubmissionForm(data={}, files={"eml_file": uploaded_file})

        self.assertFalse(form.is_valid())
        self.assertIn("The .eml file must be no larger than 10 bytes.", str(form.errors))


class ScanReportEditFormTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="owner",
            email="owner@example.test",
            password="test-password-123",
        )
        self.scan = EmailScan.objects.create(
            user=self.user,
            raw_email="From: sender@example.test\n\nHello.",
            sender="sender@example.test",
            subject="Test message",
            classification=EmailScan.Classification.PHISHING,
            risk_score=Decimal("91.00"),
        )

    def test_owner_can_edit_notes_only(self):
        form = ScanReportEditForm(
            data={
                "notes": "Reported to the security team.",
                "risk_score": "0",
                "classification": EmailScan.Classification.SAFE,
                "sender": "changed@example.test",
            },
            instance=self.scan,
            user=self.user,
        )

        self.assertEqual(set(form.fields), {"notes"})
        self.assertTrue(form.is_valid(), form.errors)
        updated_scan = form.save()
        updated_scan.refresh_from_db()

        self.assertEqual(updated_scan.notes, "Reported to the security team.")
        self.assertEqual(updated_scan.risk_score, Decimal("91.00"))
        self.assertEqual(updated_scan.classification, EmailScan.Classification.PHISHING)
        self.assertEqual(updated_scan.sender, "sender@example.test")

    def test_form_rejects_another_users_scan(self):
        another_user = get_user_model().objects.create_user(
            username="other",
            email="other@example.test",
            password="test-password-123",
        )
        form = ScanReportEditForm(
            data={"notes": "Attempted edit."},
            instance=self.scan,
            user=another_user,
        )

        self.assertFalse(form.is_valid())
        self.assertTrue(form.non_field_errors())

    def test_form_rejects_anonymous_user(self):
        from django.contrib.auth.models import AnonymousUser

        form = ScanReportEditForm(
            data={"notes": "Attempted edit."},
            instance=self.scan,
            user=AnonymousUser(),
        )

        self.assertFalse(form.is_valid())
        self.assertTrue(form.non_field_errors())
