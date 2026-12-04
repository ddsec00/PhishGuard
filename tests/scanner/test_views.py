"""End-to-end view, routing, authentication, and authorization tests for scanner."""

from decimal import Decimal
import tempfile

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse

from scanner.models import EmailScan


PHISHING_EMAIL_TEXT = (
    "From: PayPal Security <security-alert@gmail.com>\n"
    "To: victim@example.com\n"
    "Subject: Urgent: Verify your PayPal account now\n"
    "Date: Mon, 23 Nov 2026 11:15:00 +0000\n"
    'Content-Type: text/html; charset="utf-8"\n\n'
    "<html><body>"
    "<p>Your account will be suspended within 24 hours.</p>"
    "<p>Enter your password immediately at "
    '<a href="http://192.168.1.200/paypal.php">Verify Account</a>.</p>'
    "</body></html>"
)

SAFE_EMAIL_TEXT = (
    "From: advisor@university.edu\n"
    "To: student@university.edu\n"
    "Subject: Weekly Lab Schedule\n"
    "Date: Mon, 23 Nov 2026 09:00:00 +0000\n\n"
    "Hello,\nPlease check https://cs.university.edu/schedule for room updates.\n"
)


class ScannerViewsTests(TestCase):
    def setUp(self):
        user_model = get_user_model()
        self.password = "StrongPass!2026"
        self.user = user_model.objects.create_user(
            username="alice",
            email="alice@example.test",
            password=self.password,
        )
        self.other_user = user_model.objects.create_user(
            username="bob",
            email="bob@example.test",
            password=self.password,
        )
        self.scan = EmailScan.objects.create(
            user=self.user,
            raw_email=SAFE_EMAIL_TEXT,
            sender="advisor@university.edu",
            recipient="student@university.edu",
            subject="Weekly Lab Schedule",
            classification=EmailScan.Classification.SAFE,
            risk_score=Decimal("5.00"),
        )

    def test_url_routes_match_specification(self):
        self.assertEqual(reverse("scanner:dashboard"), "/")
        self.assertEqual(reverse("scanner:scan_email"), "/scan/")
        self.assertEqual(reverse("scanner:scan_history"), "/history/")
        self.assertEqual(
            reverse("scanner:scan_detail", kwargs={"pk": self.scan.pk}),
            f"/scan/{self.scan.pk}/",
        )
        self.assertEqual(
            reverse("scanner:edit_scan", kwargs={"pk": self.scan.pk}),
            f"/scan/{self.scan.pk}/edit/",
        )
        self.assertEqual(
            reverse("scanner:delete_scan", kwargs={"pk": self.scan.pk}),
            f"/scan/{self.scan.pk}/delete/",
        )
        self.assertEqual(reverse("login"), "/accounts/login/")
        self.assertEqual(reverse("logout"), "/accounts/logout/")

    def test_unauthenticated_users_are_redirected_to_login(self):
        protected_urls = [
            reverse("scanner:dashboard"),
            reverse("scanner:scan_email"),
            reverse("scanner:scan_history"),
            reverse("scanner:scan_detail", kwargs={"pk": self.scan.pk}),
            reverse("scanner:edit_scan", kwargs={"pk": self.scan.pk}),
            reverse("scanner:delete_scan", kwargs={"pk": self.scan.pk}),
        ]
        for url in protected_urls:
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertEqual(response.status_code, 302)
                self.assertIn(reverse("login"), response.url)

    def test_registration_login_and_logout_workflows(self):
        register_url = reverse("scanner:register")
        response = self.client.get(register_url)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "registration/register.html")

        post_response = self.client.post(
            register_url,
            {
                "username": "charlie",
                "email": "charlie@example.test",
                "password1": "SecurePass!9876",
                "password2": "SecurePass!9876",
            },
        )
        self.assertRedirects(post_response, reverse("scanner:dashboard"))
        self.assertTrue(
            get_user_model().objects.filter(username="charlie").exists()
        )

        # Logout requires POST
        logout_response = self.client.post(reverse("logout"))
        self.assertRedirects(logout_response, reverse("login"))

        # Login with existing account
        login_response = self.client.post(
            reverse("login"),
            {"username": "alice", "password": self.password},
        )
        self.assertRedirects(login_response, reverse("scanner:dashboard"))

    def test_dashboard_renders_user_statistics_only(self):
        EmailScan.objects.create(
            user=self.other_user,
            raw_email=PHISHING_EMAIL_TEXT,
            sender="attacker@evil.xyz",
            subject="Other user scan",
            classification=EmailScan.Classification.PHISHING,
            risk_score=Decimal("90.00"),
        )
        self.client.force_login(self.user)
        response = self.client.get(reverse("scanner:dashboard"))

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "scanner/dashboard.html")
        self.assertEqual(response.context["total_scans"], 1)
        self.assertEqual(response.context["safe_count"], 1)
        self.assertEqual(response.context["phishing_count"], 0)
        self.assertEqual(response.context["safe_percentage"], 100)
        self.assertNotContains(response, "Other user scan")

    def test_submit_pasted_phishing_email_creates_report_and_redirects_to_detail(self):
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("scanner:scan_email"),
            {"raw_email": PHISHING_EMAIL_TEXT},
            follow=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "scanner/scan_detail.html")
        created_scan = EmailScan.objects.filter(
            user=self.user,
            subject="Urgent: Verify your PayPal account now",
        ).first()
        self.assertIsNotNone(created_scan)
        self.assertEqual(
            created_scan.classification, EmailScan.Classification.PHISHING
        )
        self.assertGreater(created_scan.findings.count(), 0)
        self.assertIn("explanation", response.context)
        self.assertIn("recommendations", response.context)

    def test_submit_eml_file_upload_workflow(self):
        self.client.force_login(self.user)
        with tempfile.TemporaryDirectory() as tmp_media:
            with override_settings(MEDIA_ROOT=tmp_media):
                uploaded = SimpleUploadedFile(
                    "suspicious.eml",
                    PHISHING_EMAIL_TEXT.encode("utf-8"),
                    content_type="message/rfc822",
                )
                response = self.client.post(
                    reverse("scanner:scan_email"),
                    {"eml_file": uploaded},
                )
                self.assertEqual(response.status_code, 302)
                created = EmailScan.objects.filter(
                    user=self.user,
                    subject="Urgent: Verify your PayPal account now",
                ).first()
                self.assertIsNotNone(created)
                self.assertRedirects(
                    response,
                    reverse("scanner:scan_detail", kwargs={"pk": created.pk}),
                )

    def test_invalid_scan_submission_returns_validation_errors(self):
        self.client.force_login(self.user)
        initial_count = EmailScan.objects.count()

        empty_response = self.client.post(reverse("scanner:scan_email"), {})
        self.assertEqual(empty_response.status_code, 200)
        self.assertTemplateUsed(empty_response, "scanner/scan_email.html")
        self.assertContains(
            empty_response,
            "Provide either pasted email content or one .eml file.",
        )

        bad_file = SimpleUploadedFile("notes.txt", b"not an eml")
        bad_file_response = self.client.post(
            reverse("scanner:scan_email"), {"eml_file": bad_file}
        )
        self.assertEqual(bad_file_response.status_code, 200)
        self.assertContains(
            bad_file_response, "Upload an email file with the .eml extension."
        )
        self.assertEqual(EmailScan.objects.count(), initial_count)

    def test_scan_history_search_filter_and_sort(self):
        phish_scan = EmailScan.objects.create(
            user=self.user,
            raw_email=PHISHING_EMAIL_TEXT,
            sender="security-alert@gmail.com",
            subject="Urgent PayPal Notice",
            classification=EmailScan.Classification.PHISHING,
            risk_score=Decimal("85.00"),
        )
        self.client.force_login(self.user)

        # Filter by classification
        response = self.client.get(
            reverse("scanner:scan_history"),
            {"classification": "Phishing"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(list(response.context["scans"]), [phish_scan])

        # Search by sender/subject
        search_response = self.client.get(
            reverse("scanner:scan_history"),
            {"q": "Weekly Lab"},
        )
        self.assertEqual(list(search_response.context["scans"]), [self.scan])

        # Sort by highest risk
        sorted_response = self.client.get(
            reverse("scanner:scan_history"),
            {"sort_by": "risk_desc"},
        )
        self.assertEqual(
            list(sorted_response.context["scans"]), [phish_scan, self.scan]
        )

        # Empty search result message
        no_match = self.client.get(
            reverse("scanner:scan_history"), {"q": "nonexistent-subject-xyz"}
        )
        self.assertContains(no_match, "No matching scans")

    def test_owner_can_edit_notes_without_changing_analysis_fields(self):
        self.client.force_login(self.user)
        edit_url = reverse("scanner:edit_scan", kwargs={"pk": self.scan.pk})

        get_response = self.client.get(edit_url)
        self.assertEqual(get_response.status_code, 200)
        self.assertTemplateUsed(get_response, "scanner/edit_scan.html")

        post_response = self.client.post(
            edit_url,
            {
                "notes": "Verified legitimate with professor.",
                "risk_score": "99.00",
                "classification": EmailScan.Classification.PHISHING,
            },
        )
        self.assertRedirects(
            post_response,
            reverse("scanner:scan_detail", kwargs={"pk": self.scan.pk}),
        )
        self.scan.refresh_from_db()
        self.assertEqual(self.scan.notes, "Verified legitimate with professor.")
        self.assertEqual(self.scan.risk_score, Decimal("5.00"))
        self.assertEqual(self.scan.classification, EmailScan.Classification.SAFE)

    def test_owner_can_delete_scan_only_via_post(self):
        self.client.force_login(self.user)
        delete_url = reverse("scanner:delete_scan", kwargs={"pk": self.scan.pk})

        # GET shows confirmation without deleting
        get_response = self.client.get(delete_url)
        self.assertEqual(get_response.status_code, 200)
        self.assertTemplateUsed(get_response, "scanner/delete_scan.html")
        self.assertTrue(EmailScan.objects.filter(pk=self.scan.pk).exists())

        # POST deletes the record
        post_response = self.client.post(delete_url)
        self.assertRedirects(post_response, reverse("scanner:scan_history"))
        self.assertFalse(EmailScan.objects.filter(pk=self.scan.pk).exists())

    def test_other_user_cannot_view_edit_or_delete_another_users_scan(self):
        self.client.force_login(self.other_user)

        detail_resp = self.client.get(
            reverse("scanner:scan_detail", kwargs={"pk": self.scan.pk})
        )
        self.assertEqual(detail_resp.status_code, 404)

        edit_get = self.client.get(
            reverse("scanner:edit_scan", kwargs={"pk": self.scan.pk})
        )
        self.assertEqual(edit_get.status_code, 404)

        edit_post = self.client.post(
            reverse("scanner:edit_scan", kwargs={"pk": self.scan.pk}),
            {"notes": "Unauthorized edit"},
        )
        self.assertEqual(edit_post.status_code, 404)

        delete_post = self.client.post(
            reverse("scanner:delete_scan", kwargs={"pk": self.scan.pk})
        )
        self.assertEqual(delete_post.status_code, 404)

        self.scan.refresh_from_db()
        self.assertEqual(self.scan.notes, "")
        self.assertTrue(EmailScan.objects.filter(pk=self.scan.pk).exists())
