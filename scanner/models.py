from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import (
    FileExtensionValidator,
    MaxValueValidator,
    MinValueValidator,
)
from django.db import models


class AnalysisTag(models.Model):
    """Reusable category label applied to email scans.

    Pre-populate with values such as:
    'Suspicious URL', 'Urgent Language', 'Credential Request',
    'Sender Impersonation', 'Suspicious Domain'.
    """

    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.CheckConstraint(
                condition=~models.Q(name=""),
                name="analysis_tag_name_not_empty",
            ),
        ]

    def __str__(self):
        return self.name


class EmailScan(models.Model):
    """One email submitted by a user for phishing analysis."""

    class Classification(models.TextChoices):
        SAFE = "Safe", "Safe"
        SUSPICIOUS = "Suspicious", "Suspicious"
        PHISHING = "Phishing", "Phishing"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="email_scans",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    # Raw submitted email (pasted text or extracted from .eml upload)
    raw_email = models.TextField(blank=True)
    uploaded_file = models.FileField(
        upload_to="scans/%Y/%m/%d/",
        blank=True,
        validators=[FileExtensionValidator(allowed_extensions=["eml"])],
    )

    # Header fields parsed from the email
    sender = models.CharField(max_length=320, blank=True)
    recipient = models.CharField(max_length=320, blank=True)
    subject = models.CharField(max_length=998, blank=True)
    email_date = models.CharField(max_length=255, blank=True)

    classification = models.CharField(
        max_length=16,
        choices=Classification.choices,
        default=Classification.SAFE,
        db_index=True,
    )
    risk_score = models.DecimalField(
        max_digits=5,
        decimal_places=2,
        default=0,
        validators=[MinValueValidator(0), MaxValueValidator(100)],
    )

    # URLs extracted by the detection engine (stored for reference)
    extracted_urls = models.JSONField(default=list, blank=True)
    # Miscellaneous engine metadata (version, timing, etc.)
    engine_metadata = models.JSONField(default=dict, blank=True)

    # Structured tags assigned after analysis (many-to-many)
    tags = models.ManyToManyField(
        AnalysisTag,
        blank=True,
        related_name="email_scans",
    )

    # User-editable notes — does not alter saved engine output
    notes = models.TextField(blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["user", "-created_at"], name="scan_user_created_idx"
            ),
            models.Index(
                fields=["user", "classification"], name="scan_user_class_idx"
            ),
        ]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(risk_score__gte=0) & models.Q(risk_score__lte=100),
                name="emailscan_risk_score_range",
            ),
            models.CheckConstraint(
                condition=models.Q(
                    classification__in=["Safe", "Suspicious", "Phishing"]
                ),
                name="emailscan_classification_valid",
            ),
            models.CheckConstraint(
                condition=~models.Q(raw_email="") | ~models.Q(uploaded_file=""),
                name="emailscan_content_present",
            ),
        ]

    def clean(self):
        super().clean()
        if not (self.raw_email or "").strip() and not self.uploaded_file:
            raise ValidationError(
                {"raw_email": "Provide email content or upload an .eml file."}
            )

    def __str__(self):
        title = self.subject or "Untitled email"
        return f"{title} — {self.classification}"


class Finding(models.Model):
    """An individual phishing indicator discovered during an email scan.

    Member 3 creates these when saving an AnalysisResult; Member 2 defines
    the indicator_type strings produced by the detection engine.
    """

    scan = models.ForeignKey(
        EmailScan,
        on_delete=models.CASCADE,
        related_name="findings",
    )
    indicator_type = models.CharField(max_length=100)
    description = models.TextField()
    risk_points = models.PositiveSmallIntegerField(
        default=0,
        validators=[MinValueValidator(0), MaxValueValidator(100)],
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-risk_points", "indicator_type"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(risk_points__gte=0)
                & models.Q(risk_points__lte=100),
                name="finding_risk_points_range",
            ),
            models.CheckConstraint(
                condition=~models.Q(indicator_type=""),
                name="finding_indicator_not_empty",
            ),
            models.CheckConstraint(
                condition=~models.Q(description=""),
                name="finding_description_not_empty",
            ),
        ]

    def __str__(self):
        return f"{self.indicator_type} (+{self.risk_points}pts)"
