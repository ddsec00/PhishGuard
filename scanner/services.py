"""
Scanner service layer.

Connects the Django web application to the underlying phishing detection engine and handles persistance of ScanReport records.
"""

from decimal import Decimal
import logging
from typing import Any, List, Optional

from django.core.files.uploadedfile import UploadedFile
from django.db import DatabaseError, transaction

from analyzer.email_analyzer import EmailAnalyzer
from analyzer.result import AnalysisResult
from .models import AnalysisTag, EmailScan, Finding

logger = logging.getLogger(__name__)


class ScanServiceError(Exception):
    """Raised when email extraction, analysis, or report persistence fails."""
    pass

class ScanService:
    """Application service coordinating email input processing and phishing detection."""
    def __init__(self, analyzer: Optional[EmailAnalyzer] = None) -> None:
        """
        Initialize ScanService with an EmailAnalyzer instance.

        :param analyzer: Optional EmailAnalyzer instance for dependency injection.
        """
        self.analyzer: EmailAnalyzer = analyzer or EmailAnalyzer()

    def extract_email_content(
        self,
        raw_email: str = "",
        uploaded_file: Optional[UploadedFile] = None,
    ) -> str:
        """
        Validate and extract raw email text from either pasted content or a .eml file.

        :param raw_email: Pasted raw RFC 822 email string.
        :param uploaded_file: Uploaded .eml file object.
        :return: Clean raw email string ready for analysis.
        :raises ScanServiceError: If input is missing, ambiguous, invalid, or empty.
        """
        cleaned_text = (raw_email or "").strip()

        if cleaned_text and uploaded_file is not None:
            raise ScanServiceError(
                "Choose pasted email content or one .eml file, not both."
            )

        if uploaded_file is not None:
            file_name = getattr(uploaded_file, "name", "")
            if not file_name.lower().endswith(".eml"):
                raise ScanServiceError(
                    "Upload an email file with the .eml extension."
                )
            try:
                if hasattr(uploaded_file, "seek"):
                    uploaded_file.seek(0)
                file_bytes = uploaded_file.read()
                if hasattr(uploaded_file, "seek"):
                    uploaded_file.seek(0)
            except Exception as exc:
                logger.error("Failed to read uploaded .eml file: %s", exc)
                raise ScanServiceError(
                    "Could not read the uploaded .eml file."
                ) from exc

            if isinstance(file_bytes, bytes):
                cleaned_text = file_bytes.decode("utf-8", errors="replace").strip()
            else:
                cleaned_text = str(file_bytes).strip()

            if not cleaned_text:
                raise ScanServiceError("The uploaded .eml file is empty.")

            return cleaned_text

        if not cleaned_text:
            raise ScanServiceError(
                "Provide either pasted email content or one .eml file."
            )

        return cleaned_text
    def analyze_content(self, email_text: str) -> AnalysisResult:
        """Pass extracted email text to Member 2's EmailAnalyzer."""
        if not email_text or not email_text.strip():
            raise ScanServiceError("Email content cannot be empty.")

        try:
            if hasattr(self.analyzer, "analyze_email"):
                return self.analyzer.analyze_email(email_text)
            return self.analyzer.analyze(email_text)
        except Exception as exc:
            logger.error("Phishing detection engine failed: %s", exc)
            raise ScanServiceError(
                "An error occurred while analyzing the email content."
            ) from exc

    def _save_findings(self, scan: EmailScan, result: AnalysisResult) -> List[Finding]:
        """Create Finding records linked to an EmailScan from AnalysisResult indicators."""
        applied = result.metadata.get("applied_indicators", [])
        if not isinstance(applied, list):
            return []

        findings_to_create: List[Finding] = []
        for item in applied:
            if not isinstance(item, dict):
                continue

            indicator_type = str(item.get("indicator", "")).strip()[:100]
            if not indicator_type:
                continue

            description = str(item.get("reason", "")).strip()
            if not description:
                description = f"Detected phishing indicator: {indicator_type}"

            raw_points = int(round(float(item.get("weight", 0))))
            risk_points = max(0, min(100, raw_points))

            findings_to_create.append(
                Finding(
                    scan=scan,
                    indicator_type=indicator_type,
                    description=description,
                    risk_points=risk_points,
                )
            )

        if findings_to_create:
            return Finding.objects.bulk_create(findings_to_create)
        return []

    INDICATOR_TAG_MAP = {
        "suspicious_url": "Suspicious URL",
        "ip_address_url": "Suspicious URL",
        "url_shortener": "Suspicious URL",
        "urgency_language": "Urgent Language",
        "credential_request": "Credential Request",
        "suspicious_sender": "Sender Impersonation",
        "domain_impersonation": "Suspicious Domain",
        "account_threats": "Account Threat",
        "sensitive_info_request": "Sensitive Info Request",
    }

    def _attach_tags(self, scan: EmailScan, result: AnalysisResult) -> List[AnalysisTag]:
        """Attach reusable AnalysisTag labels to an EmailScan based on detected indicators."""
        applied = result.metadata.get("applied_indicators", [])
        if not isinstance(applied, list):
            return []

        tag_names = set()
        for item in applied:
            if isinstance(item, dict) and item.get("indicator"):
                key = str(item["indicator"]).strip().lower()
                label = self.INDICATOR_TAG_MAP.get(key, key.replace("_", " ").title())
                tag_names.add(label[:100])

        tag_objects: List[AnalysisTag] = []
        for name in sorted(tag_names):
            tag, _ = AnalysisTag.objects.get_or_create(name=name)
            tag_objects.append(tag)

        if tag_objects:
            scan.tags.add(*tag_objects)
        return tag_objects

    
    def create_email_scan(
        self,
        user: Any,
        raw_email: str,
        result: AnalysisResult,
        uploaded_file: Optional[UploadedFile] = None,
    ) -> EmailScan:
        """Save an EmailScan along with its Finding records and AnalysisTags."""
        if user is None or not getattr(user, "is_authenticated", False):
            raise ScanServiceError(
                "An authenticated user is required to save a scan."
            )

        valid_choices = {choice[0] for choice in EmailScan.Classification.choices}
        classification = (
            result.classification
            if result.classification in valid_choices
            else EmailScan.Classification.SAFE
        )

        clamped_score = max(0.0, min(100.0, float(result.risk_score)))
        risk_score_decimal = Decimal(f"{clamped_score:.2f}")

        metadata = dict(result.metadata or {})
        metadata["url_findings"] = dict(result.url_findings or {})
        metadata["content_findings"] = dict(result.content_findings or {})

        try:
            with transaction.atomic():
                scan = EmailScan(
                    user=user,
                    raw_email=raw_email,
                    sender=(result.sender or "")[:320],
                    recipient=(result.recipient or "")[:320],
                    subject=(result.subject or "")[:998],
                    email_date=(result.date or "")[:255],
                    classification=classification,
                    risk_score=risk_score_decimal,
                    extracted_urls=list(result.extracted_urls or []),
                    engine_metadata=metadata,
                )
                if uploaded_file is not None:
                    scan.uploaded_file = uploaded_file
                scan.save()

                self._save_findings(scan, result)
                self._attach_tags(scan, result)
                return scan
        except DatabaseError as exc:
            logger.error("Database error saving EmailScan: %s", exc)
            raise ScanServiceError(
                "Could not save the scan report to the database."
            ) from exc

    
    def scan_and_save(
        self,
        user: Any,
        raw_email: str = "",
        uploaded_file: Optional[UploadedFile] = None,
    ) -> EmailScan:
        """Run the full workflow: extract email -> analyze -> save to database."""
        email_text = self.extract_email_content(
            raw_email=raw_email,
            uploaded_file=uploaded_file,
        )
        analysis_result = self.analyze_content(email_text)
        return self.create_email_scan(
            user=user,
            raw_email=email_text,
            result=analysis_result,
            uploaded_file=uploaded_file,
        )
