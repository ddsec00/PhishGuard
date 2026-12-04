"""
Main email analyzer orchestration module for PhishGuard detection engine.

Coordinates email parsing, header analysis, URL extraction, URL analysis,
brand/identity analysis, content inspection, cross-analyzer correlation, and
risk scoring using object-oriented composition to produce a unified, explainable
AnalysisResult completely decoupled from Django.
"""

import logging
from typing import Optional, Union

from .brand_analyzer import BrandAnalyzer
from .content_analyzer import ContentAnalyzer
from .correlation_engine import CorrelationEngine
from .email_parser import EmailParser, EmailParsingError, ParsedEmail
from .header_analyzer import HeaderAnalyzer
from .result import AnalysisResult
from .risk_scorer import RiskScorer
from .url_analyzer import URLAnalyzer
from .url_extractor import URLExtractor

logger = logging.getLogger(__name__)


class EmailAnalyzer:
    """
    Orchestrator for the complete PhishGuard email phishing detection pipeline.

    Demonstrates the Object-Oriented principle of Composition by delegating each
    responsibility to specialized, decoupled components and correlating their
    findings before scoring.
    """

    def __init__(
        self,
        parser: Optional[EmailParser] = None,
        header_analyzer: Optional[HeaderAnalyzer] = None,
        url_extractor: Optional[URLExtractor] = None,
        url_analyzer: Optional[URLAnalyzer] = None,
        brand_analyzer: Optional[BrandAnalyzer] = None,
        content_analyzer: Optional[ContentAnalyzer] = None,
        correlation_engine: Optional[CorrelationEngine] = None,
        risk_scorer: Optional[RiskScorer] = None,
    ) -> None:
        """
        Initialize the orchestrator with its composed detection engine components.
        Supports dependency injection for testability and modularity.
        """
        self.parser: EmailParser = parser or EmailParser()
        self.header_analyzer: HeaderAnalyzer = header_analyzer or HeaderAnalyzer()
        self.url_extractor: URLExtractor = url_extractor or URLExtractor()
        self.url_analyzer: URLAnalyzer = url_analyzer or URLAnalyzer()
        self.brand_analyzer: BrandAnalyzer = brand_analyzer or BrandAnalyzer()
        self.content_analyzer: ContentAnalyzer = content_analyzer or ContentAnalyzer()
        self.correlation_engine: CorrelationEngine = correlation_engine or CorrelationEngine()
        self.risk_scorer: RiskScorer = risk_scorer or RiskScorer()

    def analyze_email(self, raw_email: Union[str, bytes]) -> AnalysisResult:
        """
        Execute the end-to-end phishing detection workflow on a raw email message.

        Execution Flow:
          1. Parse raw email into structured headers, body parts, and metadata.
          2. Analyze headers (sender identity, SPF/DKIM/DMARC, Received chain, timestamps).
          3. Extract URLs from plain-text, HTML attributes, and nested redirect parameters.
          4. Analyze extracted URLs (PSL domain parsing, obfuscation, paths, redirects, IDN).
          5. Analyze brand & identity consistency across display name, body, sender, and URLs.
          6. Analyze email content for social-engineering pretexts and urgency cues.
          7. Run cross-analyzer correlation across all independent findings.
          8. Calculate bounded heuristic risk score (0–100) and explainable findings.
          9. Construct and return a structured AnalysisResult object.

        :param raw_email: Raw RFC 822 email text string or bytes.
        :return: Populated AnalysisResult instance.
        """
        # Step 1: Parse the email structure
        try:
            parsed: ParsedEmail = self.parser.parse(raw_email)
        except EmailParsingError as err:
            logger.warning("Failed to parse raw email: %s", err)
            return AnalysisResult(
                subject="[Unparseable Email]",
                classification="Suspicious",
                risk_score=35.0,
                metadata={"error": str(err), "pipeline_stage": "parsing"},
            )
        except Exception as err:
            logger.error("Unexpected error during parsing: %s", err)
            return AnalysisResult(
                subject="[Parsing Exception]",
                classification="Suspicious",
                risk_score=30.0,
                metadata={"error": str(err), "pipeline_stage": "parsing"},
            )

        # Step 2: Analyze headers (identity, SPF/DKIM/DMARC, Received chain, Date consistency)
        header_findings = self.header_analyzer.analyze(parsed)

        # Step 3: Extract URLs safely from body and HTML attributes
        extracted_urls = self.url_extractor.extract(
            text=parsed.body_plain,
            html=parsed.body_html if parsed.body_html else None,
        )

        # Step 4: Analyze extracted URLs
        url_findings = self.url_analyzer.analyze(extracted_urls)

        # Step 5: Analyze brand & organizational identity consistency
        brand_findings = self.brand_analyzer.analyze(
            {
                "parsed_email": parsed,
                "url_findings": url_findings,
            }
        )

        # Step 6: Analyze email content (subject + visible body)
        content_findings = self.content_analyzer.analyze(parsed)

        # Step 7: Cross-analyzer correlation
        correlation_findings = self.correlation_engine.correlate(
            header_findings=header_findings,
            url_findings=url_findings,
            brand_findings=brand_findings,
            content_findings=content_findings,
        )

        # Step 8: Calculate composite heuristic risk score with explainable findings
        scoring_result = self.risk_scorer.calculate(
            url_findings=url_findings,
            content_findings=content_findings,
            sender=parsed.sender,
            header_findings=header_findings,
            brand_findings=brand_findings,
            correlation_findings=correlation_findings,
        )

        # Step 9: Assemble structured AnalysisResult
        url_strings = [item.url for item in extracted_urls]
        applied_indicators = scoring_result["applied_indicators"]

        return AnalysisResult(
            sender=parsed.sender,
            recipient=parsed.recipient,
            subject=parsed.subject,
            date=parsed.date,
            extracted_urls=url_strings,
            url_findings=url_findings,
            content_findings=content_findings,
            header_findings=header_findings,
            brand_findings=brand_findings,
            correlation_findings=correlation_findings,
            explainable_findings=applied_indicators,
            risk_score=scoring_result["risk_score"],
            classification=scoring_result["classification"],
            metadata={
                "engine_version": "2.0.0",
                "applied_indicators": applied_indicators,
                "thresholds": scoring_result["thresholds"],
                "total_urls_found": len(url_strings),
                "suspicious_urls_found": url_findings.get("suspicious_urls_count", 0),
                "content_categories_detected": content_findings.get(
                    "categories_detected", []
                ),
                "header_findings_count": len(header_findings.get("findings", [])),
                "brand_findings_count": len(brand_findings.get("findings", [])),
                "correlation_count": correlation_findings.get("correlation_count", 0),
            },
        )
