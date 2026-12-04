"""
PhishGuard Detection Engine Package.

Provides modular, object-oriented email parsing, header inspection, URL extraction,
suspicious URL analysis, brand/identity correlation, content threat detection,
cross-analyzer correlation, and explainable heuristic risk scoring.
"""

from .base_analyzer import BaseAnalyzer
from .brand_analyzer import BrandAnalyzer
from .content_analyzer import ContentAnalyzer
from .correlation_engine import CorrelationEngine
from .email_analyzer import EmailAnalyzer
from .email_parser import EmailParser, EmailParsingError, ParsedEmail
from .header_analyzer import HeaderAnalyzer
from .result import AnalysisResult
from .risk_scorer import RiskScorer
from .url_analyzer import URLAnalyzer
from .url_extractor import ExtractedURL, URLExtractor

__all__ = [
    "BaseAnalyzer",
    "BrandAnalyzer",
    "ContentAnalyzer",
    "CorrelationEngine",
    "EmailAnalyzer",
    "EmailParser",
    "EmailParsingError",
    "HeaderAnalyzer",
    "ParsedEmail",
    "AnalysisResult",
    "RiskScorer",
    "URLAnalyzer",
    "URLExtractor",
    "ExtractedURL",
]
