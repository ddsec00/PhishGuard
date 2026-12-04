"""
Email content analysis module for PhishGuard detection engine.

Implements contextual rule-based natural language inspection to detect phishing
social-engineering pretexts such as ownership confirmation, account verification,
urgency/final-notice pressure, password/credential harvesting, threats of losing
access, and unusual financial solicitations without external network dependencies.
"""

from dataclasses import dataclass
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .base_analyzer import BaseAnalyzer


@dataclass
class IndicatorCategory:
    """Definition of a content indicator category and its associated patterns."""
    name: str
    description: str
    severity: str  # 'low', 'medium', 'high'
    patterns: List[str]


class ContentAnalyzer(BaseAnalyzer):
    """
    Analyzes email subject and body content for deceptive language patterns
    and multi-signal social-engineering pretexts.

    Inherits from BaseAnalyzer, implementing the analyze() method.
    Avoids treating single isolated keywords (like 'warning' or 'verify' alone)
    as proof of phishing by evaluating contextual multi-category relationships.
    """

    HTML_TAG_RE = re.compile(r"<[^>]+>")

    CATEGORIES: List[IndicatorCategory] = [
        IndicatorCategory(
            name="urgency_pressure",
            description="Phrases designed to induce panic, rush decisions, or convey final-notice pressure",
            severity="medium",
            patterns=[
                r"\bact immediately\b",
                r"\baction required(?: immediately)?\b",
                r"\burgent(?:ly)?\b",
                r"\bwithin 24 hours\b",
                r"\bwithin 48 hours\b",
                r"\btime[- ]sensitive\b",
                r"\bfinal notice\b",
                r"\bimmediate response required\b",
                r"\baccount will be closed\b",
                r"\bexpires today\b",
                r"\bdo not delay\b",
                r"\bwarning\s*:",
            ],
        ),
        IndicatorCategory(
            name="account_verification_pretext",
            description="Social-engineering pretext asking recipients to confirm email ownership or re-verify access to keep using an account",
            severity="high",
            patterns=[
                r"\bconfirm (?:your )?(?:email )?ownership\b",
                r"\bconfirm ownership\b",
                r"\bcontinue using your (?:email |mail )?(?:address|account|mailbox)\b",
                r"\bto keep (?:using )?your (?:email |mail )?(?:address|account|mailbox)\b",
                r"\bkeep your (?:email |mail )?(?:account|address|mailbox) active\b",
                r"\bverify your (?:email )?(?:ownership|mailbox)\b",
                r"\bre[- ]?confirm your (?:account|ownership|email address)\b",
                r"\bvalidate your (?:mailbox|email account)\b",
                r"\bownership (?:confirmation|verification)\b",
                r"\bfailure to (?:confirm|verify) (?:will|may) result\b",
            ],
        ),
        IndicatorCategory(
            name="credential_harvesting",
            description="Requests for passwords, credentials, login verifications, or authentication codes",
            severity="high",
            patterns=[
                r"\benter your password\b",
                r"\bverify your password\b",
                r"\breset your password\b",
                r"\bconfirm your credentials\b",
                r"\bprovide your login\b",
                r"\bverify your identity\b",
                r"\bupdate your login credentials\b",
                r"\bsecurity credentials\b",
                r"\bone[- ]time password\b",
                r"\botp code\b",
                r"\bconfirm your account details\b",
            ],
        ),
        IndicatorCategory(
            name="sensitive_personal_info",
            description="Requests for highly sensitive personal identification numbers or data",
            severity="high",
            patterns=[
                r"\bsocial security number\b",
                r"\bssn\b",
                r"\bdate of birth\b",
                r"\bcredit card number\b",
                r"\bcvv\b",
                r"\bcard verification value\b",
                r"\bpin number\b",
                r"\bpassport details\b",
                r"\bnational id number\b",
            ],
        ),
        IndicatorCategory(
            name="account_threats",
            description="Threats of account suspension, termination, or unauthorized compromise",
            severity="high",
            patterns=[
                r"\baccount has been suspended\b",
                r"\baccount will be suspended\b",
                r"\baccount (?:has been )?locked\b",
                r"\bunauthorized access detected\b",
                r"\bsuspicious activity detected\b",
                r"\baccess has been restricted\b",
                r"\btermination notice\b",
                r"\bsecurity alert: suspicious login\b",
                r"\btemporary suspension\b",
                r"\blose access to your (?:account|email|address)\b",
            ],
        ),
        IndicatorCategory(
            name="financial_solicitation",
            description="Unusual financial transactions, cryptocurrency requests, or wire transfers",
            severity="high",
            patterns=[
                r"\bwire transfer\b",
                r"\bwestern union\b",
                r"\bmoneygram\b",
                r"\bbitcoin wallet\b",
                r"\bcrypto(?:currency)? payment\b",
                r"\bgift card\b",
                r"\bunclaimed funds\b",
                r"\blottery winner\b",
                r"\binheritance fund\b",
                r"\boverdue payment\b",
                r"\bclaim your refund\b",
            ],
        ),
        IndicatorCategory(
            name="call_to_action",
            description="Generic phishing calls to action directing users to external links",
            severity="low",
            patterns=[
                r"\bclick the link below\b",
                r"\bclick here to verify\b",
                r"\bclick here to log ?in\b",
                r"\bclick here to confirm\b",
                r"\bfollow this link\b",
                r"\bdownload the attached file\b",
                r"\bopen attachment to view\b",
            ],
        ),
    ]

    def __init__(self, name: Optional[str] = None) -> None:
        super().__init__(name=name or "ContentAnalyzer")
        self._compiled_rules: List[Tuple[IndicatorCategory, List[re.Pattern]]] = [
            (cat, [re.compile(p, re.IGNORECASE) for p in cat.patterns])
            for cat in self.CATEGORIES
        ]

    def analyze(self, data: Any) -> Dict[str, Any]:
        """
        Analyze email content for phishing language and contextual social-engineering pretexts.

        :param data: Email text string, ParsedEmail object, or dictionary.
        :return: Structured findings containing detected categories, matched phrases,
                 and contextual pretext assessment.
        """
        text_to_analyze = ""
        subject = ""

        if isinstance(data, str):
            text_to_analyze = data
        elif hasattr(data, "body_plain") or hasattr(data, "full_body"):
            subject = getattr(data, "subject", "") or ""
            plain = getattr(data, "body_plain", "") or ""
            html = getattr(data, "body_html", "") or ""
            if plain or html:
                visible_html = ""
                if html:
                    cleaned = re.sub(
                        r"<(script|style)[^>]*>.*?</\1>",
                        " ",
                        html,
                        flags=re.IGNORECASE | re.DOTALL,
                    )
                    visible_html = " ".join(self.HTML_TAG_RE.sub(" ", cleaned).split())
                text_to_analyze = "\n\n".join(p for p in (plain, visible_html) if p)
            else:
                text_to_analyze = getattr(data, "full_body", "") or ""
        elif isinstance(data, dict):
            text_to_analyze = data.get("text", "") or data.get("body", "")
            subject = data.get("subject", "")

        combined_text = f"{subject}\n\n{text_to_analyze}".strip()

        findings: List[Dict[str, Any]] = []
        categories_detected: Set[str] = set()
        total_matches = 0
        has_high_severity = False

        for category, patterns in self._compiled_rules:
            matched_phrases: Set[str] = set()
            for pattern in patterns:
                matches = pattern.findall(combined_text)
                if matches:
                    for m in matches:
                        phrase = m.strip() if isinstance(m, str) else " ".join(m).strip()
                        if phrase:
                            matched_phrases.add(phrase)

            if matched_phrases:
                categories_detected.add(category.name)
                match_count = len(matched_phrases)
                total_matches += match_count
                if category.severity == "high":
                    has_high_severity = True

                findings.append(
                    {
                        "category": category.name,
                        "description": category.description,
                        "severity": category.severity,
                        "matched_phrases": sorted(matched_phrases),
                        "match_count": match_count,
                    }
                )

        # Contextual relationship check: e.g., urgency/warning + account_verification_pretext
        # (such as "Warning: Final notice" paired with "To continue using your address confirm your ownership")
        has_pretext_plus_pressure = (
            "account_verification_pretext" in categories_detected
            and bool(categories_detected & {"urgency_pressure", "account_threats", "call_to_action"})
        )

        # Avoid treating a single isolated keyword as proof of phishing;
        # require credential_harvesting OR >= 2 co-occurring categories OR pretext + pressure.
        is_suspicious = (
            "credential_harvesting" in categories_detected
            or has_pretext_plus_pressure
            or len(categories_detected) >= 2
        )

        overall_severity = "none"
        if has_high_severity and (is_suspicious or "credential_harvesting" in categories_detected):
            overall_severity = "high"
        elif categories_detected:
            overall_severity = "medium"

        return {
            "categories_detected": sorted(categories_detected),
            "total_matches": total_matches,
            "findings": findings,
            "has_social_engineering_pretext": has_pretext_plus_pressure
            or ("account_verification_pretext" in categories_detected and total_matches >= 2),
            "is_suspicious": is_suspicious,
            "severity": overall_severity,
        }
