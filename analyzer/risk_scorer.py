"""
Phishing risk scoring module for PhishGuard detection engine.

Implements a transparent, explainable, severity-weighted heuristic scoring model
that aggregates deduplicated evidence across HeaderAnalyzer, URLAnalyzer,
BrandAnalyzer, ContentAnalyzer, and CorrelationEngine into a bounded 0–100 score.
"""

from typing import Any, Dict, List, Optional


class RiskScorer:
    """
    Computes explainable heuristic risk scores and classifications for scanned emails.

    Note: The resulting score represents an empirical heuristic risk index derived
    from correlated indicators, not a calibrated statistical probability.

    Default Classification Thresholds:
      - 0 to 29: Safe
      - 30 to 59: Suspicious
      - 60 to 100: Phishing
    """

    DEFAULT_WEIGHTS: Dict[str, float] = {
        # URL indicators
        "suspicious_url": 25.0,
        "ip_address_url": 20.0,
        "domain_impersonation": 20.0,
        "homograph_domain": 25.0,
        "typosquatting_domain": 20.0,
        "url_shortener": 10.0,
        "anchor_text_domain_mismatch": 20.0,
        "url_redirect_or_path_anomaly": 10.0,
        "url_obfuscation": 12.0,
        # Content indicators
        "credential_request": 25.0,
        "account_verification_pretext": 15.0,
        "account_threats": 20.0,
        "sensitive_info_request": 20.0,
        "financial_solicitation": 20.0,
        "urgency_language": 10.0,
        # Header & Identity indicators
        "suspicious_sender": 20.0,
        "sender_identity_mismatch": 15.0,
        "reply_to_mismatch": 10.0,
        "unrelated_url_destination": 15.0,
        "auth_failure": 25.0,
        "auth_softfail": 12.0,
        "auth_unaligned": 6.0,
        "timestamp_inconsistency": 8.0,
        "suspicious_sending_infrastructure": 7.0,
        # Cross-analyzer correlations
        "cross_analyzer_impersonation_phishing": 15.0,
        "deceptive_link_with_pretext": 12.0,
        "auth_failure_with_phishing_signals": 10.0,
        "header_anomaly_reinforces_impersonation": 5.0,
    }

    def __init__(
        self,
        weights: Optional[Dict[str, float]] = None,
        safe_max: float = 29.0,
        suspicious_max: float = 59.0,
    ) -> None:
        self.weights: Dict[str, float] = dict(self.DEFAULT_WEIGHTS)
        if weights:
            self.weights.update(weights)

        self.safe_max: float = float(safe_max)
        self.suspicious_max: float = float(suspicious_max)

    def calculate(
        self,
        url_findings: Dict[str, Any],
        content_findings: Dict[str, Any],
        sender: str = "",
        header_findings: Optional[Dict[str, Any]] = None,
        brand_findings: Optional[Dict[str, Any]] = None,
        correlation_findings: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Compute the composite risk score, classification, and explainable findings.

        Deduplicates related indicators so repeating signals do not inflate the score
        and avoids double-counting overlapping sender-identity findings.
        """
        applied_indicators: List[Dict[str, Any]] = []
        seen_keys: set[str] = set()

        def _add_indicator(
            indicator: str,
            weight_key: str,
            severity: str,
            reason: str,
            evidence: List[str],
            source_analyzer: str,
            assessment_type: str = "heuristic",
        ) -> None:
            if indicator in seen_keys:
                return
            seen_keys.add(indicator)
            pts = float(self.weights.get(weight_key, 0.0))
            applied_indicators.append(
                {
                    "indicator": indicator,
                    "weight": pts,
                    "score_contribution": pts,
                    "severity": severity,
                    "reason": reason,
                    "description": reason,
                    "evidence": evidence,
                    "source_analyzer": source_analyzer,
                    "assessment_type": assessment_type,
                }
            )

        # ------------------------------------------------------------------
        # 1. URL Analysis Indicators
        # ------------------------------------------------------------------
        url_summary = url_findings.get("indicator_summary", {}) or {}
        url_entries = url_findings.get("findings", []) or []
        suspicious_urls_count = url_findings.get("suspicious_urls_count", 0)

        def _url_evidence_for(rules: set[str]) -> List[str]:
            ev: List[str] = []
            for entry in url_entries:
                matched = [i["description"] for i in entry.get("indicators", []) if i["rule"] in rules]
                if matched:
                    ev.append(f"{entry.get('url', '')}: {matched[0]}")
            return ev[:3]

        if url_summary.get("ip_address_host", 0) > 0:
            _add_indicator(
                "ip_address_url",
                "ip_address_url",
                "high",
                "Email contains one or more URLs using raw IP addresses instead of domain names.",
                _url_evidence_for({"ip_address_host"}),
                "URLAnalyzer",
                "confirmed_fact",
            )

        if url_summary.get("brand_impersonation", 0) > 0:
            _add_indicator(
                "domain_impersonation",
                "domain_impersonation",
                "high",
                "URL hostname mimics a recognized brand on an unofficial domain.",
                _url_evidence_for({"brand_impersonation"}),
                "URLAnalyzer",
                "heuristic",
            )

        if url_summary.get("homograph_domain", 0) > 0:
            _add_indicator(
                "homograph_domain",
                "homograph_domain",
                "high",
                "URL domain uses mixed scripts or Unicode homograph characters.",
                _url_evidence_for({"homograph_domain"}),
                "URLAnalyzer",
                "confirmed_fact",
            )

        if url_summary.get("typosquatting_domain", 0) > 0:
            _add_indicator(
                "typosquatting_domain",
                "typosquatting_domain",
                "high",
                "URL domain closely resembles a known brand via lookalike spelling.",
                _url_evidence_for({"typosquatting_domain"}),
                "URLAnalyzer",
                "heuristic",
            )

        if url_summary.get("anchor_text_domain_mismatch", 0) > 0:
            _add_indicator(
                "anchor_text_domain_mismatch",
                "anchor_text_domain_mismatch",
                "high",
                "Visible link text displays a different domain than the actual link destination.",
                _url_evidence_for({"anchor_text_domain_mismatch"}),
                "URLAnalyzer",
                "confirmed_fact",
            )

        if url_summary.get("url_shortener", 0) > 0:
            _add_indicator(
                "url_shortener",
                "url_shortener",
                "medium",
                "URL uses a shortening service concealing the final destination.",
                _url_evidence_for({"url_shortener"}),
                "URLAnalyzer",
                "confirmed_fact",
            )

        if url_summary.get("url_obfuscation", 0) > 0:
            _add_indicator(
                "url_obfuscation",
                "url_obfuscation",
                "medium",
                "URL contains heavy encoding or path obfuscation.",
                _url_evidence_for({"url_obfuscation"}),
                "URLAnalyzer",
                "confirmed_fact",
            )

        other_url_anomalies = (
            url_summary.get("excessive_subdomains", 0)
            + url_summary.get("risky_tld", 0)
            + url_summary.get("misleading_at_symbol", 0)
        )
        if other_url_anomalies > 0 and suspicious_urls_count > 0:
            _add_indicator(
                "suspicious_url",
                "suspicious_url",
                "high" if url_summary.get("misleading_at_symbol", 0) > 0 else "medium",
                "URL contains anomalous subdomain depth, risky TLD, or misleading '@' syntax.",
                _url_evidence_for({"excessive_subdomains", "risky_tld", "misleading_at_symbol"}),
                "URLAnalyzer",
                "heuristic",
            )

        # Redirect / deep script path / pre-filled victim email anomalies:
        # Scored only when >= 2 weak/redirect signals co-occur (or nested/redirect mismatch occurs)
        # so a single benign /verify or ?email= link is not over-penalized.
        redirect_or_path_rules = {
            "redirect_destination_mismatch",
            "nested_redirect_url",
            "suspicious_url_path",
            "prefilled_target_email_param",
        }
        redirect_signal_count = sum(url_summary.get(r, 0) for r in redirect_or_path_rules)
        has_redirect_mismatch = (
            url_summary.get("redirect_destination_mismatch", 0) > 0
            or url_summary.get("nested_redirect_url", 0) > 0
        )
        if has_redirect_mismatch or redirect_signal_count >= 2:
            _add_indicator(
                "url_redirect_or_path_anomaly",
                "url_redirect_or_path_anomaly",
                "medium",
                "URL exhibits redirect mismatches, suspicious update/admin script paths, or pre-filled target email parameters.",
                _url_evidence_for(redirect_or_path_rules),
                "URLAnalyzer",
                "heuristic",
            )

        # ------------------------------------------------------------------
        # 2. Content Analysis Indicators
        # ------------------------------------------------------------------
        content_categories = set(content_findings.get("categories_detected", []) or [])
        content_entries = {
            f["category"]: f for f in (content_findings.get("findings", []) or []) if "category" in f
        }

        def _content_evidence(cat: str) -> List[str]:
            phrases = content_entries.get(cat, {}).get("matched_phrases", [])
            return [f"Matched phrases: {', '.join(phrases[:5])}"] if phrases else []

        if "credential_harvesting" in content_categories:
            _add_indicator(
                "credential_request",
                "credential_request",
                "high",
                "Message contains direct requests for passwords, credentials, or verification codes.",
                _content_evidence("credential_harvesting"),
                "ContentAnalyzer",
                "heuristic",
            )

        if "account_verification_pretext" in content_categories:
            _add_indicator(
                "account_verification_pretext",
                "account_verification_pretext",
                "high",
                "Message uses an account-ownership or email-verification pretext threatening loss of access.",
                _content_evidence("account_verification_pretext"),
                "ContentAnalyzer",
                "heuristic",
            )

        if "urgency_pressure" in content_categories:
            _add_indicator(
                "urgency_language",
                "urgency_language",
                "medium",
                "Message employs urgency cues, warnings, or final-notice pressure.",
                _content_evidence("urgency_pressure"),
                "ContentAnalyzer",
                "heuristic",
            )

        if "account_threats" in content_categories:
            _add_indicator(
                "account_threats",
                "account_threats",
                "high",
                "Message threatens account lock, suspension, or termination.",
                _content_evidence("account_threats"),
                "ContentAnalyzer",
                "heuristic",
            )

        if "sensitive_personal_info" in content_categories:
            _add_indicator(
                "sensitive_info_request",
                "sensitive_info_request",
                "high",
                "Message solicits sensitive personal or payment details (SSN, CVV, PIN).",
                _content_evidence("sensitive_personal_info"),
                "ContentAnalyzer",
                "heuristic",
            )

        if "financial_solicitation" in content_categories:
            _add_indicator(
                "financial_solicitation",
                "financial_solicitation",
                "high",
                "Message requests wire transfers, cryptocurrency, gift cards, or unusual payments.",
                _content_evidence("financial_solicitation"),
                "ContentAnalyzer",
                "heuristic",
            )

        # ------------------------------------------------------------------
        # 3. Header & Brand Identity Indicators
        # ------------------------------------------------------------------
        if header_findings is None and brand_findings is None:
            # Legacy compatibility mode when RiskScorer.calculate() is called standalone
            if self._is_suspicious_sender(sender):
                _add_indicator(
                    "suspicious_sender",
                    "suspicious_sender",
                    "high",
                    "Sender address displays anomalous domain, mismatched display name, or risky TLD.",
                    [f"From: {sender}"] if sender else [],
                    "RiskScorer",
                    "heuristic",
                )
        else:
            hdr_list = (header_findings or {}).get("findings", []) or []
            brand_list = (brand_findings or {}).get("findings", []) or []

            hdr_by_rule = {f["rule"]: f for f in hdr_list if "rule" in f}
            brand_by_rule = {f["rule"]: f for f in brand_list if "rule" in f}

            # Consolidate display-name / claimed-organization sender mismatch (avoid double counting)
            sender_mismatch_rules = [
                ("HeaderAnalyzer", "display_name_email_spoof", hdr_by_rule),
                ("HeaderAnalyzer", "display_name_domain_mismatch", hdr_by_rule),
                ("HeaderAnalyzer", "display_name_brand_mismatch", hdr_by_rule),
                ("BrandAnalyzer", "claimed_org_sender_mismatch", brand_by_rule),
                ("BrandAnalyzer", "claimed_brand_sender_mismatch", brand_by_rule),
            ]
            for src_name, rule_name, lookup in sender_mismatch_rules:
                if rule_name in lookup:
                    f_obj = lookup[rule_name]
                    _add_indicator(
                        "sender_identity_mismatch",
                        "sender_identity_mismatch",
                        f_obj.get("severity", "high"),
                        f_obj.get("description", "Sender identity conflicts with claimed organization."),
                        f_obj.get("evidence", []),
                        src_name,
                        f_obj.get("assessment_type", "heuristic"),
                    )
                    break

            # Fallback freemail/risky-TLD check only if Header/Brand didn't already flag sender mismatch
            if "sender_identity_mismatch" not in seen_keys and self._is_suspicious_sender(sender):
                _add_indicator(
                    "suspicious_sender",
                    "suspicious_sender",
                    "medium",
                    "Sender address uses a risky TLD or brand impersonation on webmail.",
                    [f"From: {sender}"] if sender else [],
                    "RiskScorer",
                    "heuristic",
                )

            if "reply_to_mismatch" in hdr_by_rule:
                f_obj = hdr_by_rule["reply_to_mismatch"]
                _add_indicator(
                    "reply_to_mismatch",
                    "reply_to_mismatch",
                    f_obj.get("severity", "medium"),
                    f_obj.get("description", "Reply-To domain differs from From domain."),
                    f_obj.get("evidence", []),
                    "HeaderAnalyzer",
                    "confirmed_fact",
                )

            if "unrelated_url_destination" in brand_by_rule:
                f_obj = brand_by_rule["unrelated_url_destination"]
                _add_indicator(
                    "unrelated_url_destination",
                    "unrelated_url_destination",
                    f_obj.get("severity", "high"),
                    f_obj.get("description", "Action link points to a domain unrelated to the claimed organization."),
                    f_obj.get("evidence", []),
                    "BrandAnalyzer",
                    "confirmed_fact",
                )

            if "identity_typosquatting" in brand_by_rule and "typosquatting_domain" not in seen_keys:
                f_obj = brand_by_rule["identity_typosquatting"]
                _add_indicator(
                    "typosquatting_domain",
                    "typosquatting_domain",
                    "high",
                    f_obj.get("description", "Domain resembles claimed or recipient organization."),
                    f_obj.get("evidence", []),
                    "BrandAnalyzer",
                    "heuristic",
                )

            # Authentication checks (missing != failure)
            if any(r in hdr_by_rule for r in ("spf_fail", "dkim_fail", "dmarc_fail")):
                fail_ev = []
                for r in ("spf_fail", "dkim_fail", "dmarc_fail"):
                    if r in hdr_by_rule:
                        fail_ev.extend(hdr_by_rule[r].get("evidence", []))
                _add_indicator(
                    "auth_failure",
                    "auth_failure",
                    "high",
                    "Confirmed email authentication failure (SPF/DKIM/DMARC FAIL).",
                    fail_ev[:3],
                    "HeaderAnalyzer",
                    "confirmed_fact",
                )
            elif any(r in hdr_by_rule for r in ("spf_softfail", "dkim_permerror")):
                soft_ev = []
                for r in ("spf_softfail", "dkim_permerror"):
                    if r in hdr_by_rule:
                        soft_ev.extend(hdr_by_rule[r].get("evidence", []))
                _add_indicator(
                    "auth_softfail",
                    "auth_softfail",
                    "medium",
                    "Email authentication returned SOFTFAIL or PERMERROR.",
                    soft_ev[:3],
                    "HeaderAnalyzer",
                    "confirmed_fact",
                )
            elif any(r in hdr_by_rule for r in ("spf_domain_unaligned", "dkim_domain_unaligned")):
                unalign_ev = []
                for r in ("spf_domain_unaligned", "dkim_domain_unaligned"):
                    if r in hdr_by_rule:
                        unalign_ev.extend(hdr_by_rule[r].get("evidence", []))
                _add_indicator(
                    "auth_unaligned",
                    "auth_unaligned",
                    "low",
                    "SPF/DKIM authenticated domain is not aligned with From header domain.",
                    unalign_ev[:2],
                    "HeaderAnalyzer",
                    "confirmed_fact",
                )

            # Timestamp consistency
            if "timestamp_inconsistency" in hdr_by_rule:
                f_obj = hdr_by_rule["timestamp_inconsistency"]
                _add_indicator(
                    "timestamp_inconsistency",
                    "timestamp_inconsistency",
                    f_obj.get("severity", "medium"),
                    f_obj.get("description", "Email Date header is inconsistent with Received timestamps."),
                    f_obj.get("evidence", []),
                    "HeaderAnalyzer",
                    "confirmed_fact",
                )

            # Received infrastructure / sequence anomalies
            infra_rules = (
                "suspicious_sending_infrastructure",
                "received_helo_rdns_mismatch",
                "received_sequence_inconsistency",
            )
            matched_infra = [hdr_by_rule[r] for r in infra_rules if r in hdr_by_rule]
            if matched_infra:
                _add_indicator(
                    "suspicious_sending_infrastructure",
                    "suspicious_sending_infrastructure",
                    "medium" if "suspicious_sending_infrastructure" in hdr_by_rule else "low",
                    matched_infra[0].get("description", "Suspicious sending infrastructure in Received chain."),
                    matched_infra[0].get("evidence", []),
                    "HeaderAnalyzer",
                    matched_infra[0].get("assessment_type", "heuristic"),
                )

        # ------------------------------------------------------------------
        # 4. Cross-Analyzer Correlations
        # ------------------------------------------------------------------
        if correlation_findings:
            for corr in correlation_findings.get("correlations", []) or []:
                rule_name = corr.get("rule", "")
                if rule_name:
                    _add_indicator(
                        rule_name,
                        rule_name,
                        corr.get("severity", "high"),
                        corr.get("description", "Cross-analyzer correlation detected."),
                        corr.get("evidence", []),
                        "CorrelationEngine",
                        corr.get("assessment_type", "heuristic"),
                    )

        # Calculate raw score and clamp between 0.0 and 100.0
        raw_score = sum(item["weight"] for item in applied_indicators)
        clamped_score = max(0.0, min(100.0, float(raw_score)))
        classification = self.classify(clamped_score)

        return {
            "risk_score": clamped_score,
            "classification": classification,
            "applied_indicators": applied_indicators,
            "thresholds": {
                "safe_max": self.safe_max,
                "suspicious_max": self.suspicious_max,
            },
        }

    def classify(self, score: float) -> str:
        """
        Classify a numerical score into Safe, Suspicious, or Phishing.

        :param score: Numeric risk score (0.0 to 100.0).
        :return: Classification string ('Safe', 'Suspicious', 'Phishing').
        """
        if score <= self.safe_max:
            return "Safe"
        elif score <= self.suspicious_max:
            return "Suspicious"
        return "Phishing"

    def _is_suspicious_sender(self, sender: str) -> bool:
        """
        Inspect sender string for webmail brand impersonation or risky TLDs.
        """
        if not sender:
            return False

        sender_lower = sender.lower()
        free_mail_providers = ("@gmail.com", "@yahoo.com", "@hotmail.com", "@outlook.com")
        impersonated_brands = ("paypal", "microsoft", "apple", "netflix", "bank", "security")

        if any(provider in sender_lower for provider in free_mail_providers):
            for brand in impersonated_brands:
                if brand in sender_lower.split("@")[0] or (
                    "<" in sender_lower and brand in sender_lower.split("<")[0]
                ):
                    return True

        risky_tlds = (".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".buzz", ".work", ".click", ".loan")
        if any(sender_lower.endswith(tld) or f"{tld}>" in sender_lower for tld in risky_tlds):
            return True

        return False
