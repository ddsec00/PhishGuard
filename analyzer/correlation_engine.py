"""
Cross-analyzer correlation module for PhishGuard detection engine.

Combines independent findings from HeaderAnalyzer, URLAnalyzer, BrandAnalyzer,
and ContentAnalyzer to recognize multi-component phishing campaigns while avoiding
false positives on legitimate emails (such as third-party ESP newsletters).
"""

from typing import Any, Dict, List


class CorrelationEngine:
    """
    Evaluates cross-component relationships across email headers, identity/brand
    claims, extracted URLs, and social-engineering language.
    """

    def correlate(
        self,
        header_findings: Dict[str, Any],
        url_findings: Dict[str, Any],
        brand_findings: Dict[str, Any],
        content_findings: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Identify compound phishing patterns across multiple analyzers.

        :return: Dictionary containing correlated findings and summary flags.
        """
        correlations: List[Dict[str, Any]] = []

        header_rules = {f["rule"] for f in header_findings.get("findings", []) if "rule" in f}
        brand_rules = {f["rule"] for f in brand_findings.get("findings", []) if "rule" in f}
        url_summary = url_findings.get("indicator_summary", {}) or {}
        content_cats = set(content_findings.get("categories_detected", []) or [])

        auth = header_findings.get("authentication", {}) or {}
        has_auth_failure = bool(auth.get("has_auth_failure", False))

        has_identity_mismatch = bool(
            brand_findings.get("three_way_identity_mismatch")
            or brand_rules & {"claimed_org_sender_mismatch", "claimed_brand_sender_mismatch", "unrelated_url_destination"}
            or header_rules & {"display_name_domain_mismatch", "display_name_brand_mismatch", "display_name_email_spoof", "reply_to_mismatch"}
        )

        has_pretext_or_lure = bool(
            content_cats
            & {
                "account_verification_pretext",
                "credential_harvesting",
                "account_threats",
                "sensitive_personal_info",
                "financial_solicitation",
            }
            or content_findings.get("has_social_engineering_pretext")
            or ("urgency_pressure" in content_cats and len(content_cats) >= 2)
        )

        has_deceptive_url_signal = bool(
            url_findings.get("suspicious_urls_count", 0) > 0
            or set(url_summary.keys())
            & {
                "ip_address_host",
                "brand_impersonation",
                "homograph_domain",
                "typosquatting_domain",
                "misleading_at_symbol",
                "redirect_destination_mismatch",
                "nested_redirect_url",
                "anchor_text_domain_mismatch",
                "suspicious_url_path",
                "prefilled_target_email_param",
                "risky_tld",
                "url_shortener",
            }
        )

        has_infra_or_time_anomaly = bool(
            header_rules
            & {
                "timestamp_inconsistency",
                "suspicious_sending_infrastructure",
                "received_helo_rdns_mismatch",
                "received_sequence_inconsistency",
            }
        )

        # Correlation 1: Cross-analyzer impersonation campaign
        # Claimed organization/brand mismatch + unrelated/deceptive destination + phishing pretext
        if has_identity_mismatch and (has_pretext_or_lure or "urgency_pressure" in content_cats) and (
            url_findings.get("total_urls", 0) > 0 or brand_findings.get("unrelated_destination_domains")
        ):
            evidence_parts: List[str] = []
            claimed = brand_findings.get("claimed_domains") or brand_findings.get("claimed_brands")
            if claimed:
                evidence_parts.append(f"Claimed identity: {', '.join(claimed)}")
            if brand_findings.get("sender_domain"):
                evidence_parts.append(f"Sender domain: {brand_findings['sender_domain']}")
            if brand_findings.get("unrelated_destination_domains"):
                evidence_parts.append(
                    f"Unrelated destination(s): {', '.join(brand_findings['unrelated_destination_domains'])}"
                )
            if content_cats:
                evidence_parts.append(f"Content categories: {', '.join(sorted(content_cats))}")

            correlations.append(
                {
                    "rule": "cross_analyzer_impersonation_phishing",
                    "severity": "critical",
                    "description": (
                        "Correlated impersonation attack: claimed organization identity conflicts with "
                        "sender and/or destination URLs while urging account verification or action."
                    ),
                    "evidence": evidence_parts,
                    "assessment_type": "heuristic",
                }
            )

        # Correlation 2: Deceptive/redirected URL combined with social-engineering pretext
        if has_pretext_or_lure and has_deceptive_url_signal and not any(
            c["rule"] == "cross_analyzer_impersonation_phishing" for c in correlations
        ):
            correlations.append(
                {
                    "rule": "deceptive_link_with_pretext",
                    "severity": "high",
                    "description": (
                        "Social-engineering pretext or credential solicitation is paired with "
                        "suspicious URL characteristics, redirects, or pre-filled target parameters."
                    ),
                    "evidence": [
                        f"Content categories: {', '.join(sorted(content_cats))}",
                        f"URL indicators: {', '.join(sorted(url_summary.keys()))}",
                    ],
                    "assessment_type": "heuristic",
                }
            )

        # Correlation 3: Confirmed authentication failure + identity or link anomaly
        if has_auth_failure and (has_identity_mismatch or has_deceptive_url_signal or has_pretext_or_lure):
            failed_mechs = [
                mech.upper()
                for mech in ("spf", "dkim", "dmarc")
                if auth.get(mech, {}).get("status") in ("FAIL", "SOFTFAIL", "PERMERROR")
            ]
            correlations.append(
                {
                    "rule": "auth_failure_with_phishing_signals",
                    "severity": "high",
                    "description": (
                        f"Email authentication failure ({', '.join(failed_mechs)}) co-occurs with "
                        "identity inconsistencies or phishing indicators."
                    ),
                    "evidence": [f"Failed mechanisms: {', '.join(failed_mechs)}"],
                    "assessment_type": "confirmed_fact",
                }
            )

        # Correlation 4: Infrastructure/timestamp anomaly reinforcing identity or pretext warning
        if has_infra_or_time_anomaly and (has_identity_mismatch or has_pretext_or_lure):
            infra_rules = sorted(
                header_rules
                & {
                    "timestamp_inconsistency",
                    "suspicious_sending_infrastructure",
                    "received_helo_rdns_mismatch",
                    "received_sequence_inconsistency",
                }
            )
            correlations.append(
                {
                    "rule": "header_anomaly_reinforces_impersonation",
                    "severity": "medium",
                    "description": (
                        "Header transmission or timestamp anomalies reinforce sender identity "
                        "inconsistencies or social-engineering cues."
                    ),
                    "evidence": [f"Header anomalies: {', '.join(infra_rules)}"],
                    "assessment_type": "heuristic",
                }
            )

        return {
            "correlations": correlations,
            "correlation_count": len(correlations),
            "has_correlated_threat": len(correlations) > 0,
        }
