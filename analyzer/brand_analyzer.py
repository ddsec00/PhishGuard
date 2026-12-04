"""
Brand and identity correlation module for PhishGuard detection engine.

Correlates claimed organizations/brands across the display name, email body,
and recipient domain against actual sender, Reply-To, and link destination
domains—while recognizing legitimate third-party Email Service Providers (ESPs).
"""

from email.utils import parseaddr
import re
from typing import Any, Dict, List, Optional, Set

from .base_analyzer import BaseAnalyzer
from .domain_utils import (
    KNOWN_BRAND_DOMAINS,
    domains_are_related,
    extract_domain_from_email,
    find_typosquatting_match,
    is_known_esp,
    parse_domain,
)
from .email_parser import ParsedEmail


class BrandAnalyzer(BaseAnalyzer):
    """
    Detects impersonation and identity inconsistencies across sender headers,
    email body signatures/claims, and URL destination domains.
    """

    DOMAIN_IN_TEXT_RE = re.compile(
        r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b",
        re.IGNORECASE,
    )
    EMAIL_IN_TEXT_RE = re.compile(
        r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}",
        re.IGNORECASE,
    )
    # Strip HTML tags when inspecting body text for claimed brands/signatures
    HTML_TAG_RE = re.compile(r"<[^>]+>")

    def __init__(self, name: Optional[str] = None) -> None:
        super().__init__(name=name or "BrandAnalyzer")

    def analyze(self, data: Any) -> Dict[str, Any]:
        """
        Analyze brand and organizational identity consistency.

        :param data: Dict with keys `parsed_email` and optional `url_findings`,
                     or a ParsedEmail instance.
        :return: Structured brand/identity findings dictionary.
        """
        if isinstance(data, ParsedEmail):
            parsed = data
            url_findings: Dict[str, Any] = {}
        elif isinstance(data, dict):
            parsed = data.get("parsed_email")
            url_findings = data.get("url_findings", {}) or {}
            if parsed is None:
                return self._empty_result()
        else:
            return self._empty_result()

        display_name, from_addr = parseaddr(parsed.sender or "")
        from_domain = extract_domain_from_email(from_addr)
        from_reg = parse_domain(from_domain).registrable_domain

        _, reply_to_addr = parseaddr(parsed.reply_to or "")
        reply_to_domain = extract_domain_from_email(reply_to_addr)
        reply_to_reg = parse_domain(reply_to_domain).registrable_domain

        _, recip_addr = parseaddr(parsed.recipient or "")
        recip_domain = extract_domain_from_email(recip_addr)
        recip_reg = parse_domain(recip_domain).registrable_domain

        # Collect URL destination registrable domains (skipping pure ESP tracking links only if needed)
        url_entries = url_findings.get("findings", []) or []
        dest_domains: List[str] = []
        action_dest_domains: List[str] = []
        for entry in url_entries:
            reg = entry.get("registrable_domain", "")
            src = entry.get("source", "")
            if reg and not entry.get("is_ip", False):
                if reg not in dest_domains:
                    dest_domains.append(reg)
                if src in ("html_href", "html_saferedirect", "html_form_action", "plain_text", "nested_redirect", "unknown"):
                    if reg not in action_dest_domains:
                        action_dest_domains.append(reg)

        # Extract claimed domains & brands from display name and email body
        claimed_domains: Set[str] = set()
        claimed_brands: Set[str] = set()
        claim_sources: Dict[str, List[str]] = {}

        def _record_claim(domain_or_brand: str, source_desc: str, is_brand: bool = False) -> None:
            if is_brand:
                claimed_brands.add(domain_or_brand)
            else:
                claimed_domains.add(domain_or_brand)
            claim_sources.setdefault(domain_or_brand, []).append(source_desc)

        # 1. Inspect From display name
        for emb_email in self.EMAIL_IN_TEXT_RE.findall(display_name):
            d = parse_domain(extract_domain_from_email(emb_email)).registrable_domain
            if d:
                _record_claim(d, f"Display name email ({emb_email})")

        for cand in self.DOMAIN_IN_TEXT_RE.findall(display_name):
            cp = parse_domain(cand)
            if cp.public_suffix and not cp.is_ip and len(cp.sld) >= 2:
                _record_claim(cp.registrable_domain, f"Display name ('{display_name}')")

        display_lower = display_name.lower()
        for brand in KNOWN_BRAND_DOMAINS:
            if re.search(rf"\b{re.escape(brand)}\b", display_lower):
                _record_claim(brand, f"Display name brand ('{display_name}')", is_brand=True)

        # 2. Inspect plain text & visible HTML body for claimed organization signatures/emails
        visible_body = self._extract_visible_body(parsed)
        for body_email in self.EMAIL_IN_TEXT_RE.findall(visible_body):
            # Skip recipient's own full email address when echoed in body
            if body_email.lower() == recip_addr:
                continue
            d = parse_domain(extract_domain_from_email(body_email)).registrable_domain
            if d:
                _record_claim(d, f"Body signature/contact ({body_email})")

        # If recipient's domain appears as an organization reference (e.g. "malware-traffic-analysis.net setup team")
        if recip_reg and recip_reg in visible_body.lower():
            _record_claim(recip_reg, f"Body organization/domain reference ('{recip_reg}')")

        findings: List[Dict[str, Any]] = []

        # Compare claimed domains against sender domain & destination URLs
        sender_uses_esp = is_known_esp(from_domain)
        unrelated_dest_domains: List[str] = []

        for claimed_dom in sorted(claimed_domains):
            # Check sender mismatch
            sender_matches_claim = bool(from_reg and domains_are_related(claimed_dom, from_reg))
            if from_reg and not sender_matches_claim:
                # Check if any destination link actually goes back to the claimed domain
                links_go_to_claimed = any(domains_are_related(claimed_dom, d) for d in action_dest_domains)
                if sender_uses_esp and links_go_to_claimed:
                    # Legitimate third-party ESP sending on behalf of claimed domain
                    pass
                else:
                    findings.append(
                        {
                            "rule": "claimed_org_sender_mismatch",
                            "severity": "high",
                            "description": (
                                f"Email claims organization/domain '{claimed_dom}' "
                                f"but was sent from unrelated domain '{from_reg}'."
                            ),
                            "evidence": claim_sources.get(claimed_dom, []) + [f"Sender domain: {from_reg}"],
                            "assessment_type": "confirmed_fact",
                        }
                    )

            # Check destination URL mismatch against claimed domain
            for dest_dom in action_dest_domains:
                if not domains_are_related(claimed_dom, dest_dom) and not is_known_esp(dest_dom):
                    if dest_dom not in unrelated_dest_domains:
                        unrelated_dest_domains.append(dest_dom)

        # Compare claimed known brands against sender & destination URLs
        for brand in sorted(claimed_brands):
            official_domains = KNOWN_BRAND_DOMAINS.get(brand, set())
            sender_is_official = from_reg in official_domains
            links_are_official = bool(action_dest_domains) and all(
                d in official_domains or is_known_esp(d) for d in action_dest_domains
            )

            if from_reg and not sender_is_official:
                if not (sender_uses_esp and links_are_official):
                    findings.append(
                        {
                            "rule": "claimed_brand_sender_mismatch",
                            "severity": "high",
                            "description": (
                                f"Email claims brand '{brand}' but sender domain '{from_reg}' "
                                f"is not an official {brand} domain."
                            ),
                            "evidence": claim_sources.get(brand, []) + [f"Sender domain: {from_reg}"],
                            "assessment_type": "confirmed_fact",
                        }
                    )

            for dest_dom in action_dest_domains:
                if dest_dom not in official_domains and not is_known_esp(dest_dom):
                    if dest_dom not in unrelated_dest_domains:
                        unrelated_dest_domains.append(dest_dom)

        # Also check if action URLs point to a completely different domain than BOTH From & Reply-To
        # when no claimed domain matched them (but avoid flagging normal newsletter ESPs linking to official site)
        if not claimed_domains and not claimed_brands and from_reg and action_dest_domains:
            for dest_dom in action_dest_domains:
                matches_from = domains_are_related(dest_dom, from_reg)
                matches_reply = bool(reply_to_reg and domains_are_related(dest_dom, reply_to_reg))
                if not matches_from and not matches_reply and not is_known_esp(dest_dom):
                    # Only treat as weak/contextual if no explicit claimed-brand mismatch exists
                    pass

        if unrelated_dest_domains:
            claimed_label = ", ".join(sorted(claimed_domains | claimed_brands)) or from_reg
            findings.append(
                {
                    "rule": "unrelated_url_destination",
                    "severity": "high",
                    "description": (
                        f"Email links point to domain(s) ({', '.join(unrelated_dest_domains)}) "
                        f"that are unrelated to claimed organization ({claimed_label})."
                    ),
                    "evidence": [
                        f"Claimed identity: {claimed_label}",
                        f"Destination domains: {', '.join(unrelated_dest_domains)}",
                    ],
                    "assessment_type": "confirmed_fact",
                }
            )

        # Check typosquatting / lookalike domains against claimed & recipient domains
        reference_domains = set(claimed_domains)
        if recip_reg:
            reference_domains.add(recip_reg)
        for check_dom in [from_reg, reply_to_reg] + action_dest_domains:
            if not check_dom:
                continue
            typo = find_typosquatting_match(check_dom, reference_domains=reference_domains)
            if typo:
                target, reason = typo
                findings.append(
                    {
                        "rule": "identity_typosquatting",
                        "severity": "high",
                        "description": (
                            f"Domain '{check_dom}' appears to be a lookalike ({reason}) of '{target}'."
                        ),
                        "evidence": [f"Suspicious domain: {check_dom}", f"Target domain: {target}"],
                        "assessment_type": "heuristic",
                    }
                )

        # Three-way identity inconsistency: Claimed org != Sender domain AND Claimed org != Link domain
        # AND Sender domain != Link domain
        three_way_mismatch = False
        if claimed_domains and from_reg and unrelated_dest_domains:
            if all(not domains_are_related(from_reg, d) for d in unrelated_dest_domains):
                three_way_mismatch = True

        return {
            "claimed_domains": sorted(claimed_domains),
            "claimed_brands": sorted(claimed_brands),
            "sender_domain": from_reg,
            "sender_is_esp": sender_uses_esp,
            "destination_domains": dest_domains,
            "unrelated_destination_domains": unrelated_dest_domains,
            "three_way_identity_mismatch": three_way_mismatch,
            "findings": findings,
            "is_suspicious": len(findings) > 0,
        }

    def _extract_visible_body(self, parsed: ParsedEmail) -> str:
        """Return plain text plus tag-stripped HTML body (excluding HTML attributes)."""
        parts = []
        if parsed.body_plain:
            parts.append(parsed.body_plain)
        if parsed.body_html:
            # Remove <style> and <script> blocks first, then tags
            cleaned = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", parsed.body_html, flags=re.IGNORECASE | re.DOTALL)
            cleaned = self.HTML_TAG_RE.sub(" ", cleaned)
            parts.append(" ".join(cleaned.split()))
        return "\n".join(parts)

    def _empty_result(self) -> Dict[str, Any]:
        return {
            "claimed_domains": [],
            "claimed_brands": [],
            "sender_domain": "",
            "sender_is_esp": False,
            "destination_domains": [],
            "unrelated_destination_domains": [],
            "three_way_identity_mismatch": False,
            "findings": [],
            "is_suspicious": False,
        }
