"""
Suspicious URL analysis module for PhishGuard detection engine.

Implements safe, offline heuristic inspection of URLs using proper domain/PSL
decomposition, structural obfuscation checks, redirect/attribute mismatch checks,
path & query parameter heuristics, and IDN/homograph/typosquatting detection.

Security guarantees:
- Never visits URLs, resolves DNS, executes JS, or triggers SSRF.
"""

import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from .base_analyzer import BaseAnalyzer
from .domain_utils import (
    KNOWN_BRAND_DOMAINS,
    domains_are_related,
    find_typosquatting_match,
    is_ip_host,
    parse_domain,
)


class URLAnalyzer(BaseAnalyzer):
    """
    Analyzes URLs for syntactic, structural, domain, and redirect phishing indicators.

    Inherits from BaseAnalyzer, implementing the common analyze() interface.
    """

    KNOWN_SHORTENERS: Set[str] = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "adf.ly",
        "bit.do",
        "rb.gy",
        "rebrand.ly",
        "short.link",
        "tiny.cc",
    }

    RISKY_TLDS: Set[str] = {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "top",
        "xyz",
        "work",
        "click",
        "loan",
        "fit",
        "surf",
        "buzz",
        "country",
        "kim",
        "icu",
        "pw",
    }

    TARGET_BRAND_KEYWORDS: Set[str] = set(KNOWN_BRAND_DOMAINS.keys()) | {
        "bank",
        "security-update",
        "account-verification",
    }

    SUSPICIOUS_PATH_TOKENS: Tuple[str, ...] = (
        "/admin/includes/",
        "/wp-includes/",
        "/wp-content/",
        "/update",
        "/verify",
        "/confirm",
        "/signin",
        "/login",
        "/webscr",
        "/ownership",
        "/validation",
        "/account-update",
    )

    EMAIL_VALUE_RE = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$", re.IGNORECASE)
    DOMAIN_IN_TEXT_RE = re.compile(
        r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+)\b",
        re.IGNORECASE,
    )

    def __init__(self, name: Optional[str] = None) -> None:
        super().__init__(name=name or "URLAnalyzer")

    def analyze(self, data: Any) -> Dict[str, Any]:
        """
        Analyze one or more URLs (str or ExtractedURL) for phishing indicators.

        :param data: A single URL string, ExtractedURL object, or iterable of them.
        :return: Structured dictionary containing findings for each URL and summary counts.
        """
        items: List[Any] = []

        if isinstance(data, str) or hasattr(data, "url"):
            items = [data]
        elif isinstance(data, (list, tuple, set)):
            items = [item for item in data if isinstance(item, str) or hasattr(item, "url")]

        findings: List[Dict[str, Any]] = []
        suspicious_count = 0
        indicator_summary: Dict[str, int] = {}
        destination_domains: List[str] = []

        for item in items:
            if isinstance(item, str):
                url = item
                source = "unknown"
                anchor_text = None
                redirect_targets: List[str] = []
                parent_url = None
            else:
                url = getattr(item, "url", "")
                source = getattr(item, "source", "unknown")
                anchor_text = getattr(item, "anchor_text", None)
                redirect_targets = list(getattr(item, "redirect_target_urls", []) or [])
                parent_url = getattr(item, "parent_url", None)

            url_finding = self.analyze_single_url(
                url,
                source=source,
                anchor_text=anchor_text,
                redirect_targets=redirect_targets,
                parent_url=parent_url,
            )
            findings.append(url_finding)

            reg_dom = url_finding.get("registrable_domain", "")
            if reg_dom and reg_dom not in destination_domains:
                destination_domains.append(reg_dom)

            if url_finding["is_suspicious"]:
                suspicious_count += 1
            for ind in url_finding["indicators"]:
                rule_name = ind["rule"]
                indicator_summary[rule_name] = indicator_summary.get(rule_name, 0) + 1

        return {
            "total_urls": len(items),
            "suspicious_urls_count": suspicious_count,
            "destination_domains": destination_domains,
            "findings": findings,
            "indicator_summary": indicator_summary,
        }

    def analyze_single_url(
        self,
        url: str,
        source: str = "unknown",
        anchor_text: Optional[str] = None,
        redirect_targets: Optional[List[str]] = None,
        parent_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Analyze a single URL and return detailed structured decomposition & indicators.
        """
        indicators: List[Dict[str, str]] = []

        try:
            parsed = urlparse(url)
            if not parsed.scheme or not parsed.netloc:
                raise ValueError("Missing scheme or netloc")
        except Exception:
            return {
                "url": url,
                "source": source,
                "scheme": "",
                "hostname": "",
                "registrable_domain": "",
                "subdomain": "",
                "tld": "",
                "path": "",
                "query_params": {},
                "is_ip": False,
                "indicators": [
                    {
                        "rule": "malformed_url",
                        "description": "URL cannot be parsed by standard URL parser.",
                        "severity": "medium",
                    }
                ],
                "suspicious_count": 1,
                "is_suspicious": True,
            }

        scheme = (parsed.scheme or "").lower()
        hostname = (parsed.hostname or "").lower()
        netloc = (parsed.netloc or "").lower()
        path = parsed.path or ""
        path_lower = path.lower()
        query_params = parse_qs(parsed.query, keep_blank_values=True)

        dom = parse_domain(hostname)
        subdomain_labels = [lbl for lbl in dom.subdomain.split(".") if lbl] if dom.subdomain else []

        # Rule 1: Raw IP address used as hostname
        if dom.is_ip:
            indicators.append(
                {
                    "rule": "ip_address_host",
                    "description": f"URL uses raw IP address '{dom.hostname}' instead of a registered domain.",
                    "severity": "high",
                }
            )

        # Rule 2: URL shortener
        if dom.hostname in self.KNOWN_SHORTENERS or dom.registrable_domain in self.KNOWN_SHORTENERS:
            indicators.append(
                {
                    "rule": "url_shortener",
                    "description": f"URL uses shortening service '{dom.registrable_domain}' concealing final destination.",
                    "severity": "medium",
                }
            )

        # Rule 3: Deceptive '@' symbol in URL authority
        if "@" in netloc:
            indicators.append(
                {
                    "rule": "misleading_at_symbol",
                    "description": "URL contains '@' in authority section, masking true destination host.",
                    "severity": "high",
                }
            )

        # Rule 4: Unicode homograph / mixed-script / Punycode IDN check
        if dom.has_mixed_scripts:
            indicators.append(
                {
                    "rule": "homograph_domain",
                    "description": (
                        f"Domain '{dom.unicode_hostname}' mixes character scripts or uses lookalike "
                        "Unicode characters (potential homograph attack)."
                    ),
                    "severity": "high",
                }
            )
        elif dom.is_idn:
            indicators.append(
                {
                    "rule": "idn_domain",
                    "description": f"Domain '{dom.hostname}' uses Internationalized Domain Name (IDN / Punycode).",
                    "severity": "low",
                }
            )

        # Rule 5: Typosquatting check against known high-value brand domains
        if not dom.is_ip:
            typo_match = find_typosquatting_match(dom.hostname)
            if typo_match:
                target, reason = typo_match
                indicators.append(
                    {
                        "rule": "typosquatting_domain",
                        "description": (
                            f"Domain '{dom.registrable_domain}' closely resembles '{target}' ({reason})."
                        ),
                        "severity": "high",
                    }
                )

        # Rule 6: Excessive subdomain hierarchy (>= 3 subdomain labels, e.g. a.b.c.example.com)
        if not dom.is_ip and len(subdomain_labels) >= 3:
            indicators.append(
                {
                    "rule": "excessive_subdomains",
                    "description": f"Excessive subdomain nesting ({len(subdomain_labels)} subdomain levels).",
                    "severity": "medium",
                }
            )

        # Rule 7: Brand keyword impersonation inside non-official domain
        if not dom.is_ip:
            for brand in self.TARGET_BRAND_KEYWORDS:
                official = KNOWN_BRAND_DOMAINS.get(brand, {f"{brand}.com"})
                if brand in dom.hostname and dom.registrable_domain not in official:
                    indicators.append(
                        {
                            "rule": "brand_impersonation",
                            "description": (
                                f"Hostname '{dom.hostname}' references '{brand}' on non-official "
                                f"domain '{dom.registrable_domain}'."
                            ),
                            "severity": "high",
                        }
                    )
                    break

        # Rule 8: Risky TLD (checked using proper public_suffix from PSL parser)
        suffix_top = dom.public_suffix.split(".")[-1] if dom.public_suffix else ""
        if suffix_top in self.RISKY_TLDS:
            indicators.append(
                {
                    "rule": "risky_tld",
                    "description": f"Domain uses high-risk Top-Level Domain '.{suffix_top}'.",
                    "severity": "medium",
                }
            )

        # Rule 9: Redirect attribute / nested redirect mismatch
        if redirect_targets:
            different_targets = []
            for r_url in redirect_targets:
                r_host = (urlparse(r_url).hostname or "").lower()
                if r_host and not domains_are_related(r_host, dom.hostname):
                    different_targets.append(r_url)
            if different_targets:
                indicators.append(
                    {
                        "rule": "redirect_destination_mismatch",
                        "description": (
                            f"Link has associated redirect target ({different_targets[0]}) "
                            f"pointing to a different domain than '{dom.registrable_domain}'."
                        ),
                        "severity": "medium",
                    }
                )

        if source == "nested_redirect" and parent_url:
            p_host = (urlparse(parent_url).hostname or "").lower()
            if p_host and not domains_are_related(p_host, dom.hostname):
                indicators.append(
                    {
                        "rule": "nested_redirect_url",
                        "description": (
                            f"URL was embedded as a redirect parameter inside '{p_host}' "
                            f"pointing to '{dom.registrable_domain}'."
                        ),
                        "severity": "medium",
                    }
                )

        # Rule 10: Visible anchor text displays a DIFFERENT domain than actual href
        if anchor_text:
            for txt_domain in self.DOMAIN_IN_TEXT_RE.findall(anchor_text):
                txt_parsed = parse_domain(txt_domain)
                if (
                    txt_parsed.public_suffix
                    and not txt_parsed.is_ip
                    and not domains_are_related(txt_parsed.registrable_domain, dom.registrable_domain)
                ):
                    indicators.append(
                        {
                            "rule": "anchor_text_domain_mismatch",
                            "description": (
                                f"Visible link text displays '{txt_parsed.registrable_domain}' "
                                f"while actual href points to '{dom.registrable_domain}'."
                            ),
                            "severity": "high",
                        }
                    )
                    break

        # Rule 11: Suspicious URL path patterns (weak/contextual signal)
        matched_paths = [tok for tok in self.SUSPICIOUS_PATH_TOKENS if tok in path_lower]
        if matched_paths:
            # Deep nested administrative/arbitrary script path like /admin/includes/00/update
            has_deep_script_path = bool(
                re.search(r"/(?:admin|includes|wp-content|wp-includes)/\w+", path_lower)
            )
            indicators.append(
                {
                    "rule": "suspicious_url_path",
                    "description": (
                        f"URL path '{path}' contains sensitive action/script path ({matched_paths[0]})."
                    ),
                    "severity": "medium" if has_deep_script_path else "low",
                }
            )

        # Rule 12: Suspicious query parameters (e.g. target email pre-filled in ?email=...)
        for q_key, q_vals in query_params.items():
            q_key_lower = q_key.lower()
            if q_key_lower in ("email", "user", "username", "login", "e", "account") and any(
                self.EMAIL_VALUE_RE.match(unquote(v).strip()) for v in q_vals if v
            ):
                indicators.append(
                    {
                        "rule": "prefilled_target_email_param",
                        "description": (
                            f"URL query parameter '{q_key}' embeds a recipient email address "
                            "(common credential-harvesting personalization technique)."
                        ),
                        "severity": "low",
                    }
                )
                break

        # Rule 13: URL obfuscation (excessive percent-encoding or integer/hex host)
        if len(re.findall(r"%[0-9a-fA-F]{2}", url)) >= 6 or "//" in path:
            indicators.append(
                {
                    "rule": "url_obfuscation",
                    "description": "URL contains heavy percent-encoding or double-slash path obfuscation.",
                    "severity": "medium",
                }
            )

        # Rule 14: Excessive URL length (> 75 chars, weak indicator)
        if len(url) > 75:
            indicators.append(
                {
                    "rule": "excessive_length",
                    "description": f"Unusually long URL ({len(url)} characters).",
                    "severity": "low",
                }
            )

        # Rule 15: Unencrypted HTTP protocol (weak indicator)
        if scheme == "http":
            indicators.append(
                {
                    "rule": "http_unencrypted",
                    "description": "URL uses unencrypted HTTP protocol instead of HTTPS.",
                    "severity": "low",
                }
            )

        # Classify as suspicious if any high/medium indicator, or >= 2 low indicators
        is_suspicious = (
            any(i["severity"] in ("high", "medium") for i in indicators)
            or len(indicators) >= 2
        )

        return {
            "url": url,
            "source": source,
            "scheme": scheme,
            "hostname": dom.hostname,
            "unicode_hostname": dom.unicode_hostname,
            "subdomain": dom.subdomain,
            "registrable_domain": dom.registrable_domain,
            "tld": dom.public_suffix,
            "path": path,
            "query_params": {k: v for k, v in query_params.items()},
            "is_ip": dom.is_ip,
            "is_idn": dom.is_idn,
            "anchor_text": anchor_text,
            "redirect_targets": redirect_targets or [],
            "indicators": indicators,
            "suspicious_count": len(indicators),
            "is_suspicious": is_suspicious,
        }

    def _is_ip_address(self, host: str) -> bool:
        """Backward-compatible wrapper around domain_utils.is_ip_host."""
        return is_ip_host(host)
