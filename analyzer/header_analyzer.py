"""
Email header analysis module for PhishGuard detection engine.

Inspects parsed email headers for:
  A. Sender identity inconsistencies (Display Name, From, Reply-To, Return-Path, Sender)
  B. Email authentication signals (SPF, DKIM, DMARC, Authentication-Results, Received-SPF)
  C. Received header transmission path reconstruction & infrastructure anomalies
  D. Timestamp consistency between Date header and Received hop timestamps (UTC-normalized)
"""

from datetime import datetime, timezone
from email.utils import parseaddr, parsedate_to_datetime
import re
from typing import Any, Dict, List, Optional, Tuple

from .base_analyzer import BaseAnalyzer
from .domain_utils import (
    KNOWN_BRAND_DOMAINS,
    domains_are_related,
    extract_domain_from_email,
    is_ip_host,
    is_known_esp,
    parse_domain,
)
from .email_parser import ParsedEmail


class HeaderAnalyzer(BaseAnalyzer):
    """
    Analyzes email headers for identity spoofing, authentication results,
    routing anomalies, and timestamp inconsistencies.
    """

    VALID_AUTH_STATUSES = {
        "pass": "PASS",
        "fail": "FAIL",
        "hardfail": "FAIL",
        "softfail": "SOFTFAIL",
        "neutral": "NONE",
        "none": "NONE",
        "temperror": "TEMPERROR",
        "permerror": "PERMERROR",
    }

    # Patterns indicating residential, dynamic, or ISP client hostnames rather than
    # dedicated corporate mail servers when appearing in originating external hops.
    SUSPICIOUS_ORIGIN_RDNS_RE = re.compile(
        r"(?:^|[.-])(static|dhcp|dyn|dynamic|dsl|adsl|vdsl|dialup|cable|broadband|pppoe|pool)(?:[.-]|$)"
        r"|^\d{1,3}(?:[-.]\d{1,3}){3}\.",
        re.IGNORECASE,
    )

    # Extract domain names appearing inside display names (e.g. "example.com Support")
    DOMAIN_IN_TEXT_RE = re.compile(
        r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b",
        re.IGNORECASE,
    )

    EMAIL_IN_TEXT_RE = re.compile(
        r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}",
        re.IGNORECASE,
    )

    IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")

    def __init__(self, name: Optional[str] = None) -> None:
        super().__init__(name=name or "HeaderAnalyzer")

    def analyze(self, data: Any) -> Dict[str, Any]:
        """
        Analyze headers from a ParsedEmail instance (or dict).

        :param data: ParsedEmail object.
        :return: Structured header analysis dictionary.
        """
        if isinstance(data, ParsedEmail):
            parsed = data
        elif isinstance(data, dict):
            parsed = ParsedEmail(
                sender=data.get("sender", ""),
                recipient=data.get("recipient", ""),
                subject=data.get("subject", ""),
                date=data.get("date", ""),
                headers=data.get("headers", {}),
                header_values=data.get("header_values", {}),
                reply_to=data.get("reply_to", ""),
                return_path=data.get("return_path", ""),
                sender_header=data.get("sender_header", ""),
            )
        else:
            return {
                "sender_identity": {},
                "authentication": {},
                "received_chain": [],
                "timestamp_analysis": {},
                "findings": [],
                "is_suspicious": False,
            }

        findings: List[Dict[str, Any]] = []

        # A. Sender identity analysis
        sender_identity = self._analyze_sender_identity(parsed, findings)

        # B. Email authentication analysis (SPF, DKIM, DMARC)
        authentication = self._analyze_authentication(
            parsed, sender_identity.get("from_domain", ""), findings
        )

        # C. Received header chain analysis
        received_chain, chain_summary = self._analyze_received_headers(
            parsed, sender_identity.get("from_domain", ""), findings
        )

        # D. Timestamp consistency (Date vs Received)
        timestamp_analysis = self._analyze_timestamps(parsed, received_chain, findings)

        high_or_medium = any(f["severity"] in ("high", "medium") for f in findings)
        return {
            "sender_identity": sender_identity,
            "authentication": authentication,
            "received_chain": received_chain,
            "received_summary": chain_summary,
            "timestamp_analysis": timestamp_analysis,
            "findings": findings,
            "is_suspicious": high_or_medium or len(findings) >= 2,
        }

    # ------------------------------------------------------------------
    # A. Sender Identity Inconsistencies
    # ------------------------------------------------------------------
    def _analyze_sender_identity(
        self,
        parsed: ParsedEmail,
        findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        display_name, from_addr = parseaddr(parsed.sender or "")
        display_name = display_name.strip()
        from_addr = from_addr.strip().lower()
        from_domain = extract_domain_from_email(from_addr)
        from_parsed = parse_domain(from_domain)

        _, reply_to_addr = parseaddr(parsed.reply_to or "")
        reply_to_addr = reply_to_addr.strip().lower()
        reply_to_domain = extract_domain_from_email(reply_to_addr)

        _, return_path_addr = parseaddr(parsed.return_path or "")
        return_path_addr = return_path_addr.strip().lower()
        return_path_domain = extract_domain_from_email(return_path_addr)

        _, sender_hdr_addr = parseaddr(parsed.sender_header or "")
        sender_hdr_addr = sender_hdr_addr.strip().lower()
        sender_hdr_domain = extract_domain_from_email(sender_hdr_addr)

        identity = {
            "display_name": display_name,
            "from_address": from_addr,
            "from_domain": from_domain,
            "from_registrable_domain": from_parsed.registrable_domain,
            "reply_to_address": reply_to_addr,
            "reply_to_domain": reply_to_domain,
            "return_path_address": return_path_addr,
            "return_path_domain": return_path_domain,
            "sender_header_address": sender_hdr_addr,
            "sender_header_domain": sender_hdr_domain,
            "claimed_display_domains": [],
            "claimed_display_brands": [],
            "has_identity_mismatch": False,
        }

        if not from_domain:
            return identity

        # 1. Check if display name contains an email address from a different domain
        embedded_emails = self.EMAIL_IN_TEXT_RE.findall(display_name)
        for emb_email in embedded_emails:
            emb_domain = extract_domain_from_email(emb_email)
            if emb_domain and not domains_are_related(emb_domain, from_domain):
                identity["claimed_display_domains"].append(emb_domain)
                identity["has_identity_mismatch"] = True
                findings.append(
                    {
                        "rule": "display_name_email_spoof",
                        "severity": "high",
                        "description": (
                            f"Display name embeds email address '{emb_email}' "
                            f"which does not match actual sender domain '{from_domain}'."
                        ),
                        "evidence": [f"From: {parsed.sender}"],
                        "assessment_type": "confirmed_fact",
                    }
                )

        # 2. Check if display name embeds a domain name (e.g. "malware-traffic-analysis.net Support")
        for candidate in self.DOMAIN_IN_TEXT_RE.findall(display_name):
            cand_parsed = parse_domain(candidate)
            if not cand_parsed.public_suffix or cand_parsed.is_ip:
                continue
            # Ignore generic honorifics or abbreviations like "inc.", "co."
            if len(cand_parsed.sld) < 2:
                continue
            if not domains_are_related(cand_parsed.registrable_domain, from_domain):
                identity["claimed_display_domains"].append(cand_parsed.registrable_domain)
                identity["has_identity_mismatch"] = True
                findings.append(
                    {
                        "rule": "display_name_domain_mismatch",
                        "severity": "high",
                        "description": (
                            f"Display name '{display_name}' references domain "
                            f"'{cand_parsed.registrable_domain}', which is unrelated to "
                            f"the actual sending domain '{from_parsed.registrable_domain}'."
                        ),
                        "evidence": [
                            f"Display name: {display_name}",
                            f"Actual From address: {from_addr}",
                        ],
                        "assessment_type": "heuristic",
                    }
                )

        # 3. Check if display name mentions a known major brand while sent from an unrelated domain
        display_lower = display_name.lower()
        for brand, official_domains in KNOWN_BRAND_DOMAINS.items():
            if re.search(rf"\b{re.escape(brand)}\b", display_lower):
                if from_parsed.registrable_domain not in official_domains:
                    identity["claimed_display_brands"].append(brand)
                    identity["has_identity_mismatch"] = True
                    # Distinguish freemail/unrelated domain from known ESP
                    is_esp = is_known_esp(from_domain)
                    findings.append(
                        {
                            "rule": "display_name_brand_mismatch",
                            "severity": "medium" if is_esp else "high",
                            "description": (
                                f"Display name claims brand '{brand}', but sender domain "
                                f"'{from_parsed.registrable_domain}' is not an official {brand} domain."
                            ),
                            "evidence": [
                                f"Display name: {display_name}",
                                f"Actual From address: {from_addr}",
                            ],
                            "assessment_type": "heuristic",
                        }
                    )
                    break

        # 4. Check Reply-To mismatch
        if reply_to_domain and not domains_are_related(reply_to_domain, from_domain):
            if not is_known_esp(reply_to_domain):
                identity["has_identity_mismatch"] = True
                findings.append(
                    {
                        "rule": "reply_to_mismatch",
                        "severity": "medium",
                        "description": (
                            f"Reply-To domain '{reply_to_domain}' differs from From domain "
                            f"'{from_domain}'."
                        ),
                        "evidence": [
                            f"From: {from_addr}",
                            f"Reply-To: {reply_to_addr}",
                        ],
                        "assessment_type": "confirmed_fact",
                    }
                )

        # 5. Check Return-Path mismatch (ignoring well-known legitimate ESP bounce domains)
        if return_path_domain and not domains_are_related(return_path_domain, from_domain):
            if not is_known_esp(return_path_domain):
                findings.append(
                    {
                        "rule": "return_path_mismatch",
                        "severity": "low",
                        "description": (
                            f"Return-Path domain '{return_path_domain}' differs from From domain "
                            f"'{from_domain}' and is not a recognized email service provider."
                        ),
                        "evidence": [
                            f"From: {from_addr}",
                            f"Return-Path: {return_path_addr}",
                        ],
                        "assessment_type": "confirmed_fact",
                    }
                )

        return identity

    # ------------------------------------------------------------------
    # B. Email Authentication (SPF, DKIM, DMARC)
    # ------------------------------------------------------------------
    def _analyze_authentication(
        self,
        parsed: ParsedEmail,
        from_domain: str,
        findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        auth_results_headers = parsed.get_headers("Authentication-Results")
        received_spf_headers = parsed.get_headers("Received-SPF")
        dkim_sig_headers = parsed.get_headers("DKIM-Signature")

        spf_status = "NOT_FOUND"
        dkim_status = "NOT_FOUND"
        dmarc_status = "NOT_FOUND"
        spf_domain = ""
        dkim_domain = ""
        dmarc_domain = ""
        raw_evidence: List[str] = []

        # Parse Authentication-Results headers (prefer topmost / first header)
        for hdr in auth_results_headers:
            raw_evidence.append(f"Authentication-Results: {hdr}")
            lower = hdr.lower()

            spf_match = re.search(r"\bspf=([a-z]+)\b", lower)
            if spf_match and spf_status == "NOT_FOUND":
                spf_status = self.VALID_AUTH_STATUSES.get(spf_match.group(1), "NONE")
                mailfrom = re.search(r"smtp\.mailfrom=([^\s;]+)", lower)
                if mailfrom:
                    val = mailfrom.group(1).strip()
                    spf_domain = extract_domain_from_email(val) if "@" in val else val

            dkim_match = re.search(r"\bdkim=([a-z]+)\b", lower)
            if dkim_match and dkim_status == "NOT_FOUND":
                dkim_status = self.VALID_AUTH_STATUSES.get(dkim_match.group(1), "NONE")
                hdr_d = re.search(r"header\.d=([^\s;]+)", lower)
                if hdr_d:
                    dkim_domain = hdr_d.group(1).strip()

            dmarc_match = re.search(r"\bdmarc=([a-z]+)\b", lower)
            if dmarc_match and dmarc_status == "NOT_FOUND":
                dmarc_status = self.VALID_AUTH_STATUSES.get(dmarc_match.group(1), "NONE")
                hdr_from = re.search(r"header\.from=([^\s;]+)", lower)
                if hdr_from:
                    dmarc_domain = hdr_from.group(1).strip()

        # Fallback to Received-SPF if SPF not found in Authentication-Results
        if spf_status == "NOT_FOUND" and received_spf_headers:
            spf_hdr = received_spf_headers[0]
            raw_evidence.append(f"Received-SPF: {spf_hdr}")
            spf_lead = re.match(r"^\s*([a-z]+)\b", spf_hdr.lower())
            if spf_lead:
                spf_status = self.VALID_AUTH_STATUSES.get(spf_lead.group(1), "NONE")
            env_from = re.search(r"envelope-from=([^\s;]+)", spf_hdr.lower())
            if env_from:
                val = env_from.group(1).strip("<>")
                spf_domain = extract_domain_from_email(val) if "@" in val else val

        # Extract DKIM signing domain from DKIM-Signature if present
        if dkim_sig_headers and not dkim_domain:
            d_match = re.search(r"\bd=([^\s;]+)", dkim_sig_headers[0].lower())
            if d_match:
                dkim_domain = d_match.group(1).strip()

        # Check alignment against From domain
        spf_aligned = bool(
            from_domain and spf_domain and domains_are_related(spf_domain, from_domain)
        )
        dkim_aligned = bool(
            from_domain and dkim_domain and domains_are_related(dkim_domain, from_domain)
        )

        # Evaluate confirmed authentication failures ONLY (missing headers != failure)
        if spf_status == "FAIL":
            findings.append(
                {
                    "rule": "spf_fail",
                    "severity": "high",
                    "description": "SPF authentication explicitly failed (FAIL).",
                    "evidence": raw_evidence[:2],
                    "assessment_type": "confirmed_fact",
                }
            )
        elif spf_status in ("SOFTFAIL", "PERMERROR"):
            findings.append(
                {
                    "rule": "spf_softfail",
                    "severity": "medium",
                    "description": f"SPF authentication returned {spf_status}.",
                    "evidence": raw_evidence[:2],
                    "assessment_type": "confirmed_fact",
                }
            )

        if dkim_status == "FAIL":
            findings.append(
                {
                    "rule": "dkim_fail",
                    "severity": "high",
                    "description": "DKIM signature verification failed (FAIL).",
                    "evidence": raw_evidence[:2],
                    "assessment_type": "confirmed_fact",
                }
            )
        elif dkim_status == "PERMERROR":
            findings.append(
                {
                    "rule": "dkim_permerror",
                    "severity": "medium",
                    "description": "DKIM signature verification encountered PERMERROR.",
                    "evidence": raw_evidence[:2],
                    "assessment_type": "confirmed_fact",
                }
            )

        if dmarc_status == "FAIL":
            findings.append(
                {
                    "rule": "dmarc_fail",
                    "severity": "high",
                    "description": "DMARC authentication policy check failed (FAIL).",
                    "evidence": raw_evidence[:2],
                    "assessment_type": "confirmed_fact",
                }
            )

        # Check alignment mismatch when PASS was only for an unrelated non-ESP domain
        if (
            spf_status == "PASS"
            and spf_domain
            and from_domain
            and not spf_aligned
            and not is_known_esp(spf_domain)
        ):
            findings.append(
                {
                    "rule": "spf_domain_unaligned",
                    "severity": "low",
                    "description": (
                        f"SPF passed for '{spf_domain}', which is unaligned with "
                        f"From domain '{from_domain}'."
                    ),
                    "evidence": [f"From: {from_domain}", f"SPF mailfrom: {spf_domain}"],
                    "assessment_type": "confirmed_fact",
                }
            )

        if (
            dkim_status == "PASS"
            and dkim_domain
            and from_domain
            and not dkim_aligned
            and not is_known_esp(dkim_domain)
        ):
            findings.append(
                {
                    "rule": "dkim_domain_unaligned",
                    "severity": "low",
                    "description": (
                        f"DKIM passed for '{dkim_domain}', which is unaligned with "
                        f"From domain '{from_domain}'."
                    ),
                    "evidence": [f"From: {from_domain}", f"DKIM d=: {dkim_domain}"],
                    "assessment_type": "confirmed_fact",
                }
            )

        return {
            "spf": {"status": spf_status, "domain": spf_domain, "aligned": spf_aligned},
            "dkim": {"status": dkim_status, "domain": dkim_domain, "aligned": dkim_aligned},
            "dmarc": {"status": dmarc_status, "domain": dmarc_domain},
            "has_auth_headers": bool(auth_results_headers or received_spf_headers or dkim_sig_headers),
            "has_auth_failure": any(
                s in ("FAIL", "SOFTFAIL", "PERMERROR") for s in (spf_status, dkim_status, dmarc_status)
            ),
        }

    # ------------------------------------------------------------------
    # C. Received Header Chain Analysis
    # ------------------------------------------------------------------
    def _analyze_received_headers(
        self,
        parsed: ParsedEmail,
        from_domain: str,
        findings: List[Dict[str, Any]],
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        received_headers = parsed.get_headers("Received")
        chain: List[Dict[str, Any]] = []

        for idx, raw_hop in enumerate(received_headers):
            hop = self._parse_received_hop(raw_hop, index=idx)
            chain.append(hop)

        if not chain:
            return chain, {"hop_count": 0, "external_hop_count": 0}

        external_hops = [h for h in chain if not h["is_internal_localhost"]]
        malformed_hops = [h for h in chain if h["is_malformed"]]

        # Flag malformed Received headers only if they look corrupted (not normal local hops)
        if malformed_hops:
            findings.append(
                {
                    "rule": "malformed_received_header",
                    "severity": "low",
                    "description": (
                        f"{len(malformed_hops)} Received header(s) could not be cleanly parsed "
                        "into a valid host/timestamp hop."
                    ),
                    "evidence": [h["raw"] for h in malformed_hops[:2]],
                    "assessment_type": "heuristic",
                }
            )

        # Inspect the originating external hop (last external hop in top-down order)
        if external_hops:
            origin = external_hops[-1]
            origin_rdns = origin.get("from_rdns", "")
            origin_helo = origin.get("from_helo", "")

            if origin_rdns and self.SUSPICIOUS_ORIGIN_RDNS_RE.search(origin_rdns):
                findings.append(
                    {
                        "rule": "suspicious_sending_infrastructure",
                        "severity": "medium",
                        "description": (
                            f"Originating relay '{origin_rdns}' resembles a static/dynamic ISP "
                            "or client host rather than a standard mail server."
                        ),
                        "evidence": [origin["raw"]],
                        "assessment_type": "heuristic",
                    }
                )

            # Check unusual domain relationship: HELO domain vs rDNS domain in originating hop
            if (
                origin_helo
                and origin_rdns
                and not is_ip_host(origin_helo)
                and not is_ip_host(origin_rdns)
                and not domains_are_related(origin_helo, origin_rdns)
                and not is_known_esp(origin_rdns)
            ):
                findings.append(
                    {
                        "rule": "received_helo_rdns_mismatch",
                        "severity": "low",
                        "description": (
                            f"Originating hop HELO '{origin_helo}' does not match reverse DNS "
                            f"hostname '{origin_rdns}'."
                        ),
                        "evidence": [origin["raw"]],
                        "assessment_type": "confirmed_fact",
                    }
                )

        # Check hop-to-hop timestamp sequence (top-down: newer -> older, allow 5 min clock skew)
        dated_hops = [h for h in chain if h.get("timestamp_utc") is not None]
        sequence_anomalies: List[str] = []
        for i in range(len(dated_hops) - 1):
            newer_hop = dated_hops[i]
            older_hop = dated_hops[i + 1]
            delta_sec = (
                newer_hop["timestamp_utc"] - older_hop["timestamp_utc"]
            ).total_seconds()
            if delta_sec < -300:  # Older hop claims time > 5 minutes AFTER downstream hop
                sequence_anomalies.append(
                    f"Hop {older_hop['index']} ({older_hop['timestamp_iso']}) is later than "
                    f"downstream Hop {newer_hop['index']} ({newer_hop['timestamp_iso']})"
                )

        if sequence_anomalies:
            findings.append(
                {
                    "rule": "received_sequence_inconsistency",
                    "severity": "low",
                    "description": "Received header timestamps appear out of chronological order.",
                    "evidence": sequence_anomalies[:2],
                    "assessment_type": "confirmed_fact",
                }
            )

        summary = {
            "hop_count": len(chain),
            "external_hop_count": len(external_hops),
            "internal_hop_count": len(chain) - len(external_hops),
            "origin_hop": external_hops[-1] if external_hops else None,
            "final_hop": chain[0],
        }
        return chain, summary

    def _parse_received_hop(self, raw_hop: str, index: int) -> Dict[str, Any]:
        """Parse a single Received header string into structured hop fields."""
        from_helo = ""
        from_rdns = ""
        from_ip = ""
        by_host = ""
        timestamp_utc: Optional[datetime] = None

        # Extract timestamp after last ';'
        if ";" in raw_hop:
            header_body, ts_part = raw_hop.rsplit(";", 1)
            timestamp_utc = self._parse_email_datetime(ts_part.strip())
        else:
            header_body = raw_hop

        # Parse `from <helo> (<rdns> [<ip>])` or `from <helo> ([<ip>])`
        from_match = re.search(
            r"\bfrom\s+([^\s(]+)(?:\s*\(([^)]*)\))?",
            header_body,
            re.IGNORECASE,
        )
        if from_match:
            from_helo = from_match.group(1).strip("[]")
            paren = (from_match.group(2) or "").strip()
            if paren:
                ip_match = self.IPV4_RE.search(paren)
                if ip_match:
                    from_ip = ip_match.group(1)
                first_token = paren.split()[0].strip("[]")
                if first_token and not is_ip_host(first_token):
                    from_rdns = first_token.lower()

        by_match = re.search(r"\bby\s+([^\s(;]+)", header_body, re.IGNORECASE)
        if by_match:
            by_host = by_match.group(1).strip()

        is_internal = (
            from_ip == "127.0.0.1"
            or from_ip == "::1"
            or from_helo.lower() == "localhost"
            or from_rdns.lower() == "localhost"
            or "amavisd-new" in header_body.lower()
            or "127.0.0.1" in header_body
        )

        is_malformed = not (from_match or by_match) or (timestamp_utc is None and ";" not in raw_hop)

        return {
            "index": index,
            "raw": raw_hop,
            "from_helo": from_helo.lower(),
            "from_rdns": from_rdns.lower(),
            "from_ip": from_ip,
            "by_host": by_host.lower(),
            "is_internal_localhost": is_internal,
            "is_malformed": is_malformed,
            "timestamp_utc": timestamp_utc,
            "timestamp_iso": timestamp_utc.isoformat() if timestamp_utc else None,
        }

    # ------------------------------------------------------------------
    # D. Timestamp Consistency (Date vs Received)
    # ------------------------------------------------------------------
    def _analyze_timestamps(
        self,
        parsed: ParsedEmail,
        received_chain: List[Dict[str, Any]],
        findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        date_utc = self._parse_email_datetime(parsed.date)
        dated_hops = [h for h in received_chain if h.get("timestamp_utc") is not None]

        if not date_utc or not dated_hops:
            return {
                "date_header": parsed.date,
                "date_utc": date_utc.isoformat() if date_utc else None,
                "is_consistent": True,
                "skew_seconds": None,
            }

        final_received_utc = dated_hops[0]["timestamp_utc"]
        earliest_received_utc = dated_hops[-1]["timestamp_utc"]

        # Positive future_diff means Date header is LATER than final delivery Received time
        future_diff_sec = (date_utc - final_received_utc).total_seconds()
        # Positive past_diff means Date header is EARLIER than first Received hop
        past_diff_sec = (earliest_received_utc - date_utc).total_seconds()

        is_consistent = True
        if future_diff_sec > 900:  # > 15 minutes in the future vs delivery time
            is_consistent = False
            minutes_ahead = round(future_diff_sec / 60)
            findings.append(
                {
                    "rule": "timestamp_inconsistency",
                    "severity": "medium",
                    "description": (
                        f"Email Date header ({date_utc.isoformat()}) is ~{minutes_ahead} minute(s) "
                        f"later than the final Received delivery timestamp ({final_received_utc.isoformat()})."
                    ),
                    "evidence": [
                        f"Date header: {parsed.date} (UTC: {date_utc.isoformat()})",
                        f"Final Received UTC: {final_received_utc.isoformat()}",
                    ],
                    "assessment_type": "confirmed_fact",
                }
            )
        elif past_diff_sec > 86400:  # > 24 hours older than first transmission hop
            is_consistent = False
            hours_behind = round(past_diff_sec / 3600, 1)
            findings.append(
                {
                    "rule": "timestamp_inconsistency",
                    "severity": "low",
                    "description": (
                        f"Email Date header predates the earliest Received hop by {hours_behind} hours."
                    ),
                    "evidence": [
                        f"Date header: {parsed.date} (UTC: {date_utc.isoformat()})",
                        f"Earliest Received UTC: {earliest_received_utc.isoformat()}",
                    ],
                    "assessment_type": "confirmed_fact",
                }
            )

        return {
            "date_header": parsed.date,
            "date_utc": date_utc.isoformat(),
            "earliest_received_utc": earliest_received_utc.isoformat(),
            "final_received_utc": final_received_utc.isoformat(),
            "future_skew_seconds": round(future_diff_sec),
            "is_consistent": is_consistent,
        }

    def _parse_email_datetime(self, date_str: str) -> Optional[datetime]:
        """Parse an RFC 2822 date string (with optional trailing '(UTC)' comment) to UTC."""
        if not date_str or not date_str.strip():
            return None
        cleaned = re.sub(r"\([^)]*\)\s*$", "", date_str).strip()
        try:
            dt = parsedate_to_datetime(cleaned)
            if dt is None:
                return None
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except Exception:
            return None
