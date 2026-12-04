"""
URL extraction module for PhishGuard detection engine.

Safely extracts URLs from plain-text and HTML email content—including anchor
href attributes, redirect-related HTML attributes (such as data-saferedirecturl),
image/form sources, and nested redirect query parameters—without making any
network requests or executing HTML/JavaScript.
"""

from dataclasses import dataclass, field
from html import unescape
from html.parser import HTMLParser
import re
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, unquote, urlparse


@dataclass
class ExtractedURL:
    """
    Represents an extracted URL along with its extraction context.

    Attributes:
        url: The normalized extracted URL string.
        source: Origin context ('plain_text', 'html_href', 'html_saferedirect',
                'html_src', 'html_form_action', 'html_text', 'nested_redirect').
        anchor_text: Visible anchor text if extracted from an HTML <a> tag.
        attribute: Specific HTML attribute name where the URL was found, if any.
        tag: HTML tag name where the URL was found, if any.
        redirect_target_urls: Any redirect/nested URLs associated with this link
                              (e.g. from data-saferedirecturl or query params).
        parent_url: Original outer URL if this URL was extracted from a redirect param.
    """
    url: str
    source: str = "plain_text"
    anchor_text: Optional[str] = None
    attribute: str = ""
    tag: str = ""
    redirect_target_urls: List[str] = field(default_factory=list)
    parent_url: Optional[str] = None


class _HTMLURLParser(HTMLParser):
    """
    Internal HTML parser helper to safely extract URLs from href, src, action,
    formaction, and redirect-related attributes without executing any markup.
    """

    REDIRECT_ATTRIBUTES = (
        "data-saferedirecturl",
        "data-orig-url",
        "data-original-url",
        "data-redirect",
        "data-redirect-url",
        "data-url",
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        # List of dicts: {url, source, tag, attribute, anchor_text, paired_redirects}
        self.records: List[Dict[str, object]] = []
        self._in_anchor: bool = False
        self._current_anchor_text: List[str] = []
        self._pending_anchor_index: Optional[int] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_lower = tag.lower()
        attr_dict = {k.lower(): (v or "").strip() for k, v in attrs if k}

        if tag_lower == "a":
            href = attr_dict.get("href", "")
            paired_redirects: List[str] = []
            for r_attr in self.REDIRECT_ATTRIBUTES:
                r_val = attr_dict.get(r_attr, "")
                if r_val:
                    paired_redirects.append(r_val)

            if href:
                self._in_anchor = True
                self._current_anchor_text = []
                self._pending_anchor_index = len(self.records)
                self.records.append(
                    {
                        "url": href,
                        "source": "html_href",
                        "tag": "a",
                        "attribute": "href",
                        "anchor_text": "",
                        "paired_redirects": list(paired_redirects),
                    }
                )

            for r_attr in self.REDIRECT_ATTRIBUTES:
                r_val = attr_dict.get(r_attr, "")
                if r_val:
                    self.records.append(
                        {
                            "url": r_val,
                            "source": "html_saferedirect" if r_attr == "data-saferedirecturl" else "html_redirect_attr",
                            "tag": "a",
                            "attribute": r_attr,
                            "anchor_text": "",
                            "paired_redirects": [],
                            "parent_url": href or None,
                        }
                    )
            return

        # Extract image/iframe src
        if tag_lower in ("img", "iframe", "frame", "source", "script"):
            src = attr_dict.get("src", "")
            if src:
                self.records.append(
                    {
                        "url": src,
                        "source": "html_src",
                        "tag": tag_lower,
                        "attribute": "src",
                        "anchor_text": attr_dict.get("alt", ""),
                        "paired_redirects": [],
                    }
                )

        # Extract form action / button formaction
        for action_attr in ("action", "formaction"):
            action_val = attr_dict.get(action_attr, "")
            if action_val:
                self.records.append(
                    {
                        "url": action_val,
                        "source": "html_form_action",
                        "tag": tag_lower,
                        "attribute": action_attr,
                        "anchor_text": "",
                        "paired_redirects": [],
                    }
                )

        # Any other tag with redirect data attributes
        for r_attr in self.REDIRECT_ATTRIBUTES:
            r_val = attr_dict.get(r_attr, "")
            if r_val:
                self.records.append(
                    {
                        "url": r_val,
                        "source": "html_saferedirect" if r_attr == "data-saferedirecturl" else "html_redirect_attr",
                        "tag": tag_lower,
                        "attribute": r_attr,
                        "anchor_text": "",
                        "paired_redirects": [],
                    }
                )

    def handle_data(self, data: str) -> None:
        if self._in_anchor:
            self._current_anchor_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._in_anchor:
            anchor_text = " ".join("".join(self._current_anchor_text).split()).strip()
            if self._pending_anchor_index is not None:
                self.records[self._pending_anchor_index]["anchor_text"] = anchor_text
            self._in_anchor = False
            self._current_anchor_text = []
            self._pending_anchor_index = None


class URLExtractor:
    """
    Extracts HTTP and HTTPS URLs from email plain-text and HTML bodies.

    Guarantees:
    - Deduplication preserving first-seen order.
    - Preservation of source context (href, data-saferedirecturl, src, plain_text, etc.).
    - Safe extraction of nested redirect query destinations without network access.
    - Stripping trailing punctuation adhering to URL syntax.
    """

    _URL_REGEX = re.compile(
        r"(https?://[^\s<>\"'{}|\\^`\[\]]+)",
        re.IGNORECASE,
    )

    _TRAILING_PUNCTUATION = ".,;:!?)'\""

    REDIRECT_PARAM_NAMES: Set[str] = {
        "url",
        "u",
        "redirect",
        "redirect_url",
        "redirect_uri",
        "redir",
        "target",
        "next",
        "dest",
        "destination",
        "continue",
        "goto",
        "link",
        "out",
        "r",
        "q",
    }

    def extract(self, text: str, html: Optional[str] = None) -> List[ExtractedURL]:
        """
        Extract structured ExtractedURL objects from plain text and HTML.

        :param text: Plain-text email content.
        :param html: Optional HTML email content.
        :return: List of deduplicated ExtractedURL objects.
        """
        results: List[ExtractedURL] = []
        seen_urls: Set[str] = set()

        def _add_url(
            raw_url: str,
            source: str,
            anchor_text: Optional[str] = None,
            attribute: str = "",
            tag: str = "",
            paired_redirects: Optional[List[str]] = None,
            parent_url: Optional[str] = None,
        ) -> None:
            cleaned = self._clean_url(raw_url)
            if not cleaned or not self._is_valid_http_url(cleaned):
                return

            nested_from_query = self._extract_nested_redirect_urls(cleaned)
            clean_paired = [
                self._clean_url(r)
                for r in (paired_redirects or [])
                if self._is_valid_http_url(self._clean_url(r))
            ]
            combined_redirects = []
            for r in clean_paired + nested_from_query:
                if r != cleaned and r not in combined_redirects:
                    combined_redirects.append(r)

            if cleaned not in seen_urls:
                seen_urls.add(cleaned)
                results.append(
                    ExtractedURL(
                        url=cleaned,
                        source=source,
                        anchor_text=anchor_text if anchor_text else None,
                        attribute=attribute,
                        tag=tag,
                        redirect_target_urls=combined_redirects,
                        parent_url=self._clean_url(parent_url) if parent_url else None,
                    )
                )

            # Register nested query redirect URLs safely as separate entries too
            for nested in nested_from_query:
                if nested not in seen_urls and self._is_valid_http_url(nested):
                    seen_urls.add(nested)
                    results.append(
                        ExtractedURL(
                            url=nested,
                            source="nested_redirect",
                            parent_url=cleaned,
                        )
                    )

        # 1. Extract from HTML attributes and raw HTML text
        if html and isinstance(html, str):
            html_records = self._extract_from_html(html)
            for rec in html_records:
                _add_url(
                    raw_url=str(rec["url"]),
                    source=str(rec["source"]),
                    anchor_text=str(rec.get("anchor_text") or "") or None,
                    attribute=str(rec.get("attribute") or ""),
                    tag=str(rec.get("tag") or ""),
                    paired_redirects=list(rec.get("paired_redirects") or []),  # type: ignore[arg-type]
                    parent_url=rec.get("parent_url"),  # type: ignore[arg-type]
                )

            # Also scan raw HTML text for any unlinked plain URLs
            for raw_url in self._find_regex_urls(html):
                _add_url(raw_url=raw_url, source="html_text")

        # 2. Extract from plain-text body
        if text and isinstance(text, str):
            for raw_url in self._find_regex_urls(text):
                _add_url(raw_url=raw_url, source="plain_text")

        return results

    def extract_urls(self, text: str, html: Optional[str] = None) -> List[str]:
        """
        Convenience method to return only a list of deduplicated URL strings.

        :param text: Plain-text email content.
        :param html: Optional HTML email content.
        :return: List of unique URL strings.
        """
        return [item.url for item in self.extract(text, html)]

    def _find_regex_urls(self, text: str) -> List[str]:
        """Find all regex-matched URL strings in text."""
        if not text:
            return []
        return self._URL_REGEX.findall(text)

    def _extract_from_html(self, html: str) -> List[Dict[str, object]]:
        """Safely parse HTML and extract structured URL records."""
        parser = _HTMLURLParser()
        try:
            parser.feed(html)
            parser.close()
            if parser.records:
                return parser.records
        except Exception:
            pass

        # Fallback regex for severely malformed HTML
        records: List[Dict[str, object]] = []
        anchor_pattern = re.compile(
            r'<a\s+[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
            re.IGNORECASE | re.DOTALL,
        )
        for href, anchor in anchor_pattern.findall(html):
            clean_anchor = re.sub(r"<[^>]+>", "", anchor).strip()
            records.append(
                {
                    "url": href.strip(),
                    "source": "html_href",
                    "tag": "a",
                    "attribute": "href",
                    "anchor_text": clean_anchor,
                    "paired_redirects": [],
                }
            )

        redirect_attr_pattern = re.compile(
            r'(data-saferedirecturl|data-orig-url|data-redirect|src|action)=["\']([^"\']+)["\']',
            re.IGNORECASE,
        )
        for attr_name, val in redirect_attr_pattern.findall(html):
            attr_lower = attr_name.lower()
            src_label = (
                "html_saferedirect"
                if attr_lower == "data-saferedirecturl"
                else "html_src"
                if attr_lower == "src"
                else "html_form_action"
                if attr_lower == "action"
                else "html_redirect_attr"
            )
            records.append(
                {
                    "url": val.strip(),
                    "source": src_label,
                    "tag": "",
                    "attribute": attr_lower,
                    "anchor_text": "",
                    "paired_redirects": [],
                }
            )
        return records

    def _extract_nested_redirect_urls(self, url: str) -> List[str]:
        """
        Inspect query parameters for embedded HTTP/HTTPS redirect URLs safely offline.
        """
        nested: List[str] = []
        try:
            parsed = urlparse(url)
            if not parsed.query:
                return []
            qs = parse_qs(parsed.query, keep_blank_values=False)
            for param_key, values in qs.items():
                key_lower = param_key.lower()
                for val in values:
                    decoded = unquote(val).strip()
                    if key_lower in self.REDIRECT_PARAM_NAMES or decoded.lower().startswith(
                        ("http://", "https://")
                    ):
                        if decoded.lower().startswith(("http://", "https://")):
                            cleaned = self._clean_url(decoded)
                            if self._is_valid_http_url(cleaned) and cleaned not in nested:
                                nested.append(cleaned)
        except Exception:
            return []
        return nested

    def _clean_url(self, raw_url: str) -> str:
        """Unescape HTML entities and strip trailing punctuation not part of the URL."""
        if not raw_url:
            return ""
        url = unescape(raw_url).strip()
        while url and url[-1] in self._TRAILING_PUNCTUATION:
            url = url[:-1]
        return url

    def _is_valid_http_url(self, url: str) -> bool:
        """Check if URL starts with http:// or https:// and has minimal host structure."""
        if not url:
            return False
        lower = url.lower()
        if not (lower.startswith("http://") or lower.startswith("https://")):
            return False
        try:
            parsed = urlparse(url)
            return bool(parsed.netloc and parsed.hostname)
        except Exception:
            return False
