"""
Email parsing module for PhishGuard detection engine.

Parses raw RFC 822 / MIME email messages, extracting headers (including
multi-valued headers such as Received and Authentication-Results in order),
metadata, plain-text body, and HTML body into a structured representation
without performing any security classification.
"""

from dataclasses import dataclass, field
import email
from email.header import decode_header, make_header
from email.message import Message
from email.utils import parseaddr
from typing import Dict, List, Optional, Tuple, Union


class EmailParsingError(Exception):
    """Raised when an email cannot be parsed due to invalid format or structure."""
    pass


@dataclass
class ParsedEmail:
    """
    Data transfer object representing the extracted fields of an email.

    Attributes:
        sender: The raw/decoded From header string.
        recipient: The To header string.
        subject: The subject line of the email, decoded to Unicode.
        date: The timestamp string extracted from the Date header.
        body_plain: Extracted plain-text body content.
        body_html: Extracted HTML body content, if present.
        headers: Dictionary mapping header names to their last decoded value.
        raw_content: The original raw email text passed to the parser.
        raw_headers: Ordered list of (header_name, decoded_value) tuples preserving duplicates.
        header_values: Case-insensitive (lowercase) mapping of header name -> list of values.
        reply_to: Decoded Reply-To header value, if present.
        return_path: Decoded Return-Path header value, if present.
        sender_header: Decoded Sender header value, if present.
    """
    sender: str = ""
    recipient: str = ""
    subject: str = ""
    date: str = ""
    body_plain: str = ""
    body_html: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    raw_content: str = ""
    raw_headers: List[Tuple[str, str]] = field(default_factory=list)
    header_values: Dict[str, List[str]] = field(default_factory=dict)
    reply_to: str = ""
    return_path: str = ""
    sender_header: str = ""

    @property
    def full_body(self) -> str:
        """Return combined body text (plain text + html) for unified inspection."""
        parts = [p for p in (self.body_plain, self.body_html) if p]
        return "\n\n".join(parts)

    def get_headers(self, name: str) -> List[str]:
        """Return all values for a given header name (case-insensitive) in arrival order."""
        return list(self.header_values.get(name.lower(), []))

    def get_header(self, name: str, default: str = "") -> str:
        """Return the first value for a given header name (case-insensitive), or default."""
        values = self.header_values.get(name.lower())
        return values[0] if values else default

    @property
    def from_address(self) -> str:
        """Return the extracted email address from the From header."""
        _, addr = parseaddr(self.sender)
        return addr.strip().lower()

    @property
    def from_display_name(self) -> str:
        """Return the extracted display name from the From header."""
        name, _ = parseaddr(self.sender)
        return name.strip()


class EmailParser:
    """
    Parses raw RFC 822 / MIME emails using the Python standard email library.

    Extracts sender, recipient, subject, date, all headers (preserving multi-valued
    headers like Received), and both plain-text and HTML bodies across single-part
    and multipart MIME structures.
    """

    def parse(self, raw_email: Union[str, bytes]) -> ParsedEmail:
        """
        Parse raw email content into a structured ParsedEmail object.

        :param raw_email: The raw email string or bytes.
        :return: ParsedEmail containing extracted fields.
        :raises EmailParsingError: If raw_email is None or of an unsupported type.
        """
        if raw_email is None:
            raise EmailParsingError("Raw email content cannot be None.")

        if not isinstance(raw_email, (str, bytes)):
            raise EmailParsingError(
                f"Expected str or bytes for raw_email, got {type(raw_email).__name__}"
            )

        raw_text: str = (
            raw_email.decode("utf-8", errors="replace")
            if isinstance(raw_email, bytes)
            else raw_email
        )

        if not raw_text.strip():
            return ParsedEmail(raw_content=raw_text)

        # Strip leading blank lines only if the first non-empty line is a header
        normalized_text = self._normalize_leading_whitespace(raw_text)

        try:
            msg: Message = email.message_from_string(normalized_text)
        except Exception as exc:
            raise EmailParsingError(f"Failed to parse email message: {exc}") from exc

        headers: Dict[str, str] = {}
        raw_headers: List[Tuple[str, str]] = []
        header_values: Dict[str, List[str]] = {}

        for key, val in msg.items():
            decoded_val = self._decode_header_value(val)
            headers[key] = decoded_val
            raw_headers.append((key, decoded_val))
            header_values.setdefault(key.lower(), []).append(decoded_val)

        def _first(header_name: str) -> str:
            vals = header_values.get(header_name.lower())
            return vals[0] if vals else ""

        sender = _first("from")
        recipient = _first("to")
        subject = _first("subject")
        date_str = _first("date")
        reply_to = _first("reply-to")
        return_path = _first("return-path")
        sender_header = _first("sender")

        plain_parts: List[str] = []
        html_parts: List[str] = []

        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                disposition = str(part.get("Content-Disposition", "")).lower()

                # Skip file attachments to preserve security
                if "attachment" in disposition:
                    continue

                payload_text = self._extract_part_text(part)
                if not payload_text:
                    continue

                if content_type == "text/plain":
                    plain_parts.append(payload_text)
                elif content_type == "text/html":
                    html_parts.append(payload_text)
        else:
            content_type = msg.get_content_type()
            payload_text = self._extract_part_text(msg)
            if content_type == "text/html":
                html_parts.append(payload_text)
            else:
                plain_parts.append(payload_text)

        return ParsedEmail(
            sender=sender,
            recipient=recipient,
            subject=subject,
            date=date_str,
            body_plain="\n".join(plain_parts).strip(),
            body_html="\n".join(html_parts).strip(),
            headers=headers,
            raw_content=raw_text,
            raw_headers=raw_headers,
            header_values=header_values,
            reply_to=reply_to,
            return_path=return_path,
            sender_header=sender_header,
        )

    def _normalize_leading_whitespace(self, raw_text: str) -> str:
        """
        Remove leading blank lines if the message begins with RFC 822 headers.
        Preserves body-only messages that do not start with a header line.
        """
        stripped = raw_text.lstrip("\r\n")
        first_line = stripped.split("\n", 1)[0].strip()
        if ":" in first_line and not first_line.startswith(("http://", "https://")):
            header_name = first_line.split(":", 1)[0]
            if header_name and all(c.isalnum() or c in "-_" for c in header_name):
                return stripped
        return raw_text

    def _decode_header_value(self, header_val: Optional[str]) -> str:
        """
        Safely decode RFC 2047 encoded header strings (e.g. =?UTF-8?B?...?=).

        :param header_val: Raw header string.
        :return: Decoded human-readable Unicode string.
        """
        if not header_val:
            return ""
        try:
            return str(make_header(decode_header(str(header_val))))
        except Exception:
            # Fallback piece-by-piece decoding if malformed chunks exist
            try:
                parts = decode_header(str(header_val))
                decoded_chunks: List[str] = []
                for chunk, charset in parts:
                    if isinstance(chunk, bytes):
                        enc = charset or "utf-8"
                        try:
                            decoded_chunks.append(chunk.decode(enc, errors="replace"))
                        except LookupError:
                            decoded_chunks.append(chunk.decode("latin-1", errors="replace"))
                    else:
                        decoded_chunks.append(str(chunk))
                return "".join(decoded_chunks)
            except Exception:
                return str(header_val)

    def _extract_part_text(self, part: Message) -> str:
        """
        Safely decode part payload using the specified or fallback charset.

        :param part: An email Message or MIME part.
        :return: Decoded string content.
        """
        try:
            payload = part.get_payload(decode=True)
            if payload is None:
                raw_payload = part.get_payload()
                return str(raw_payload) if raw_payload is not None else ""

            if isinstance(payload, bytes):
                charset = part.get_content_charset() or "utf-8"
                try:
                    return payload.decode(charset, errors="replace")
                except (LookupError, UnicodeDecodeError):
                    return payload.decode("latin-1", errors="replace")
            return str(payload)
        except Exception:
            return ""
