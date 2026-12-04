"""
Domain parsing, Public Suffix List (PSL) matching, IDN/homograph detection,
typosquatting similarity, and Email Service Provider (ESP) recognition utilities
for the PhishGuard detection engine.

Uses Python's standard library only to remain strictly offline and dependency-free.
"""

from dataclasses import dataclass
from ipaddress import ip_address
import re
from typing import Iterable, Optional, Set, Tuple
import unicodedata


# Curated multi-label Public Suffix List (PSL) subset for accurate registrable
# domain extraction (e.g. `servervirto.com.co` -> registrable `servervirto.com.co`,
# public_suffix `com.co` rather than mistakenly treating `com` as a subdomain).
MULTI_LABEL_PUBLIC_SUFFIXES: Set[str] = {
    # Colombia
    "com.co", "net.co", "org.co", "edu.co", "gov.co", "mil.co", "nom.co",
    # United Kingdom
    "co.uk", "org.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk", "gov.uk", "ac.uk", "nhs.uk",
    # Australia & New Zealand
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    # Brazil & Latin America
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.ar", "org.ar", "gob.ar", "edu.ar",
    "com.pe", "com.cl", "com.ve", "com.ec",
    # Asia & Middle East
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp",
    "co.kr", "or.kr", "ne.jp", "go.kr", "ac.kr",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.hk", "org.hk", "edu.hk", "gov.hk",
    "com.tw", "org.tw", "edu.tw", "gov.tw",
    "com.sg", "org.sg", "edu.sg", "gov.sg",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "res.in",
    "co.id", "or.id", "ac.id", "go.id",
    "co.th", "or.th", "ac.th", "go.th",
    "com.my", "org.my", "gov.my", "edu.my",
    "com.ph", "org.ph", "gov.ph",
    "com.vn", "org.vn", "gov.vn", "edu.vn",
    "co.il", "org.il", "ac.il", "gov.il",
    "com.sa", "org.sa", "gov.sa", "edu.sa",
    "com.ae", "co.ae", "org.ae", "gov.ae",
    # Europe & Africa
    "com.tr", "org.tr", "gen.tr", "biz.tr", "gov.tr", "edu.tr",
    "com.pl", "org.pl", "net.pl", "edu.pl", "gov.pl",
    "com.ua", "org.ua", "net.ua", "gov.ua", "edu.ua",
    "co.za", "org.za", "gov.za", "ac.za", "net.za",
    "com.eg", "org.eg", "edu.eg", "gov.eg",
    "com.ng", "org.ng", "gov.ng", "edu.ng",
    "co.ke", "or.ke", "go.ke", "ac.ke",
    # Common private/shared hosting suffixes often listed in PSL
    "eu.org", "us.com", "uk.com", "uk.net", "za.com",
}

# Well-known legitimate third-party Email Service Providers (ESPs) and
# enterprise mail relays commonly seen in Return-Path / Sender / d= DKIM domains.
KNOWN_ESP_DOMAINS: Set[str] = {
    "sendgrid.net",
    "sendgrid.com",
    "mailgun.org",
    "mailgun.com",
    "amazonses.com",
    "ses-bounce.com",
    "rsgsv.net",
    "mcsv.net",
    "mcdlv.net",
    "mailchimp.com",
    "mandrillapp.com",
    "postmarkapp.com",
    "sparkpostmail.com",
    "sparkpost.com",
    "constantcontact.com",
    "ccsend.com",
    "hubspotemail.net",
    "hubspot.com",
    "hs-send.com",
    "cvent-planner.com",
    "createsend.com",
    "cmail19.com",
    "cmail20.com",
    "exacttarget.com",
    "salesforce.com",
    "mktomail.com",
    "intercom-mail.com",
    "zendesk.com",
    "freshdesk.com",
    "klaviyomail.com",
    "brevo.com",
    "sendinblue.com",
    "mailjet.com",
    "mimecast.com",
    "pphosted.com",
    "protection.outlook.com",
    "outlook.com",
    "google.com",
    "gmail.com",
    "bounce.google.com",
}

# Well-known legitimate brands and their canonical registrable domains.
KNOWN_BRAND_DOMAINS: dict[str, Set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "accounts.google.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "chase": {"chase.com", "jpmorganchase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "citibank": {"citi.com", "citibank.com"},
    "github": {"github.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
}

# Confusable Cyrillic/Greek characters commonly used in IDN homograph attacks.
CONFUSABLE_CHAR_MAP: dict[str, str] = {
    # Cyrillic
    "\u0430": "a", "\u0410": "a",  # а, А
    "\u0435": "e", "\u0415": "e",  # е, Е
    "\u0456": "i", "\u0406": "i",  # і, І
    "\u0458": "j", "\u0408": "j",  # ј, Ј
    "\u043e": "o", "\u041e": "o",  # о, О
    "\u0440": "p", "\u0420": "p",  # р, Р
    "\u0441": "c", "\u0421": "c",  # с, С
    "\u0443": "y", "\u0423": "y",  # у, У
    "\u0445": "x", "\u0425": "x",  # х, Х
    "\u0455": "s", "\u0405": "s",  # ѕ, Ѕ
    "\u04bb": "h", "\u04ba": "h",  # һ, Һ
    "\u0501": "d",                 # ԁ
    "\u051b": "q",                 # ԛ
    "\u051d": "w",                 # ԝ
    # Greek
    "\u03b1": "a", "\u0391": "a",  # α, Α
    "\u03b5": "e", "\u0395": "e",  # ε, Ε
    "\u03b9": "i", "\u0399": "i",  # ι, Ι
    "\u03bf": "o", "\u039f": "o",  # ο, Ο
    "\u03c1": "p", "\u03a1": "p",  # ρ, Ρ
    "\u03bd": "v",                 # ν
    "\u03c5": "u",                 # υ
}


@dataclass(frozen=True)
class ParsedDomain:
    """Structured decomposition of a hostname or domain string."""

    hostname: str
    unicode_hostname: str
    subdomain: str
    sld: str
    public_suffix: str
    registrable_domain: str
    is_ip: bool = False
    is_idn: bool = False
    has_mixed_scripts: bool = False


def is_ip_host(host: str) -> bool:
    """Return True if host is a valid IPv4 or IPv6 address."""
    if not host:
        return False
    clean_host = host.strip().strip("[]")
    if not clean_host:
        return False
    if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", clean_host):
        try:
            ip_address(clean_host)
            return True
        except ValueError:
            return False
    try:
        ip_address(clean_host)
        return True
    except ValueError:
        return False


def decode_idn_hostname(hostname: str) -> Tuple[str, bool]:
    """
    Convert a hostname between Punycode (xn--) and Unicode safely.

    :return: Tuple of (unicode_hostname, is_idn).
    """
    if not hostname:
        return "", False

    normalized = unicodedata.normalize("NFKC", hostname).strip().lower().rstrip(".")
    is_idn = "xn--" in normalized or any(ord(ch) > 127 for ch in normalized)

    if "xn--" in normalized:
        try:
            decoded_labels = []
            for label in normalized.split("."):
                if label.startswith("xn--"):
                    decoded_labels.append(label.encode("ascii").decode("idna"))
                else:
                    decoded_labels.append(label)
            return ".".join(decoded_labels), True
        except Exception:
            return normalized, True

    return normalized, is_idn


def detect_mixed_or_confusable_scripts(unicode_host: str) -> Tuple[bool, str]:
    """
    Detect non-ASCII confusable characters or mixed scripts in a domain name.

    :return: Tuple of (is_suspicious_homograph, skeleton_ascii_domain).
    """
    if not unicode_host:
        return False, ""

    scripts: Set[str] = set()
    skeleton_chars = []
    has_confusable = False

    for ch in unicode_host:
        if ch in CONFUSABLE_CHAR_MAP:
            has_confusable = True
            skeleton_chars.append(CONFUSABLE_CHAR_MAP[ch])
        else:
            skeleton_chars.append(ch)

        if ord(ch) > 127 and ch.isalpha():
            name = unicodedata.name(ch, "")
            if "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
            else:
                scripts.add("OTHER_NON_ASCII")
        elif ch.isascii() and ch.isalpha():
            scripts.add("LATIN")

    mixed_scripts = len(scripts) > 1
    is_homograph = mixed_scripts or (has_confusable and ("LATIN" in scripts or len(scripts) >= 1))
    skeleton = "".join(skeleton_chars)
    return is_homograph, skeleton


def parse_domain(hostname: str) -> ParsedDomain:
    """
    Parse a hostname into subdomain, SLD, public suffix, and registrable domain
    using a Public Suffix List subset.
    """
    if not hostname:
        return ParsedDomain(
            hostname="",
            unicode_hostname="",
            subdomain="",
            sld="",
            public_suffix="",
            registrable_domain="",
        )

    clean = unicodedata.normalize("NFKC", hostname).strip().lower().rstrip(".")
    # Strip port if accidentally included
    if ":" in clean and not clean.startswith("[") and clean.count(":") == 1:
        host_part, port_part = clean.rsplit(":", 1)
        if port_part.isdigit():
            clean = host_part

    if is_ip_host(clean):
        stripped_ip = clean.strip("[]")
        return ParsedDomain(
            hostname=stripped_ip,
            unicode_hostname=stripped_ip,
            subdomain="",
            sld="",
            public_suffix="",
            registrable_domain=stripped_ip,
            is_ip=True,
        )

    unicode_host, is_idn = decode_idn_hostname(clean)
    has_homograph, _ = detect_mixed_or_confusable_scripts(unicode_host)

    # Convert Unicode hostname to ASCII punycode form if needed for uniform matching
    ascii_host = clean
    if any(ord(ch) > 127 for ch in clean):
        try:
            ascii_host = clean.encode("idna").decode("ascii").lower()
        except Exception:
            ascii_host = clean

    labels = [lbl for lbl in ascii_host.split(".") if lbl]
    if not labels:
        return ParsedDomain(
            hostname=ascii_host,
            unicode_hostname=unicode_host,
            subdomain="",
            sld="",
            public_suffix="",
            registrable_domain="",
            is_idn=is_idn,
            has_mixed_scripts=has_homograph,
        )

    if len(labels) == 1:
        return ParsedDomain(
            hostname=ascii_host,
            unicode_hostname=unicode_host,
            subdomain="",
            sld=labels[0],
            public_suffix="",
            registrable_domain=labels[0],
            is_idn=is_idn,
            has_mixed_scripts=has_homograph,
        )

    # Check 2-label public suffix first (e.g. com.co, co.uk)
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_LABEL_PUBLIC_SUFFIXES and len(labels) >= 3:
        public_suffix = last_two
        sld = labels[-3]
        subdomain = ".".join(labels[:-3])
        registrable_domain = f"{sld}.{public_suffix}"
    else:
        public_suffix = labels[-1]
        sld = labels[-2]
        subdomain = ".".join(labels[:-2])
        registrable_domain = f"{sld}.{public_suffix}"

    return ParsedDomain(
        hostname=ascii_host,
        unicode_hostname=unicode_host,
        subdomain=subdomain,
        sld=sld,
        public_suffix=public_suffix,
        registrable_domain=registrable_domain,
        is_ip=False,
        is_idn=is_idn,
        has_mixed_scripts=has_homograph,
    )


def extract_domain_from_email(address: str) -> str:
    """Return the lowercase domain portion of an email address, or empty string."""
    if not address or "@" not in address:
        return ""
    domain = address.rsplit("@", 1)[-1].strip().strip(">").lower().rstrip(".")
    return domain


def is_known_esp(domain: str) -> bool:
    """Return True if the domain or its registrable domain is a recognized ESP."""
    if not domain:
        return False
    parsed = parse_domain(domain)
    return (
        parsed.hostname in KNOWN_ESP_DOMAINS
        or parsed.registrable_domain in KNOWN_ESP_DOMAINS
    )


def domains_are_related(domain_a: str, domain_b: str) -> bool:
    """
    Check whether two domains share the same registrable domain.
    """
    if not domain_a or not domain_b:
        return False
    pa = parse_domain(domain_a)
    pb = parse_domain(domain_b)
    if not pa.registrable_domain or not pb.registrable_domain:
        return False
    return pa.registrable_domain == pb.registrable_domain


def levenshtein_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def find_typosquatting_match(
    candidate_domain: str,
    reference_domains: Optional[Iterable[str]] = None,
) -> Optional[Tuple[str, str]]:
    """
    Detect if candidate_domain is a visual or edit-distance lookalike of a
    known brand domain or a supplied reference domain (e.g. recipient domain).

    :return: Tuple of (matched_target, reason) or None.
    """
    parsed = parse_domain(candidate_domain)
    if parsed.is_ip or not parsed.sld or not parsed.registrable_domain:
        return None

    # 1. Check homograph skeleton against known brands and reference domains
    _, skeleton = detect_mixed_or_confusable_scripts(parsed.unicode_hostname)
    skeleton_parsed = parse_domain(skeleton) if skeleton else parsed

    targets: Set[str] = set()
    for brand_domains in KNOWN_BRAND_DOMAINS.values():
        targets.update(brand_domains)
    if reference_domains:
        for ref in reference_domains:
            ref_parsed = parse_domain(ref)
            if ref_parsed.registrable_domain:
                targets.add(ref_parsed.registrable_domain)

    for target in targets:
        target_parsed = parse_domain(target)
        if not target_parsed.sld:
            continue

        # Exact same registrable domain is legitimate, not typosquatting
        if parsed.registrable_domain == target_parsed.registrable_domain:
            continue

        # Homograph skeleton matches target exactly (e.g., Cyrillic 'а' in paypаl.com)
        if parsed.has_mixed_scripts and skeleton_parsed.registrable_domain == target_parsed.registrable_domain:
            return target, "homograph_confusable"

        # Common digit/character substitution normalization (e.g. paypa1, micr0soft, rn -> m)
        normalized_sld = (
            parsed.sld.replace("0", "o")
            .replace("1", "l")
            .replace("3", "e")
            .replace("5", "s")
            .replace("rn", "m")
            .replace("vv", "w")
        )
        if normalized_sld == target_parsed.sld and len(target_parsed.sld) >= 4:
            return target, "character_substitution"

        # Edit distance 1 on SLDs of length >= 5 (avoid short-word collisions)
        if len(target_parsed.sld) >= 5 and len(parsed.sld) >= 5:
            dist = levenshtein_distance(parsed.sld, target_parsed.sld)
            if dist == 1:
                return target, "edit_distance_1"

    return None
