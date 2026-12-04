"""Django views for the PhishGuard scanner application."""

import re
import urllib.parse

from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_http_methods

from .forms import RegistrationForm, ScanReportEditForm, ScanSubmissionForm
from .models import EmailScan
from .services import ScanService, ScanServiceError


@require_http_methods(["GET", "POST"])
def register(request):
    """Register a new user account and log them in."""
    if request.user.is_authenticated:
        return redirect("scanner:dashboard")

    if request.method == "POST":
        form = RegistrationForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(
                request, "Account created successfully. Welcome to PhishGuard!"
            )
            return redirect("scanner:dashboard")
    else:
        form = RegistrationForm()

    return render(request, "registration/register.html", {"form": form})


@login_required
@require_GET
def dashboard(request):
    """Display scan summary statistics, risk distribution, and recent scans."""
    service = ScanService()
    context = service.get_dashboard_summary(request.user)
    return render(request, "scanner/dashboard.html", context)


@login_required
@require_http_methods(["GET", "POST"])
def scan_email(request):
    """Handle pasted email text or .eml file upload and run phishing analysis."""
    if request.method == "POST":
        form = ScanSubmissionForm(request.POST, request.FILES)
        if form.is_valid():
            service = ScanService()
            try:
                scan = service.scan_and_save(
                    user=request.user,
                    raw_email=form.cleaned_data.get("raw_email", ""),
                    uploaded_file=form.cleaned_data.get("eml_file"),
                )
            except ScanServiceError as exc:
                form.add_error(None, str(exc))
                messages.error(request, str(exc))
            else:
                messages.success(
                    request,
                    f"Analysis complete: classified as {scan.classification} "
                    f"(risk score {scan.risk_score:.2f}/100).",
                )
                return redirect("scanner:scan_detail", pk=scan.pk)
    else:
        form = ScanSubmissionForm()

    return render(
        request,
        "scanner/scan_email.html",
        {"form": form, "is_analyzing": False},
    )


@login_required
@require_GET
def scan_history(request):
    """List, search, filter, and sort previous email scans for the logged-in user."""
    service = ScanService()
    scans, query, classification_filter, sort_by = service.filter_user_scans(
        user=request.user,
        query=request.GET.get("q", ""),
        classification=request.GET.get("classification", ""),
        sort_by=request.GET.get("sort_by", "date_desc"),
    )
    context = {
        "scans": scans,
        "query": query,
        "classification_filter": classification_filter,
        "sort_by": sort_by,
    }
    return render(request, "scanner/scan_history.html", context)


@login_required
@require_GET
def scan_detail(request, pk):
    """Display full analysis findings, tags, and guidance for one owned scan."""
    scan = get_object_or_404(
        EmailScan.objects.prefetch_related("findings", "tags"),
        pk=pk,
        user=request.user,
    )
    service = ScanService()
    guidance = service.build_report_guidance(scan)
    context = {
        "scan": scan,
        "explanation": guidance["explanation"],
        "recommendations": guidance["recommendations"],
    }
    return render(request, "scanner/scan_detail.html", context)


@login_required
@require_http_methods(["GET", "POST"])
def edit_scan(request, pk):
    """Allow the authenticated owner to edit private notes on a saved scan."""
    scan = get_object_or_404(EmailScan, pk=pk, user=request.user)

    if request.method == "POST":
        form = ScanReportEditForm(request.POST, instance=scan, user=request.user)
        if form.is_valid():
            form.save()
            messages.success(request, "Report notes updated successfully.")
            return redirect("scanner:scan_detail", pk=scan.pk)
    else:
        form = ScanReportEditForm(instance=scan, user=request.user)

    return render(request, "scanner/edit_scan.html", {"scan": scan, "form": form})


@login_required
@require_http_methods(["GET", "POST"])
def scan_link(request):
    """Analyze a URL for phishing indicators and render a risk report."""
    if request.method == "POST":
        url = request.POST.get("url", "").strip()
        if not url:
            return render(request, "scanner/scan_link.html", {"error": "Please enter a URL to scan."})
        return render(request, "scanner/link_result.html", _analyze_link(url))
    return render(request, "scanner/scan_link.html", {})


@login_required
@require_http_methods(["GET", "POST"])
def delete_scan(request, pk):
    """Confirm and delete an EmailScan belonging to the authenticated user."""
    scan = get_object_or_404(EmailScan, pk=pk, user=request.user)

    if request.method == "POST":
        subject = scan.subject or "Untitled email"
        scan.delete()
        messages.success(request, f"Deleted scan report for '{subject}'.")
        return redirect("scanner:scan_history")

    return render(request, "scanner/delete_scan.html", {"scan": scan})


# ── URL phishing analysis ────────────────────────────────────────────────────

_URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "short.link", "rebrand.ly", "clck.ru", "cutt.ly", "tiny.cc",
    "t2m.io", "shorte.st",
})

_SUSPICIOUS_TLDS = frozenset({
    ".xyz", ".top", ".cc", ".pw", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".work", ".click", ".link", ".online", ".site", ".website", ".space",
    ".store", ".shop", ".club", ".icu",
})

_BRAND_KEYWORDS = [
    "paypal", "apple", "google", "microsoft", "amazon", "facebook",
    "instagram", "netflix", "wellsfargo", "citibank", "bankofamerica",
    "chase", "dropbox", "linkedin", "twitter", "whatsapp",
]

_SENSITIVE_PATH_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "account",
    "secure", "update", "confirm", "password", "credential", "auth",
]


def _analyze_link(url_string):
    """Return classification, risk_score, and findings for a URL."""
    url = url_string.strip()
    if not (url.startswith("http://") or url.startswith("https://") or url.startswith("ftp://")):
        url = "https://" + url

    findings = []
    risk_score = 0

    try:
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        path = (parsed.path or "").lower()
        hostname = netloc.split(":")[0]

        if scheme == "http":
            risk_score += 20
            findings.append({
                "indicator": "Unencrypted connection",
                "description": "This URL uses HTTP rather than HTTPS.",
                "severity": "warning",
            })

        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
            risk_score += 40
            findings.append({
                "indicator": "IP address URL",
                "description": "Legitimate websites rarely use raw IP addresses instead of a domain name.",
                "severity": "danger",
            })
        elif hostname in _URL_SHORTENERS:
            risk_score += 25
            findings.append({
                "indicator": "URL shortener",
                "description": "The final destination of this link is hidden by a URL shortening service.",
                "severity": "warning",
            })
        else:
            parts = hostname.rsplit(".", 2)
            tld = "." + parts[-1] if parts else ""
            main_domain = parts[-2] if len(parts) >= 2 else hostname

            if tld in _SUSPICIOUS_TLDS:
                risk_score += 20
                findings.append({
                    "indicator": "Unusual domain extension",
                    "description": f"The domain uses an uncommon extension ({tld}) often seen in phishing sites.",
                    "severity": "warning",
                })

            full_lower = url.lower()
            for brand in _BRAND_KEYWORDS:
                if brand in full_lower and brand not in main_domain:
                    risk_score += 35
                    findings.append({
                        "indicator": "Brand impersonation pattern",
                        "description": f'The URL mentions "{brand}" but the domain does not belong to that organisation.',
                        "severity": "danger",
                    })
                    break

            if len(hostname.split(".")) > 3:
                risk_score += 15
                findings.append({
                    "indicator": "Excessive subdomains",
                    "description": "This URL uses an unusually deep subdomain structure, a common phishing technique.",
                    "severity": "warning",
                })

        for kw in _SENSITIVE_PATH_KEYWORDS:
            if kw in path:
                risk_score += 15
                findings.append({
                    "indicator": "Sensitive action in URL path",
                    "description": f'The URL path contains "{kw}", commonly found in credential-harvesting pages.',
                    "severity": "warning",
                })
                break

        if len(url) > 120:
            risk_score += 10
            findings.append({
                "indicator": "Unusually long URL",
                "description": "Phishing links are often made long to conceal the true destination.",
                "severity": "info",
            })

        risk_score = min(100, risk_score)
        if risk_score >= 70:
            classification = "phishing"
        elif risk_score >= 30:
            classification = "suspicious"
        else:
            classification = "safe"

    except Exception:
        risk_score = 50
        classification = "suspicious"
        findings = [{
            "indicator": "Malformed URL",
            "description": "The URL could not be fully parsed. Verify the format before opening.",
            "severity": "danger",
        }]
        url = url_string

    return {
        "url": url,
        "classification": classification,
        "risk_score": risk_score,
        "findings": findings,
    }

