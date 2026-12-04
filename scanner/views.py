"""Django views for the PhishGuard scanner application."""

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
def delete_scan(request, pk):
    """Confirm and delete an EmailScan belonging to the authenticated user."""
    scan = get_object_or_404(EmailScan, pk=pk, user=request.user)

    if request.method == "POST":
        subject = scan.subject or "Untitled email"
        scan.delete()
        messages.success(request, f"Deleted scan report for '{subject}'.")
        return redirect("scanner:scan_history")

    return render(request, "scanner/delete_scan.html", {"scan": scan})

