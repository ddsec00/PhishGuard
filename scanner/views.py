"""Django views for the PhishGuard scanner application."""

from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_http_methods

from analyzer.domain_utils import extract_domain_from_email, parse_domain
from .forms import (
    AdminReviewForm,
    DomainPolicyForm,
    RegistrationForm,
    ScanEscalationForm,
    ScanReportEditForm,
    ScanSubmissionForm,
)
from .models import DomainPolicy, EmailScan, LinkScan
from .services import ScanService, ScanServiceError


def _require_staff(user) -> None:
    """Restrict security triage views to staff/admin accounts."""
    if not getattr(user, "is_staff", False):
        raise PermissionDenied("Security team privileges are required.")


@require_http_methods(["GET", "POST"])
def register(request):
    """Register a new user account and log them in."""
    if request.user.is_authenticated:
        messages.info(
            request,
            f"You are currently signed in as '{request.user.get_username()}'. "
            "Log out first to register a new account.",
        )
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
    """Display full analysis findings, tags, guidance, and escalation status for one owned scan."""
    scan = get_object_or_404(
        EmailScan.objects.select_related("reviewed_by").prefetch_related("findings", "tags"),
        pk=pk,
        user=request.user,
    )
    service = ScanService()
    guidance = service.build_report_guidance(scan)
    context = {
        "scan": scan,
        "explanation": guidance["explanation"],
        "recommendations": guidance["recommendations"],
        "escalation_form": ScanEscalationForm(),
    }
    return render(request, "scanner/scan_detail.html", context)


@login_required
@require_http_methods(["POST"])
def report_scan(request, pk):
    """Allow the scan owner to escalate an EmailScan to the Security Admin team."""
    scan = get_object_or_404(EmailScan, pk=pk, user=request.user)
    form = ScanEscalationForm(request.POST)
    reason = form.cleaned_data.get("report_reason", "") if form.is_valid() else ""
    try:
        ScanService().report_scan_to_admin(scan=scan, user=request.user, reason=reason)
    except ScanServiceError as exc:
        messages.warning(request, str(exc))
    else:
        messages.success(
            request,
            "Report submitted to the Security Team. You will see their verdict here once reviewed.",
        )
    return redirect("scanner:scan_detail", pk=scan.pk)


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
    """Analyze a URL using the OOP detection engine + admin policies and save LinkScan."""
    if request.method == "POST":
        url = request.POST.get("url", "").strip()
        if not url:
            return render(
                request,
                "scanner/scan_link.html",
                {"error": "Please enter a URL to scan."},
            )
        try:
            link_scan = ScanService().analyze_and_save_link(request.user, url)
        except ScanServiceError as exc:
            return render(request, "scanner/scan_link.html", {"error": str(exc)})

        return render(
            request,
            "scanner/link_result.html",
            {
                "link_scan": link_scan,
                "url": link_scan.url,
                "classification": link_scan.classification.lower(),
                "risk_score": int(round(float(link_scan.risk_score))),
                "findings": link_scan.findings,
                "policy_match": link_scan.policy_match,
            },
        )
    return render(request, "scanner/scan_link.html", {})


@login_required
@require_GET
def link_history(request):
    """Display saved URL scan history for the logged-in user."""
    query = (request.GET.get("q") or "").strip()
    classification = (request.GET.get("classification") or "").strip()
    scans = LinkScan.objects.filter(user=request.user)
    if query:
        scans = scans.filter(Q(url__icontains=query) | Q(domain__icontains=query))
    valid_cls = {choice[0] for choice in LinkScan.Classification.choices}
    if classification in valid_cls:
        scans = scans.filter(classification=classification)
    else:
        classification = ""

    return render(
        request,
        "scanner/link_history.html",
        {
            "link_scans": scans,
            "query": query,
            "classification_filter": classification,
        },
    )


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


@login_required
@require_http_methods(["GET", "POST"])
def admin_triage(request):
    """Security Admin triage queue for user-escalated scans and DomainPolicy management."""
    _require_staff(request.user)
    service = ScanService()

    if request.method == "POST":
        policy_form = DomainPolicyForm(request.POST)
        if policy_form.is_valid():
            policy = policy_form.save(commit=False)
            policy.created_by = request.user
            policy.save()
            messages.success(
                request,
                f"Domain policy saved: {policy.domain} ({policy.policy_type}).",
            )
            return redirect("scanner:admin_triage")
    else:
        policy_form = DomainPolicyForm()

    triage_data = service.get_triage_queue()
    triage_data["policy_form"] = policy_form
    triage_data["all_policies"] = DomainPolicy.objects.select_related("created_by").all()
    return render(request, "scanner/admin_triage.html", triage_data)


@login_required
@require_http_methods(["GET", "POST"])
def review_scan(request, pk):
    """Allow a staff Security Admin to inspect any escalated scan and issue a verdict."""
    _require_staff(request.user)
    scan = get_object_or_404(
        EmailScan.objects.select_related("user", "reviewed_by").prefetch_related("findings", "tags"),
        pk=pk,
    )
    sender_domain = extract_domain_from_email(scan.sender or "")
    sender_registrable = (
        parse_domain(sender_domain).registrable_domain if sender_domain else ""
    )

    if request.method == "POST":
        form = AdminReviewForm(request.POST)
        if form.is_valid():
            decision = form.cleaned_data["decision"]
            verdict_note = form.cleaned_data["admin_verdict_note"]
            block_domain = form.cleaned_data["block_sender_domain"]

            ScanService().review_reported_scan(
                scan=scan,
                admin_user=request.user,
                decision=decision,
                verdict_note=verdict_note,
            )

            if block_domain and sender_registrable:
                DomainPolicy.objects.update_or_create(
                    domain=sender_registrable,
                    defaults={
                        "policy_type": DomainPolicy.PolicyType.BLOCKED,
                        "reason": f"Blocked after review of scan #{scan.pk} ({scan.subject or 'Untitled'}).",
                        "is_active": True,
                        "created_by": request.user,
                    },
                )
                messages.info(
                    request,
                    f"Added '{sender_registrable}' to organization-wide Blocked Domain policies.",
                )

            messages.success(
                request,
                f"Saved verdict '{decision}' for {scan.user.username}'s report.",
            )
            return redirect("scanner:admin_triage")
    else:
        initial_decision = (
            scan.review_status
            if scan.review_status
            in (
                EmailScan.ReviewStatus.CONFIRMED_PHISHING,
                EmailScan.ReviewStatus.FALSE_POSITIVE,
            )
            else EmailScan.ReviewStatus.CONFIRMED_PHISHING
        )
        form = AdminReviewForm(
            initial={
                "decision": initial_decision,
                "admin_verdict_note": scan.admin_verdict_note,
            }
        )

    return render(
        request,
        "scanner/review_scan.html",
        {
            "scan": scan,
            "form": form,
            "sender_domain": sender_registrable,
        },
    )


@login_required
@require_http_methods(["POST"])
def toggle_domain_policy(request, pk):
    """Activate or deactivate a DomainPolicy rule."""
    _require_staff(request.user)
    policy = get_object_or_404(DomainPolicy, pk=pk)
    policy.is_active = not policy.is_active
    policy.save(update_fields=["is_active"])
    state = "activated" if policy.is_active else "paused"
    messages.success(request, f"Policy for '{policy.domain}' {state}.")
    return redirect("scanner:admin_triage")

