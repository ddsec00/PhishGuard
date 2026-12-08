from django.contrib import admin
from django.urls import reverse
from django.utils import formats, timezone
from django.utils.html import format_html
from django.utils.safestring import mark_safe

from .models import AnalysisTag, DomainPolicy, EmailScan, Finding, LinkScan


class ScanDateListFilter(admin.DateFieldListFilter):
    """Date filter labeled 'scan date' with concise range options."""

    def __init__(self, field, request, params, model, model_admin, field_path):
        super().__init__(field, request, params, model, model_admin, field_path)
        self.title = "scan date"
        self.links = tuple(
            link for link in self.links if link[0] != "This year"
        )


class FindingInline(admin.TabularInline):
    model = Finding
    extra = 0


@admin.register(EmailScan)
class EmailScanAdmin(admin.ModelAdmin):
    list_display = (
        "sender_display",
        "subject_display",
        "user",
        "risk_score_display",
        "classification_badge",
        "review_status",
        "scanned_display",
        "row_actions",
    )
    list_filter = ("classification", "review_status", ("created_at", ScanDateListFilter))
    search_fields = (
        "subject",
        "sender",
        "recipient",
        "user__username",
        "user__email",
        "findings__indicator_type",
        "tags__name",
    )
    readonly_fields = ("created_at", "updated_at", "reported_at", "reviewed_at")
    list_select_related = ("user", "reviewed_by")
    filter_horizontal = ("tags",)
    actions = ("mark_confirmed_phishing", "mark_false_positive")

    add_fieldsets = (
        (
            None,
            {
                "fields": (
                    ("user", "classification"),
                    "raw_email",
                    "uploaded_file",
                    ("sender", "recipient"),
                    ("subject", "email_date"),
                )
            },
        ),
    )

    change_fieldsets = (
        (
            None,
            {
                "fields": (
                    ("user", "classification"),
                    "raw_email",
                    "uploaded_file",
                    ("sender", "recipient"),
                    ("subject", "email_date"),
                )
            },
        ),
        (
            "Analysis & Metadata",
            {
                "fields": (
                    "risk_score",
                    "tags",
                    "notes",
                    "extracted_urls",
                    "engine_metadata",
                    ("created_at", "updated_at"),
                ),
            },
        ),
        (
            "Security Team Review",
            {
                "fields": (
                    ("review_status", "reported_at"),
                    "report_reason",
                    ("reviewed_by", "reviewed_at"),
                    "admin_verdict_note",
                ),
            },
        ),
    )

    @admin.action(description="Mark selected scans as Confirmed Phishing")
    def mark_confirmed_phishing(self, request, queryset):
        from django.utils import timezone

        updated = queryset.update(
            review_status=EmailScan.ReviewStatus.CONFIRMED_PHISHING,
            reviewed_by=request.user,
            reviewed_at=timezone.now(),
        )
        self.message_user(request, f"{updated} scan(s) marked as Confirmed Phishing.")

    @admin.action(description="Mark selected scans as False Positive")
    def mark_false_positive(self, request, queryset):
        from django.utils import timezone

        updated = queryset.update(
            review_status=EmailScan.ReviewStatus.FALSE_POSITIVE,
            reviewed_by=request.user,
            reviewed_at=timezone.now(),
        )
        self.message_user(request, f"{updated} scan(s) marked as False Positive.")

    def get_fieldsets(self, request, obj=None):
        if obj is None:
            return self.add_fieldsets
        return self.change_fieldsets

    def get_inlines(self, request, obj):
        if obj is None:
            return ()
        return (FindingInline,)

    def get_form(self, request, obj=None, change=False, **kwargs):
        form = super().get_form(request, obj, change, **kwargs)
        placeholders = {
            "raw_email": "Paste the complete email here...",
            "sender": "sender@example.com",
            "recipient": "recipient@example.com",
            "subject": "Email subject",
            "email_date": "YYYY-MM-DD  HH:MM",
        }
        for name, placeholder in placeholders.items():
            if name in form.base_fields:
                form.base_fields[name].widget.attrs.setdefault(
                    "placeholder", placeholder
                )
        if "raw_email" in form.base_fields:
            form.base_fields["raw_email"].help_text = (
                "Paste the complete message, including its headers if possible."
            )
            form.base_fields["raw_email"].widget.attrs.setdefault("rows", 5)
        return form

    @admin.display(description="Sender", ordering="sender")
    def sender_display(self, obj):
        return obj.sender or "Sender unavailable"

    @admin.display(description="Subject", ordering="subject")
    def subject_display(self, obj):
        return obj.subject or "Untitled email"

    @admin.display(description="Risk score", ordering="risk_score")
    def risk_score_display(self, obj):
        return format_html(
            '<span class="pg-admin-risk-score">{} <small>/ 100</small></span>',
            obj.risk_score,
        )

    @admin.display(description="Classification", ordering="classification")
    def classification_badge(self, obj):
        css_class = obj.classification.lower()
        if css_class == "safe":
            icon = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12.5 9.5 17 19 7.5"/></svg>'
        elif css_class == "suspicious":
            icon = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 8v5M12 16.5h.01"/></svg>'
        else:
            icon = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 5 6v5c0 4.8 2.8 8.1 7 10 4.2-1.9 7-5.2 7-10V6l-7-3Z"/></svg>'
        return format_html(
            '<span class="pg-admin-classification pg-admin-classification-{}">{}{}</span>',
            css_class,
            mark_safe(icon),
            obj.classification,
        )

    @admin.display(description="Scanned", ordering="created_at")
    def scanned_display(self, obj):
        local_dt = timezone.localtime(obj.created_at)
        date_str = formats.date_format(local_dt, "M j, Y")
        time_str = formats.time_format(local_dt, "P")
        return format_html(
            '<span class="pg-admin-scanned-dt"><strong>{}</strong><small>{}</small></span>',
            date_str,
            time_str,
        )

    @admin.display(description="Actions")
    def row_actions(self, obj):
        change_url = reverse("admin:scanner_emailscan_change", args=[obj.pk])
        delete_url = reverse("admin:scanner_emailscan_delete", args=[obj.pk])
        return format_html(
            '<div class="pg-admin-row-actions">'
            '<a class="pg-admin-icon-btn" href="{}" title="View email scan" aria-label="View email scan">'
            '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12Z"/><circle cx="12" cy="12" r="2.5"/></svg>'
            "</a>"
            '<a class="pg-admin-icon-btn" href="{}" title="Edit email scan" aria-label="Edit email scan">'
            '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m14 5 5 5M4 20l4.5-1 11-11a2.1 2.1 0 0 0-3-3l-11 11L4 20Z"/></svg>'
            "</a>"
            '<a class="pg-admin-icon-btn pg-admin-icon-btn-danger" href="{}" title="Delete email scan" aria-label="Delete email scan">'
            '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V4h6v3"/></svg>'
            "</a>"
            "</div>",
            change_url,
            change_url,
            delete_url,
        )


@admin.register(AnalysisTag)
class AnalysisTagAdmin(admin.ModelAdmin):
    list_display = ("name", "description")
    search_fields = ("name", "description")


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ("indicator_type", "scan", "risk_points", "created_at")
    list_filter = ("indicator_type", "created_at")
    search_fields = ("indicator_type", "description", "scan__subject")
    list_select_related = ("scan", "scan__user")
    readonly_fields = ("created_at",)
    fields = ("scan", "indicator_type", "description", ("risk_points", "created_at"))

    def get_form(self, request, obj=None, change=False, **kwargs):
        form = super().get_form(request, obj, change, **kwargs)
        if "indicator_type" in form.base_fields:
            form.base_fields["indicator_type"].widget.attrs.setdefault(
                "placeholder", "e.g. Unencrypted connection"
            )
        if "description" in form.base_fields:
            form.base_fields["description"].help_text = (
                "Explain in plain language what was found and why it matters."
            )
            form.base_fields["description"].widget.attrs.setdefault(
                "placeholder", "Describe the indicator..."
            )
            form.base_fields["description"].widget.attrs.setdefault("rows", 4)
        return form


@admin.register(LinkScan)
class LinkScanAdmin(admin.ModelAdmin):
    list_display = ("url", "domain", "user", "risk_score", "classification", "policy_match", "created_at")
    list_filter = ("classification", "policy_match", "created_at")
    search_fields = ("url", "domain", "user__username")
    list_select_related = ("user",)
    readonly_fields = ("created_at", "updated_at")


@admin.register(DomainPolicy)
class DomainPolicyAdmin(admin.ModelAdmin):
    list_display = ("domain", "policy_type", "is_active", "created_by", "created_at")
    list_filter = ("policy_type", "is_active", "created_at")
    search_fields = ("domain", "reason", "created_by__username")
    list_select_related = ("created_by",)
    readonly_fields = ("created_at",)

    def save_model(self, request, obj, form, change):
        if not obj.created_by_id:
            obj.created_by = request.user
        super().save_model(request, obj, form, change)
