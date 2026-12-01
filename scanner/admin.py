from django.contrib import admin

from .models import AnalysisTag, EmailScan, Finding


class FindingInline(admin.TabularInline):
    model = Finding
    extra = 0


@admin.register(EmailScan)
class EmailScanAdmin(admin.ModelAdmin):
    list_display = (
        "subject",
        "sender",
        "classification",
        "risk_score",
        "user",
        "created_at",
    )
    list_filter = ("classification", "created_at", "tags")
    search_fields = (
        "subject",
        "sender",
        "recipient",
        "user__username",
        "user__email",
        "findings__indicator_type",
        "tags__name",
    )
    readonly_fields = ("created_at", "updated_at")
    list_select_related = ("user",)
    filter_horizontal = ("tags",)
    inlines = (FindingInline,)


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
