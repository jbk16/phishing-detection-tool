from django.contrib import admin

from .models import EmailScan


@admin.register(EmailScan)
class EmailScanAdmin(admin.ModelAdmin):
    """Make saved scans easy to inspect from Django's admin site."""

    list_display = ("email_preview", "risk_score", "risk_level", "scanned_at")
    list_filter = ("risk_level", "scanned_at")
    search_fields = ("email_preview", "full_email_text")
    readonly_fields = ("scanned_at",)
