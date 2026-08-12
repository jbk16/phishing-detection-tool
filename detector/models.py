from django.db import models


class EmailScan(models.Model):
    """A stored phishing analysis and the evidence that produced its score."""

    email_preview = models.CharField(max_length=150)
    full_email_text = models.TextField()
    risk_score = models.PositiveSmallIntegerField()
    risk_level = models.CharField(max_length=20)
    detected_red_flags = models.JSONField(default=list)
    scanned_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-scanned_at"]

    def save(self, *args, **kwargs):
        # Keep the preview synchronized with the submitted email text.
        normalized_text = " ".join(self.full_email_text.split())
        self.email_preview = normalized_text[:150]
        super().save(*args, **kwargs)

    @property
    def risk_css_class(self):
        return self.risk_level.lower().replace(" ", "-")

    def __str__(self):
        return f"{self.risk_level}: {self.email_preview[:50]}"
