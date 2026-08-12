from django import forms


class EmailAnalysisForm(forms.Form):
    """Collect the email text that will be checked by the rule engine."""

    email_text = forms.CharField(
        label="Email content",
        max_length=50000,
        widget=forms.Textarea(
            attrs={
                "class": "email-textarea",
                "rows": 15,
                "placeholder": (
                    "Paste the full email here, including the subject, sender, "
                    "message body, and links when available..."
                ),
                "aria-describedby": "email-help",
            }
        ),
        error_messages={
            "required": "Paste an email before starting the analysis.",
            "max_length": "The email must be 50,000 characters or fewer.",
        },
    )

    def clean_email_text(self):
        email_text = self.cleaned_data["email_text"].strip()
        if not email_text:
            raise forms.ValidationError(
                "Paste an email before starting the analysis."
            )
        return email_text
