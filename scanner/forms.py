from django import forms
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm

from .models import DomainPolicy, EmailScan


class RegistrationForm(UserCreationForm):
    """User registration form with a required, unique email address."""

    email = forms.EmailField(required=True)

    class Meta(UserCreationForm.Meta):
        model = get_user_model()
        fields = ("username", "email")

    def clean_email(self):
        email = self.cleaned_data["email"].strip()
        user_model = get_user_model()
        if user_model.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError("An account with this email already exists.")
        return email


class LoginForm(AuthenticationForm):
    """Use Django's credential validation and generic invalid-login message."""


class ScanSubmissionForm(forms.Form):
    """Accept exactly one pasted email or `.eml` upload; reject both together."""

    raw_email = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={"rows": 12}),
        label="Email content",
    )
    eml_file = forms.FileField(
        required=False,
        allow_empty_file=True,
        label=".eml file",
    )

    def clean_raw_email(self):
        return self.cleaned_data.get("raw_email", "").strip()

    def clean_eml_file(self):
        uploaded_file = self.cleaned_data.get("eml_file")
        if uploaded_file is None:
            return None

        if not uploaded_file.name.lower().endswith(".eml"):
            raise forms.ValidationError("Upload an email file with the .eml extension.")

        if uploaded_file.size == 0:
            raise forms.ValidationError("The .eml file cannot be empty.")

        if uploaded_file.size > settings.MAX_EMAIL_UPLOAD_SIZE:
            limit_bytes = settings.MAX_EMAIL_UPLOAD_SIZE
            if limit_bytes % (1024 * 1024) == 0:
                limit = f"{limit_bytes // (1024 * 1024)} MB"
            else:
                limit = f"{limit_bytes:,} bytes"
            raise forms.ValidationError(
                f"The .eml file must be no larger than {limit}."
            )
        return uploaded_file

    def clean(self):
        cleaned_data = super().clean()
        raw_email = cleaned_data.get("raw_email", "")
        eml_file = cleaned_data.get("eml_file")

        if raw_email and eml_file:
            raise forms.ValidationError(
                "Choose pasted email content or one .eml file, not both."
            )
        if not raw_email and not eml_file and not self.errors:
            raise forms.ValidationError(
                "Provide either pasted email content or one .eml file."
            )
        return cleaned_data


class ScanReportEditForm(forms.ModelForm):
    """Let an authenticated owner edit notes on their saved scan only."""

    def __init__(self, *args, user, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)

    class Meta:
        model = EmailScan
        fields = ("notes",)
        widgets = {"notes": forms.Textarea(attrs={"rows": 5})}

    def clean(self):
        cleaned_data = super().clean()
        if (
            not getattr(self.user, "is_authenticated", False)
            or not self.instance.pk
            or self.instance.user_id != self.user.pk
        ):
            raise forms.ValidationError(
                "You can only edit a saved scan that belongs to your account."
            )
        return cleaned_data


class ScanEscalationForm(forms.Form):
    """Allow an authenticated scan owner to escalate a scan to the Security Team."""

    report_reason = forms.CharField(
        required=False,
        max_length=1000,
        label="Why are you reporting this email?",
        widget=forms.Textarea(
            attrs={
                "rows": 3,
                "placeholder": "Optional context (e.g., 'Received in university inbox claiming IT password reset').",
            }
        ),
    )


class AdminReviewForm(forms.Form):
    """Allow a staff Security Admin to triage an escalated scan and optionally block its sender domain."""

    decision = forms.ChoiceField(
        choices=[
            (EmailScan.ReviewStatus.CONFIRMED_PHISHING, "Confirmed Phishing"),
            (EmailScan.ReviewStatus.FALSE_POSITIVE, "False Positive (Safe)"),
        ],
        label="Analyst verdict",
    )
    admin_verdict_note = forms.CharField(
        required=False,
        max_length=1500,
        label="Verdict explanation for user",
        widget=forms.Textarea(
            attrs={
                "rows": 4,
                "placeholder": "Explain your decision and next steps for the user...",
            }
        ),
    )
    block_sender_domain = forms.BooleanField(
        required=False,
        label="Block sender domain organization-wide",
        help_text="Adds the sender domain to active Domain Policies so future user scans flag it automatically.",
    )


class DomainPolicyForm(forms.ModelForm):
    """Allow Security Admins to add a Blocked or Trusted domain rule."""

    class Meta:
        model = DomainPolicy
        fields = ("domain", "policy_type", "reason")
        widgets = {
            "domain": forms.TextInput(attrs={"placeholder": "e.g. evil-login.xyz"}),
            "reason": forms.Textarea(attrs={"rows": 2, "placeholder": "Why this domain is blocked or trusted"}),
        }

    def clean_domain(self):
        domain = (self.cleaned_data.get("domain") or "").strip().lower().lstrip(".")
        if not domain or "." not in domain or " " in domain:
            raise forms.ValidationError("Enter a valid domain name such as example.com.")
        return domain
