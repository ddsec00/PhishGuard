from django import forms
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm

from .models import EmailScan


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
