import re

from django import template
from django.utils.safestring import mark_safe

register = template.Library()

_LABEL_RE = re.compile(r"^(<label\b[^>]*>)(.*?)(</label>)$", re.DOTALL)


@register.filter
def pg_clean_label(label_html, is_required=False):
    """Strip trailing colons from Django admin labels and show a red asterisk when required."""
    text = str(label_html)
    match = _LABEL_RE.match(text.strip())
    if not match:
        return text
    start, inner, end = match.groups()
    inner = inner.rstrip()
    if inner.endswith(":"):
        inner = inner[:-1]
    if is_required or 'class="required"' in start or "class='required'" in start:
        inner = f'{inner} <span class="pg-required-mark" aria-hidden="true">*</span>'
    return mark_safe(f"{start}{inner}{end}")
