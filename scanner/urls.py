from django.urls import path

from . import views

app_name = "scanner"

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("accounts/register/", views.register, name="register"),
    path("scan-link/", views.scan_link, name="scan_link"),
    path("scan/", views.scan_email, name="scan_email"),
    path("history/", views.scan_history, name="scan_history"),
    path("scan/<int:pk>/", views.scan_detail, name="scan_detail"),
    path("scan/<int:pk>/edit/", views.edit_scan, name="edit_scan"),
    path("scan/<int:pk>/delete/", views.delete_scan, name="delete_scan"),
]
