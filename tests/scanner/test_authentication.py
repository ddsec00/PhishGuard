from django.contrib.auth import get_user_model
from django.test import TestCase

from scanner.forms import LoginForm, RegistrationForm


class RegistrationFormTests(TestCase):
    def registration_data(self, **overrides):
        data = {
            "username": "new-analyst",
            "email": "new-analyst@example.test",
            "password1": "SecurePass!7462",
            "password2": "SecurePass!7462",
        }
        data.update(overrides)
        return data

    def test_valid_registration_creates_user(self):
        form = RegistrationForm(data=self.registration_data())

        self.assertTrue(form.is_valid(), form.errors)
        user = form.save()

        self.assertEqual(user.username, "new-analyst")
        self.assertEqual(user.email, "new-analyst@example.test")
        self.assertTrue(user.check_password("SecurePass!7462"))

    def test_duplicate_username_is_rejected(self):
        get_user_model().objects.create_user(
            username="new-analyst",
            email="existing@example.test",
            password="SecurePass!7462",
        )
        form = RegistrationForm(data=self.registration_data())

        self.assertFalse(form.is_valid())
        self.assertIn("username", form.errors)

    def test_invalid_password_is_rejected(self):
        form = RegistrationForm(
            data=self.registration_data(password1="short", password2="short")
        )

        self.assertFalse(form.is_valid())
        self.assertIn("password2", form.errors)

    def test_mismatched_password_confirmation_is_rejected(self):
        form = RegistrationForm(
            data=self.registration_data(password2="A-different-password-553")
        )

        self.assertFalse(form.is_valid())
        self.assertIn("password2", form.errors)

    def test_invalid_email_is_rejected(self):
        form = RegistrationForm(data=self.registration_data(email="not-an-email"))

        self.assertFalse(form.is_valid())
        self.assertIn("email", form.errors)


class LoginFormTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="analyst",
            email="analyst@example.test",
            password="SecurePass!7462",
        )

    def test_valid_credentials_authenticate_user(self):
        form = LoginForm(
            data={"username": "analyst", "password": "SecurePass!7462"}
        )

        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.get_user(), self.user)

    def test_invalid_credentials_return_authentication_error(self):
        form = LoginForm(data={"username": "analyst", "password": "wrong-password"})

        self.assertFalse(form.is_valid())
        self.assertTrue(form.non_field_errors())
