from unittest.mock import patch

from django.contrib.auth.models import User
from django.core import mail
from django.test import TestCase, override_settings
from django.urls import reverse

from .models import LoginAttempt, MasterPassword, PasswordEntry, PasswordResetToken
from .utils import (decrypt_password, encrypt_password, generate_otp,
                    hash_master, password_strength, verify_master)

PASSWORD = 'Correct-Horse-9'
MASTER = 'Master-Key-123'


def make_user(username='alice', email='alice@example.com'):
    user = User.objects.create_user(username=username, email=email, password=PASSWORD)
    MasterPassword.objects.create(user=user, master_hash=hash_master(MASTER))
    return user


class UtilsTests(TestCase):
    def test_encryption_round_trip(self):
        token = encrypt_password('s3cret!')
        self.assertNotIn(b's3cret!', token)
        self.assertEqual(decrypt_password(token), 's3cret!')

    def test_master_password_is_hashed(self):
        hashed = hash_master(MASTER)
        self.assertNotEqual(hashed, MASTER)
        self.assertTrue(verify_master(MASTER, hashed))
        self.assertFalse(verify_master('wrong', hashed))

    def test_otp_is_six_digits(self):
        for _ in range(50):
            otp = generate_otp()
            self.assertEqual(len(otp), 6)
            self.assertTrue(otp.isdigit())

    def test_password_strength(self):
        self.assertEqual(password_strength('abc')[1], 'Very Weak')
        self.assertEqual(password_strength('Longer-Passphrase-2026')[1], 'Very Strong')


class LoginTests(TestCase):
    def setUp(self):
        self.user = make_user()

    def test_login_and_logout(self):
        r = self.client.post(reverse('login'), {'username': 'alice', 'password': PASSWORD})
        self.assertRedirects(r, reverse('dashboard'))
        self.client.get(reverse('logout'))
        r = self.client.get(reverse('dashboard'))
        self.assertEqual(r.status_code, 302)

    @override_settings(MAX_LOGIN_ATTEMPTS=3)
    def test_lockout_after_failed_attempts(self):
        for _ in range(3):
            self.client.post(reverse('login'), {'username': 'alice', 'password': 'nope'})
        self.assertTrue(LoginAttempt.objects.get(username='alice').is_locked())
        # Even the right password is refused while locked
        r = self.client.post(reverse('login'), {'username': 'alice', 'password': PASSWORD})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_vault_pages_need_login(self):
        for name in ('dashboard', 'add', 'view', 'security_audit'):
            r = self.client.get(reverse(name))
            self.assertEqual(r.status_code, 302, name)


class VaultAccessTests(TestCase):
    def setUp(self):
        self.alice = make_user()
        self.bob = make_user('bob', 'bob@example.com')
        self.bob_entry = PasswordEntry.objects.create(
            user=self.bob, title='BobsSecretSite', username='bob',
            password=encrypt_password('bob-bank-pw'), category='banking')
        self.client.force_login(self.alice)

    def test_add_entry_is_encrypted_at_rest(self):
        self.client.post(reverse('add'), {
            'master': MASTER, 'title': 'Mail', 'password': 'mail-pw', 'category': 'personal'})
        entry = PasswordEntry.objects.get(user=self.alice)
        self.assertNotIn(b'mail-pw', bytes(entry.password))
        self.assertEqual(decrypt_password(bytes(entry.password)), 'mail-pw')

    def test_add_needs_master_password(self):
        self.client.post(reverse('add'), {'master': 'wrong', 'title': 'Mail', 'password': 'x'})
        self.assertFalse(PasswordEntry.objects.filter(user=self.alice).exists())

    def test_unknown_category_falls_back(self):
        self.client.post(reverse('add'), {
            'master': MASTER, 'title': 'Mail', 'password': 'x', 'category': '<script>'})
        self.assertEqual(PasswordEntry.objects.get(user=self.alice).category, 'other')

    def test_cannot_edit_another_users_entry(self):
        r = self.client.post(reverse('edit', args=[self.bob_entry.id]), {
            'master': MASTER, 'title': 'pwned'})
        self.assertEqual(r.status_code, 404)
        self.bob_entry.refresh_from_db()
        self.assertEqual(self.bob_entry.title, 'BobsSecretSite')

    def test_cannot_delete_another_users_entry(self):
        r = self.client.post(reverse('delete', args=[self.bob_entry.id]), {'master': MASTER})
        self.assertEqual(r.status_code, 404)
        self.assertTrue(PasswordEntry.objects.filter(id=self.bob_entry.id).exists())

    def test_list_shows_only_own_entries(self):
        r = self.client.post(reverse('view'), {'master': MASTER, 'cat': 'all'})
        self.assertNotContains(r, 'bob-bank-pw')
        self.assertNotContains(r, 'BobsSecretSite')


class ForgotPasswordTests(TestCase):
    def setUp(self):
        self.user = make_user()

    def test_same_response_for_known_and_unknown_email(self):
        known = self.client.post(reverse('forgot_password'), {'email': 'alice@example.com'})
        other = self.client_class().post(reverse('forgot_password'), {'email': 'nobody@example.com'})
        self.assertEqual(known.status_code, other.status_code)
        self.assertEqual(known.url, other.url)
        self.assertEqual(len(mail.outbox), 1)

    def test_full_reset_flow(self):
        self.client.post(reverse('forgot_password'), {'email': 'alice@example.com'})
        otp = PasswordResetToken.objects.get(user=self.user).token
        r = self.client.post(reverse('reset_verify_otp'), {'otp': otp})
        self.assertRedirects(r, reverse('reset_new_password'))
        self.client.post(reverse('reset_new_password'), {
            'password': 'Brand-New-Pass-1', 'confirm': 'Brand-New-Pass-1'})
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password('Brand-New-Pass-1'))
        self.assertFalse(PasswordResetToken.objects.filter(user=self.user).exists())

    @override_settings(MAX_OTP_ATTEMPTS=3)
    def test_wrong_otp_attempts_are_limited(self):
        self.client.post(reverse('forgot_password'), {'email': 'alice@example.com'})
        for _ in range(3):
            self.client.post(reverse('reset_verify_otp'), {'otp': '000000'})
        r = self.client.post(reverse('reset_verify_otp'), {'otp': '000000'})
        self.assertRedirects(r, reverse('forgot_password'))
        self.assertNotIn('reset_user_id', self.client.session)

    def test_cannot_skip_otp_step(self):
        self.client.post(reverse('forgot_password'), {'email': 'alice@example.com'})
        r = self.client.post(reverse('reset_new_password'), {
            'password': 'Brand-New-Pass-1', 'confirm': 'Brand-New-Pass-1'})
        self.assertRedirects(r, reverse('forgot_password'))
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(PASSWORD))

    def test_resend_has_cooldown(self):
        self.client.post(reverse('forgot_password'), {'email': 'alice@example.com'})
        self.client.post(reverse('reset_resend_otp'))
        self.assertEqual(len(mail.outbox), 1)  # blocked by the cooldown

    @override_settings(OTP_RESEND_COOLDOWN_SECONDS=0, MAX_OTP_RESENDS=2)
    def test_resend_is_capped(self):
        self.client.post(reverse('forgot_password'), {'email': 'alice@example.com'})
        for _ in range(3):
            self.client.post(reverse('reset_resend_otp'))
        self.assertEqual(len(mail.outbox), 3)  # first OTP plus two resends
        self.assertNotIn('reset_user_id', self.client.session)

    def test_resend_needs_post(self):
        self.client.post(reverse('forgot_password'), {'email': 'alice@example.com'})
        self.client.get(reverse('reset_resend_otp'))
        self.assertEqual(len(mail.outbox), 1)


class BreachCheckTests(TestCase):
    def setUp(self):
        self.client.force_login(make_user())

    @patch('vault.utils.requests.get')
    def test_breach_check_sends_only_hash_prefix(self, mock_get):
        mock_get.return_value.status_code = 200
        mock_get.return_value.text = ''
        self.client.post(reverse('check_breach'), {'password': 'password'})
        url = mock_get.call_args[0][0]
        self.assertTrue(url.endswith('/range/5BAA6'))
        self.assertNotIn('1E4C9B93F3F0682250B6CF8331B7EE68FD8', url)  # rest of the SHA-1 never leaves
