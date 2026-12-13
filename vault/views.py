from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.contrib import messages
from django.core.mail import send_mail
from django.conf import settings
from django.utils import timezone
from datetime import timedelta
import secrets
import time

from .models import MasterPassword, PasswordEntry, LoginAttempt, PasswordResetToken
from .utils import (hash_master, verify_master, encrypt_password,
                    decrypt_password, is_pwned_password,
                    generate_otp, password_strength)


# ══════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════
def get_login_attempt(username):
    obj, _ = LoginAttempt.objects.get_or_create(username=username)
    return obj

def _clean_category(value, default='other'):
    valid = {c for c, _ in PasswordEntry.CATEGORY_CHOICES}
    return value if value in valid else default

def record_failed_login(username):
    obj = get_login_attempt(username)
    if obj.is_locked():
        return obj
    obj.attempts += 1
    if obj.attempts >= settings.MAX_LOGIN_ATTEMPTS:
        obj.locked_until = timezone.now() + timedelta(minutes=settings.LOCKOUT_DURATION_MINUTES)
    obj.save()
    return obj

def send_otp_email(user, otp, purpose='login'):
    if purpose == 'reset':
        subject = '🔑 Secure Vault — Password Reset OTP'
        body = f"""Hi {user.username},

You requested a password reset for your Secure Vault account.

Your OTP code is:

    {otp}

This code expires in 10 minutes. If you did not request this, ignore this email.

— Secure Vault Security Team
"""
    else:
        subject = '🔐 Secure Vault — Your OTP Code'
        body = f"""Hi {user.username},

Your OTP code is:

    {otp}

Valid for 10 minutes. Do not share it.

— Secure Vault Security Team
"""
    send_mail(subject, body, settings.DEFAULT_FROM_EMAIL,
              [user.email], fail_silently=True)


# ══════════════════════════════════════════
#  AUTH — REGISTER
# ══════════════════════════════════════════
def register_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        email    = request.POST.get('email', '').strip()
        password = request.POST.get('password', '')
        confirm  = request.POST.get('confirm', '')
        master   = request.POST.get('master', '')

        if not username or not email or not password or not master:
            messages.error(request, 'All fields are required.')
            return redirect('register')
        if len(username) < 3 or len(username) > 150:
            messages.error(request, 'Username must be 3–150 characters.')
            return redirect('register')
        if len(password) < 8:
            messages.error(request, 'Password must be at least 8 characters.')
            return redirect('register')
        if len(master) < 8:
            messages.error(request, 'Master password must be at least 8 characters.')
            return redirect('register')
        if password != confirm:
            messages.error(request, 'Passwords do not match.')
            return redirect('register')
        if User.objects.filter(username=username).exists():
            messages.error(request, 'Username already taken.')
            return redirect('register')
        if User.objects.filter(email=email).exists():
            messages.error(request, 'Email already registered.')
            return redirect('register')

        user = User.objects.create_user(username=username, email=email, password=password)
        MasterPassword.objects.create(user=user, master_hash=hash_master(master))
        messages.success(request, 'Account created! Please sign in.')
        return redirect('login')

    return render(request, 'register.html')


# ══════════════════════════════════════════
#  AUTH — LOGIN  (simple: no OTP on login)
# ══════════════════════════════════════════
def login_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')

        if not username or not password:
            messages.error(request, 'Username and password are required.')
            return render(request, 'login.html')

        attempt = get_login_attempt(username)
        if attempt.is_locked():
            remaining = int((attempt.locked_until - timezone.now()).total_seconds() // 60) + 1
            messages.error(request, f'Account locked. Try again in {remaining} minute(s).')
            return render(request, 'login.html', {'locked': True, 'remaining': remaining})

        user = authenticate(username=username, password=password)
        if user:
            attempt.reset()
            login(request, user)
            messages.success(request, f'Welcome back, {user.username}!')
            return redirect('dashboard')
        else:
            obj = record_failed_login(username)
            remaining_attempts = settings.MAX_LOGIN_ATTEMPTS - obj.attempts
            if obj.is_locked():
                messages.error(request, f'Too many failed attempts. Account locked for {settings.LOCKOUT_DURATION_MINUTES} minutes.')
            else:
                messages.error(request, f'Invalid credentials. {max(remaining_attempts, 0)} attempt(s) remaining.')

    return render(request, 'login.html')


def logout_view(request):
    logout(request)
    return redirect('login')


# ══════════════════════════════════════════
#  FORGOT PASSWORD — Step 1: Enter email
# ══════════════════════════════════════════
def forgot_password_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')

    if request.method == 'POST':
        email = request.POST.get('email', '').strip()
        if not email:
            messages.error(request, 'Please enter your email address.')
            return render(request, 'forgot_password.html')

        # Same response whether or not the email exists, so the form can't be
        # used to find out which emails have accounts.
        user = User.objects.filter(email__iexact=email).first()
        request.session['reset_user_id'] = user.id if user else 0
        request.session['reset_email'] = email
        request.session['reset_otp_attempts'] = 0
        request.session['reset_resends'] = 0
        request.session['reset_last_sent'] = time.time()
        if user:
            otp = generate_otp()
            PasswordResetToken.objects.update_or_create(
                user=user,
                defaults={'token': otp, 'verified': False}
            )
            send_otp_email(user, otp, purpose='reset')
        messages.info(request, 'If that email is registered, an OTP has been sent.')
        return redirect('reset_verify_otp')

    return render(request, 'forgot_password.html')


# ══════════════════════════════════════════
#  FORGOT PASSWORD — Step 2: Verify OTP
# ══════════════════════════════════════════
def reset_verify_otp_view(request):
    if 'reset_user_id' not in request.session:
        return redirect('forgot_password')
    user = User.objects.filter(id=request.session['reset_user_id']).first()
    email_hint = request.session.get('reset_email', '')

    if request.method == 'POST':
        entered = request.POST.get('otp', '').strip()

        otp_attempts = request.session.get('reset_otp_attempts', 0)
        max_attempts = getattr(settings, 'MAX_OTP_ATTEMPTS', 5)
        if otp_attempts >= max_attempts:
            messages.error(request, 'Too many incorrect attempts. Please start again.')
            _clear_reset_session(request)
            return redirect('forgot_password')

        token_obj = PasswordResetToken.objects.filter(user=user).first() if user else None

        if token_obj and token_obj.is_expired():
            messages.error(request, 'OTP has expired. Please request a new one.')
            _clear_reset_session(request)
            return redirect('forgot_password')

        # Constant-time comparison; an unknown email can never match.
        if token_obj and secrets.compare_digest(token_obj.token, entered):
            token_obj.verified = True
            token_obj.save()
            request.session.pop('reset_otp_attempts', None)
            messages.success(request, 'OTP verified! Now set your new password.')
            return redirect('reset_new_password')

        request.session['reset_otp_attempts'] = otp_attempts + 1
        remaining = max_attempts - request.session['reset_otp_attempts']
        messages.error(request, f'Incorrect OTP. {remaining} attempt(s) remaining.')

    return render(request, 'reset_verify_otp.html', {'email_hint': email_hint})


def _clear_reset_session(request):
    for key in ('reset_user_id', 'reset_email', 'reset_otp_attempts',
                'reset_resends', 'reset_last_sent'):
        request.session.pop(key, None)


# ══════════════════════════════════════════
#  FORGOT PASSWORD — Step 3: New password
# ══════════════════════════════════════════
def reset_new_password_view(request):
    user_id = request.session.get('reset_user_id')
    if not user_id:  # missing, or 0 for an unknown email
        return redirect('forgot_password')

    try:
        user = User.objects.get(id=user_id)
        token_obj = PasswordResetToken.objects.get(user=user, verified=True)
    except (User.DoesNotExist, PasswordResetToken.DoesNotExist):
        messages.error(request, 'Session expired. Please start again.')
        return redirect('forgot_password')

    if token_obj.is_expired():
        messages.error(request, 'Session expired. Please start again.')
        return redirect('forgot_password')

    if request.method == 'POST':
        new_pw  = request.POST.get('password', '')
        confirm = request.POST.get('confirm', '')

        if len(new_pw) < 8:
            messages.error(request, 'Password must be at least 8 characters.')
            return render(request, 'reset_new_password.html')
        if new_pw != confirm:
            messages.error(request, 'Passwords do not match.')
            return render(request, 'reset_new_password.html')

        user.set_password(new_pw)
        user.save()
        token_obj.delete()
        _clear_reset_session(request)
        messages.success(request, 'Password reset successfully! Please sign in.')
        return redirect('login')

    return render(request, 'reset_new_password.html')


# ══════════════════════════════════════════
#  FORGOT PASSWORD — Resend OTP
# ══════════════════════════════════════════
def reset_resend_otp_view(request):
    if 'reset_user_id' not in request.session:
        return redirect('forgot_password')
    if request.method != 'POST':
        return redirect('reset_verify_otp')

    resends = request.session.get('reset_resends', 0)
    wait = settings.OTP_RESEND_COOLDOWN_SECONDS - (time.time() - request.session.get('reset_last_sent', 0))
    if resends >= settings.MAX_OTP_RESENDS:
        messages.error(request, 'Too many resend requests. Please start again later.')
        _clear_reset_session(request)
        return redirect('forgot_password')
    if wait > 0:
        messages.error(request, f'Please wait {int(wait) + 1} seconds before asking for a new OTP.')
        return redirect('reset_verify_otp')

    request.session['reset_resends'] = resends + 1
    request.session['reset_last_sent'] = time.time()
    request.session['reset_otp_attempts'] = 0
    user = User.objects.filter(id=request.session['reset_user_id']).first()
    if user:
        otp = generate_otp()
        PasswordResetToken.objects.update_or_create(
            user=user, defaults={'token': otp, 'verified': False}
        )
        send_otp_email(user, otp, purpose='reset')
    messages.success(request, 'If that email is registered, a new OTP has been sent.')
    return redirect('reset_verify_otp')


# ══════════════════════════════════════════
#  DASHBOARD
# ══════════════════════════════════════════
@login_required
def dashboard(request):
    entries = PasswordEntry.objects.filter(user=request.user)
    entry_count = entries.count()
    cat_counts = {}
    for c, _ in PasswordEntry.CATEGORY_CHOICES:
        cat_counts[c] = entries.filter(category=c).count()
    return render(request, 'dashboard.html', {
        'entry_count': entry_count,
        'cat_counts': cat_counts,
    })


# ══════════════════════════════════════════
#  VAULT CRUD
# ══════════════════════════════════════════
@login_required
def add_password(request):
    if request.method == 'POST':
        master = request.POST.get('master', '')
        mp = get_object_or_404(MasterPassword, user=request.user)
        if not verify_master(master, mp.master_hash):
            messages.error(request, 'Invalid master password.')
            return render(request, 'add_password.html', {'form_data': request.POST})

        title = request.POST.get('title', '').strip()
        password_val = request.POST.get('password', '')
        if not title or not password_val:
            messages.error(request, 'Title and password are required.')
            return render(request, 'add_password.html', {'form_data': request.POST})

        PasswordEntry.objects.create(
            user     = request.user,
            title    = title,
            username = request.POST.get('username', '').strip(),
            email    = request.POST.get('email', ''),
            password = encrypt_password(password_val),
            category = _clean_category(request.POST.get('category')),
        )
        messages.success(request, f'✅ "{title}" saved to your vault.')
        return redirect('view')

    return render(request, 'add_password.html')


@login_required
def view_passwords(request):
    category_filter = request.GET.get('cat', 'all')
    all_entries = PasswordEntry.objects.filter(user=request.user).order_by('-created_at')
    entries = all_entries if category_filter == 'all' else all_entries.filter(category=category_filter)

    if request.method == 'POST':
        category_filter = request.POST.get('cat', category_filter)
        master = request.POST.get('master', '')
        mp = get_object_or_404(MasterPassword, user=request.user)
        if not verify_master(master, mp.master_hash):
            messages.error(request, 'Incorrect master password.')
        else:
            entries = all_entries if category_filter == 'all' else all_entries.filter(category=category_filter)
            for e in entries:
                e.decrypted = decrypt_password(bytes(e.password))
            return render(request, 'passwords.html', {
                'entries': entries, 'unlocked': True, 'category_filter': category_filter,
            })

    for e in entries:
        e.decrypted = None
    return render(request, 'passwords.html', {
        'entries': entries, 'unlocked': False, 'category_filter': category_filter,
    })


@login_required
def delete_password(request, entry_id):
    entry = get_object_or_404(PasswordEntry, id=entry_id, user=request.user)
    if request.method == 'POST':
        mp = get_object_or_404(MasterPassword, user=request.user)
        if not verify_master(request.POST.get('master', ''), mp.master_hash):
            messages.error(request, 'Incorrect master password.')
        else:
            title = entry.title
            entry.delete()
            messages.success(request, f'🗑 "{title}" deleted.')
    return redirect('view')


@login_required
def edit_password(request, entry_id):
    entry = get_object_or_404(PasswordEntry, id=entry_id, user=request.user)
    if request.method == 'POST':
        mp = get_object_or_404(MasterPassword, user=request.user)
        if not verify_master(request.POST.get('master', ''), mp.master_hash):
            messages.error(request, 'Incorrect master password.')
            return render(request, 'edit_password.html', {'entry': entry})

        entry.title    = request.POST.get('title', entry.title).strip()
        entry.username = request.POST.get('username', entry.username).strip()
        entry.email    = request.POST.get('email', entry.email)
        entry.category = _clean_category(request.POST.get('category'), entry.category)
        new_pw = request.POST.get('password', '').strip()
        if new_pw:
            entry.password = encrypt_password(new_pw)
        entry.save()
        messages.success(request, f'✅ "{entry.title}" updated.')
        return redirect('view')

    return render(request, 'edit_password.html', {'entry': entry})


# ══════════════════════════════════════════
#  TOOLS
# ══════════════════════════════════════════
@login_required
def check_breach(request):
    if request.method == 'POST':
        password = request.POST.get('password', '')
        if is_pwned_password(password):
            messages.error(request, '⚠️ This password appeared in a known data breach! Change it immediately.')
        else:
            messages.success(request, '✅ This password was NOT found in known breaches. Looks safe!')
    return redirect('dashboard')


@login_required
def security_audit(request):
    entries = PasswordEntry.objects.filter(user=request.user).order_by('-created_at')
    audit_done = False
    weak = []
    duplicates = []
    strong_count = 0

    if request.method == 'POST':
        mp = get_object_or_404(MasterPassword, user=request.user)
        if not verify_master(request.POST.get('master', ''), mp.master_hash):
            messages.error(request, 'Incorrect master password.')
        else:
            audit_done = True
            pw_map = {}
            for e in entries:
                dec = decrypt_password(bytes(e.password))
                e.decrypted = dec
                score, label, color = password_strength(dec)
                e.strength_score = score
                e.strength_label = label
                e.strength_color = color
                if score <= 1:
                    weak.append(e)
                else:
                    strong_count += 1
                pw_map.setdefault(dec, []).append(e)
            for pw, elist in pw_map.items():
                if len(elist) > 1:
                    duplicates.extend(elist)

    return render(request, 'security_audit.html', {
        'entries': entries, 'audit_done': audit_done,
        'weak': weak, 'duplicates': duplicates,
        'strong_count': strong_count, 'total': entries.count(),
    })
