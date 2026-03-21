from django.urls import path
from . import views

urlpatterns = [
    path('',                          views.login_view,             name='login'),
    path('register/',                 views.register_view,          name='register'),
    path('dashboard/',                views.dashboard,              name='dashboard'),
    path('add/',                      views.add_password,           name='add'),
    path('view/',                     views.view_passwords,         name='view'),
    path('edit/<int:entry_id>/',      views.edit_password,          name='edit'),
    path('delete/<int:entry_id>/',    views.delete_password,        name='delete'),
    path('logout/',                   views.logout_view,            name='logout'),
    path('check-breach/',             views.check_breach,           name='check_breach'),
    path('security-audit/',           views.security_audit,         name='security_audit'),
    # Forgot password flow
    path('forgot-password/',          views.forgot_password_view,   name='forgot_password'),
    path('forgot-password/verify/',   views.reset_verify_otp_view,  name='reset_verify_otp'),
    path('forgot-password/resend/',   views.reset_resend_otp_view,  name='reset_resend_otp'),
    path('forgot-password/reset/',    views.reset_new_password_view,name='reset_new_password'),
]
