from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from accounts.models import User, RefreshToken, LoginAttempt


class UserAdmin(BaseUserAdmin):
    
    ordering = ['email']
    list_display = ['email', 'full_name', 'is_staff', 'is_active']
    fieldsets = (
        (None, {'fields': ('email', 'password')}),
        ('Personal info', {'fields': ('full_name',)}),
        ('Permissions', {'fields': ('is_active', 'is_staff', 'is_superuser', 'groups', 'user_permissions')}),
    )
    add_fieldsets = (
        (None, {'classes': ('wide',), 'fields': ('email', 'password1', 'password2')}),
    )
    search_fields = ['email', 'full_name']


admin.site.register(User, UserAdmin)
admin.site.register(RefreshToken)
admin.site.register(LoginAttempt)
