import uuid
from django.db import models
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin
from django.utils import timezone


class UserManager(BaseUserManager):
    """
    Custom manager because we're using email as the login identifier
    instead of Django's default `username`. Django's AbstractBaseUser
    doesn't ship with a manager that knows how to create users this way,
    so we have to tell it explicitly.
    """

    def create_user(self, email, password=None, **extra_fields):
        if not email:
            raise ValueError("Users must have an email address")
        email = self.normalize_email(email)
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, password=None, **extra_fields):
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        return self.create_user(email, password, **extra_fields)


class User(AbstractBaseUser, PermissionsMixin):
    """
    AbstractBaseUser gives us password hashing + last_login, but NOT
    username/email fields or permission flags — that's why we mix in
    PermissionsMixin (is_staff, is_superuser, groups, permissions).
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField(unique=True)
    full_name = models.CharField(max_length=255, blank=True)
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    date_joined = models.DateTimeField(default=timezone.now)

    objects = UserManager()

    USERNAME_FIELD = "email"   
    REQUIRED_FIELDS = []    

    def __str__(self):
        return self.email


class RefreshToken(models.Model):
    """
    We store refresh tokens ourselves (rather than trusting a stateless
    JWT alone) because a stateless token can't be revoked before it
    naturally expires. Storing it lets us blacklist on logout, rotate
    on refresh, and detect reuse — none of which is possible if the
    server has no memory of tokens it issued.

    `family_id` is the key piece for reuse detection: every time a
    token is refreshed, the NEW token keeps the SAME family_id as the
    one it replaced. If a blacklisted token from a family is ever
    presented again, we know the whole family is compromised and can
    kill every token in it.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="refresh_tokens")
    token_hash = models.CharField(max_length=255, unique=True, db_index=True)
    family_id = models.UUIDField(default=uuid.uuid4)
    is_blacklisted = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()

    class Meta:
        indexes = [
            models.Index(fields=["family_id"]),
            models.Index(fields=["user", "is_blacklisted"]),
        ]

    def is_expired(self):
        return timezone.now() >= self.expires_at


class LoginAttempt(models.Model):
    """
    Raw log of every login attempt, success or fail, keyed by both
    email AND ip_address. Two keys because rate-limiting on email
    alone lets an attacker rotate IPs, and rate-limiting on IP alone
    lets an attacker rotate emails — you want to be able to query
    either angle when you build the throttle logic.
    """
    email = models.EmailField(db_index=True)
    ip_address = models.GenericIPAddressField(db_index=True)
    was_successful = models.BooleanField(default=False)
    attempted_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["email", "attempted_at"]),
            models.Index(fields=["ip_address", "attempted_at"]),
        ]
