from datetime import timedelta
from django.db import transaction
from django.utils import timezone
from rest_framework import status, generics, permissions
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework_simplejwt.tokens import AccessToken
from drf_spectacular.utils import extend_schema, OpenApiResponse

from accounts.models import User, RefreshToken, LoginAttempt
from accounts.serializers import (
    RegisterSerializer, UserSerializer, LoginSerializer, RefreshRequestSerializer,
    TokenPairSerializer,
)
from accounts.utils import generate_raw_refresh_token, hash_token, get_client_ip


class RegisterView(generics.CreateAPIView):
    """Given to you — straightforward create, not the learning focus here."""
    queryset = User.objects.all()
    serializer_class = RegisterSerializer
    permission_classes = [permissions.AllowAny]


class MeView(APIView):
    """Given to you — proves the access token + IsAuthenticated default works."""
    def get(self, request):
        return Response(UserSerializer(request.user).data)


class LoginView(APIView):
    """
    Authenticates a user, rate-limits by email + IP, and issues an
    access/refresh token pair. See module-level docstring history for
    the original design brief.
    """
    permission_classes = [permissions.AllowAny]

    RATE_LIMIT_WINDOW_MINUTES = 15
    RATE_LIMIT_MAX_ATTEMPTS = 5

    @extend_schema(
        request=LoginSerializer,
        responses={
            200: TokenPairSerializer,
            401: OpenApiResponse(description="Invalid email or password."),
            429: OpenApiResponse(description="Too many failed login attempts."),
        },
    )
    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data['email']
        password = serializer.validated_data['password']
        ip_address = get_client_ip(request)

        # --- Rate-limit check happens BEFORE we touch the password ---
        # We check both angles: has this EMAIL had too many recent
        # failures, and has this IP had too many recent failures.
        # Either one tripping is enough to block — an attacker only
        # needs one of the two dimensions to look "normal" to slip
        # through if we only checked one.
        window_start = timezone.now() - timedelta(minutes=self.RATE_LIMIT_WINDOW_MINUTES)

        email_failures = LoginAttempt.objects.filter(
            email=email,
            was_successful=False,
            attempted_at__gte=window_start,
        ).count()

        ip_failures = LoginAttempt.objects.filter(
            ip_address=ip_address,
            was_successful=False,
            attempted_at__gte=window_start,
        ).count()

        if email_failures >= self.RATE_LIMIT_MAX_ATTEMPTS or ip_failures >= self.RATE_LIMIT_MAX_ATTEMPTS:
            return Response(
                {"detail": "Too many failed login attempts. Try again later."},
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        # --- Credential check ---
        # We look the user up first, THEN check_password — but we
        # deliberately return the SAME error message and status code
        # whether the user doesn't exist or the password is wrong.
        # If "user not found" and "wrong password" returned different
        # messages, that's a username-enumeration vulnerability: an
        # attacker could script through emails and learn which ones
        # are registered just from the response difference.
        user = User.objects.filter(email=email).first()
        credentials_valid = user is not None and user.check_password(password) and user.is_active

        # Log the attempt regardless of outcome — this row is what
        # the rate-limit query above counts against next time.
        LoginAttempt.objects.create(
            email=email,
            ip_address=ip_address,
            was_successful=credentials_valid,
        )

        if not credentials_valid:
            return Response(
                {"detail": "Invalid email or password."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        # --- Issue tokens ---
        access_token = str(AccessToken.for_user(user))

        raw_refresh = generate_raw_refresh_token()
        RefreshToken.objects.create(
            user=user,
            token_hash=hash_token(raw_refresh),
            expires_at=timezone.now() + timedelta(days=7),
            # family_id is left to its model default (a fresh uuid4)
            # — this is the START of a new family, since it's a brand
            # new login, not a rotation of an existing token.
        )

        return Response(
            {"access": access_token, "refresh": raw_refresh},
            status=status.HTTP_200_OK,
        )


class RefreshView(APIView):
    """
    Rotates a refresh token on every use, and detects reuse of a
    token that's already been rotated away (the signature of a
    stolen/replayed token).
    """
    permission_classes = [permissions.AllowAny]

    @extend_schema(
        request=RefreshRequestSerializer,
        responses={
            200: TokenPairSerializer,
            401: OpenApiResponse(description="Invalid, expired, or reused refresh token."),
        },
    )
    def post(self, request):
        serializer = RefreshRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        raw_token = serializer.validated_data['refresh_token']
        token_hash = hash_token(raw_token)

        # select_for_update() locks this row for the duration of the
        # transaction. This is the fix for the race-condition question
        # from before: if two requests hit /refresh/ with the same
        # token at nearly the same instant, the DB serializes them —
        # the second request blocks until the first one's transaction
        # commits (by which point the first token is already
        # blacklisted), so the second request correctly hits the
        # "already blacklisted" reuse-detection branch instead of both
        # requests racing to rotate the same token simultaneously.
        with transaction.atomic():
            token_row = RefreshToken.objects.select_for_update().filter(
                token_hash=token_hash
            ).first()

            if token_row is None:
                # Hash doesn't match anything we ever issued. Same
                # principle as login: don't say WHY it's invalid.
                return Response(
                    {"detail": "Invalid refresh token."},
                    status=status.HTTP_401_UNAUTHORIZED,
                )

            if token_row.is_expired():
                return Response(
                    {"detail": "Refresh token expired."},
                    status=status.HTTP_401_UNAUTHORIZED,
                )

            if token_row.is_blacklisted:
                # REUSE DETECTED. This exact token was already
                # rotated away by a previous /refresh/ call — the
                # only way we're seeing it again is if it was copied
                # and is now being replayed by someone who stole it
                # (or, rarely, a client retry bug). Either way, we
                # can no longer trust ANY token descended from this
                # family, so we kill all of them. This forces the
                # legitimate user to log in again, which is the
                # correct tradeoff: a false-positive costs one
                # re-login, a false-negative lets an attacker stay
                # authenticated indefinitely.
                RefreshToken.objects.filter(
                    family_id=token_row.family_id,
                    user=token_row.user,
                ).update(is_blacklisted=True)

                return Response(
                    {"detail": "Token reuse detected. All sessions revoked — please log in again."},
                    status=status.HTTP_401_UNAUTHORIZED,
                )

            # --- Valid, unused, unexpired: rotate ---
            token_row.is_blacklisted = True
            token_row.save(update_fields=['is_blacklisted'])

            new_raw = generate_raw_refresh_token()
            RefreshToken.objects.create(
                user=token_row.user,
                token_hash=hash_token(new_raw),
                family_id=token_row.family_id,  # SAME family — this is what links rotations together
                expires_at=timezone.now() + timedelta(days=7),
            )

            new_access = str(AccessToken.for_user(token_row.user))

        return Response(
            {"access": new_access, "refresh": new_raw},
            status=status.HTTP_200_OK,
        )


class LogoutView(APIView):
    """
    Requires the access token (IsAuthenticated, the default) as well
    as the refresh token in the body. Reasoning on the tradeoff below.
    """

    @extend_schema(
        request=RefreshRequestSerializer,
        responses={204: OpenApiResponse(description="Logged out (idempotent).")},
    )
    def post(self, request):
        serializer = RefreshRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        token_hash = hash_token(serializer.validated_data['refresh_token'])

        token_row = RefreshToken.objects.filter(
            token_hash=token_hash,
            user=request.user,  # scoped to the authenticated user —
            # prevents user A, using their own valid access token,
            # from blacklisting user B's refresh token just by
            # guessing/obtaining the raw string. Requiring BOTH the
            # access token (proves who you are) AND the refresh token
            # (proves which session) is the tradeoff: it's slightly
            # more than "just send the refresh token," but it closes
            # off a cross-user logout griefing vector.
        ).first()

        if token_row is None:
            # Already gone, or never existed, or belongs to someone
            # else — either way there's nothing to reveal. Logout is
            # idempotent: calling it twice isn't an error.
            return Response(status=status.HTTP_204_NO_CONTENT)

        token_row.is_blacklisted = True
        token_row.save(update_fields=['is_blacklisted'])

        return Response(status=status.HTTP_204_NO_CONTENT)
