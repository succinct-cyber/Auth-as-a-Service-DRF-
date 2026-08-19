from rest_framework import serializers
from accounts.models import User


class RegisterSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, min_length=8)

    class Meta:
        model = User
        fields = ['id', 'email', 'full_name', 'password']
        read_only_fields = ['id']

    def create(self, validated_data):
        # Note: uses create_user (our custom manager method), NOT
        # User.objects.create() — that's what actually hashes the
        # password via set_password() instead of storing it plaintext.
        return User.objects.create_user(**validated_data)


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['id', 'email', 'full_name', 'date_joined']


class LoginSerializer(serializers.Serializer):
    """
    Deliberately a plain Serializer, not ModelSerializer — login
    doesn't map to creating/updating a User instance, it's just
    validating two input fields before your view logic takes over.
    """
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True)


class RefreshRequestSerializer(serializers.Serializer):
    refresh_token = serializers.CharField()


class TokenPairSerializer(serializers.Serializer):
    """
    Output-only — describes the shape of a successful login/refresh
    response for Swagger. Not tied to a model; both LoginView and
    RefreshView build this dict manually rather than instantiating
    this serializer, so it exists purely for documentation.
    """
    access = serializers.CharField()
    refresh = serializers.CharField()
