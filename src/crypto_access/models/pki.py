"""
Public Key Infrastructure (PKI) Models
Stores ML-DSA-87 Public Keys and Encrypted Secret Keys for Users.
"""
from django.db import models
import uuid
from django.contrib.auth.models import User
from .base import BaseModel


class UserPublicKey(BaseModel):
    """
    Stores the user's ML-DSA-87 Public Key for Dual-Layer Signatures.
    Also stores the encrypted Secret Key for cross-device syncing.
    """
    STATUS_CHOICES = [
        ('active', 'Active'),
        ('revoked', 'Revoked'),
        ('expired', 'Expired'),
        ('retired', 'Retired (verification only)'),
    ]

    user = models.ForeignKey(
        User, 
        on_delete=models.CASCADE, 
        related_name='pqc_keys',
        help_text="The user who owns this keypair"
    )
    
    # ML-DSA-87 public keys are large (~2.5KB)
    pqc_public_key = models.TextField(
        help_text="Base64 encoded ML-DSA-87 Public Key"
    )
    
    # Encrypted Secret Keys (~4.8KB when decrypted, slightly larger when encrypted + base64)
    encrypted_pqc_sk_primary = models.TextField(
        blank=True,
        null=True,
        help_text="Base64 encoded string: [IV (12 bytes)] + [Ciphertext of Secret Key encrypted with WebAuthn PRF]"
    )
    
    encrypted_pqc_sk_recovery = models.TextField(
        blank=True,
        null=True,
        help_text="Base64 encoded string: [IV (12 bytes)] + [Ciphertext of Secret Key encrypted with Argon2 Mnemonic Fallback]"
    )
    
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default='active'
    )
    
    credential_id = models.CharField(
        max_length=512,
        blank=True,
        null=True,
        help_text="WebAuthn Credential ID (Base64) for cross-browser PRF discovery on the same device"
    )
    
    device_name = models.CharField(
        max_length=255,
        blank=True,
        help_text="Optional device/browser name where this key was generated"
    )
    
    ca_signature = models.TextField(
        blank=True,
        null=True,
        help_text="Base64 encoded ML-DSA-87 signature from the RootCA over the JSON representation of this key"
    )
    native_device_id = models.UUIDField(null=True, blank=True, unique=True, editable=False)

    class Meta:
        db_table = 'crypto_user_pki_keys'
        verbose_name = 'User PQC Public Key'
        verbose_name_plural = 'User PQC Public Keys'
        ordering = ['-created_at']
        constraints = [
            models.UniqueConstraint(fields=['user'], condition=models.Q(status='active'),
                                    name='one_active_signing_key_per_user'),
        ]

    def __str__(self):
        return f"{self.user.username} - {self.status} ({self.created_at.strftime('%Y-%m-%d')})"
    
    def revoke(self):
        self.status = 'revoked'
        self.save(update_fields=['status', 'updated_at'])


class NativeSigningRequest(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    key = models.ForeignKey(UserPublicKey, on_delete=models.CASCADE, null=True, blank=True)
    payload = models.TextField()
    expires_at = models.DateTimeField(db_index=True)
    consumed_at = models.DateTimeField(null=True, blank=True)
