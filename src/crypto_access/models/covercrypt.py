"""Non-secret progress for an explicitly requested CoverCrypt catalog update."""
import uuid
from django.db import models


class CoverCryptCatalogJob(models.Model):
    id = models.PositiveSmallIntegerField(primary_key=True, default=1, editable=False)
    run_id = models.UUIDField(default=uuid.uuid4, editable=False)
    status = models.CharField(max_length=16, default='idle')
    message = models.CharField(max_length=300, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = 'crypto_covercrypt_catalog_job'
