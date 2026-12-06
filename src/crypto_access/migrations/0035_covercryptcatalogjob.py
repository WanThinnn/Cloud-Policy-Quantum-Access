import uuid
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('crypto_access', '0034_one_active_signing_key')]
    operations = [migrations.CreateModel(
        name='CoverCryptCatalogJob',
        fields=[
            ('id', models.PositiveSmallIntegerField(default=1, editable=False, primary_key=True, serialize=False)),
            ('run_id', models.UUIDField(default=uuid.uuid4, editable=False)),
            ('status', models.CharField(default='idle', max_length=16)),
            ('message', models.CharField(blank=True, max_length=300)),
            ('updated_at', models.DateTimeField(auto_now=True)),
        ],
        options={'db_table': 'crypto_covercrypt_catalog_job'},
    )]
