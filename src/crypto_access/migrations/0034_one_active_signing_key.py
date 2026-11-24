from django.db import migrations, models


def retain_original_active_key(apps, schema_editor):
    Key = apps.get_model('crypto_access', 'UserPublicKey')
    users = Key.objects.using(schema_editor.connection.alias).filter(status='active').order_by().values_list('user_id', flat=True).distinct()
    for user_id in users.iterator():
        keys = Key.objects.using(schema_editor.connection.alias).filter(user_id=user_id, status='active')
        original = keys.order_by('created_at', 'pk').values_list('pk', flat=True).first()
        keys.exclude(pk=original).update(status='retired')


class Migration(migrations.Migration):
    dependencies = [('crypto_access', '0033_native_signing')]
    operations = [
        migrations.AlterField(
            model_name='userpublickey', name='status',
            field=models.CharField(max_length=20, default='active', choices=[
                ('active', 'Active'), ('revoked', 'Revoked'), ('expired', 'Expired'),
                ('retired', 'Retired (verification only)'),
            ]),
        ),
        migrations.RunPython(retain_original_active_key, migrations.RunPython.noop),
        migrations.AddConstraint(
            model_name='userpublickey',
            constraint=models.UniqueConstraint(fields=('user',), condition=models.Q(status='active'),
                                               name='one_active_signing_key_per_user'),
        ),
    ]
