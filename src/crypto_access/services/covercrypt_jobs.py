"""Short HTTP requests around a durable, resumable catalog growth operation."""
from datetime import timedelta
import logging
from threading import Thread
import uuid

from django.db import close_old_connections, transaction
from django.utils import timezone

from ..models import CoverCryptCatalogJob
from .covercrypt_config import build_covercrypt_configuration
from .covercrypt_growth import CoverCryptGrowthError, catalog_status, enabled, update_catalog
from .vault_abe_contract import VaultABEContractError

logger = logging.getLogger(__name__)
STALE_AFTER = timedelta(minutes=12)


def job_status():
    if not enabled():
        return {'enabled': False, 'pending': False, 'running': False}
    job = CoverCryptCatalogJob.objects.filter(pk=1).first()
    if job and job.status == 'running':
        if job.updated_at >= timezone.now() - STALE_AFTER:
            return {'enabled': True, 'pending': True, 'running': True, 'message': job.message}
        return {'enabled': True, 'pending': True, 'running': False,
                'message': 'Attribute synchronization was interrupted. Click Update CoverCrypt attributes to verify and continue.'}
    result = catalog_status()
    result['running'] = False
    if job and job.status == 'failed':
        result.update(pending=True, message=job.message)
    return result


def run_job(run_id, desired):
    close_old_connections()

    def progress(message):
        CoverCryptCatalogJob.objects.filter(pk=1, run_id=run_id).update(message=message, updated_at=timezone.now())

    try:
        result = update_catalog(desired=desired, progress=progress)
        status, message = 'succeeded', result['message']
    except Exception as exc:
        # Keep credentials, native output, and response bodies out of logs/UI.
        logger.error('CoverCrypt catalog update failed (%s).', type(exc).__name__)
        status = 'failed'
        message = str(exc) if isinstance(exc, (CoverCryptGrowthError, VaultABEContractError)) else ('Attribute synchronization failed. Your edits are saved. Check Vault availability, '
                   'growth permissions and additive-only changes, then click Update CoverCrypt attributes to retry.')
    finally:
        close_old_connections()
    CoverCryptCatalogJob.objects.filter(pk=1, run_id=run_id).update(
        status=status, message=message, updated_at=timezone.now())
    close_old_connections()


def start_job():
    if not enabled():
        return {'enabled': False, 'pending': False, 'running': False, 'message': 'Skipped for this scheme.'}
    desired = build_covercrypt_configuration()
    # This row coordinates all web workers. The Vault CAS intent separately
    # survives a worker/container restart during native/plugin operations.
    CoverCryptCatalogJob.objects.get_or_create(pk=1)
    with transaction.atomic():
        job = CoverCryptCatalogJob.objects.select_for_update().get(pk=1)
        if job.status == 'running' and job.updated_at >= timezone.now() - STALE_AFTER:
            return {'enabled': True, 'pending': True, 'running': True, 'message': job.message}
        job.run_id, job.status = uuid.uuid4(), 'running'
        job.message = 'Applying saved attribute definitions and values to CoverCrypt…'
        job.save()
        run_id = job.run_id

        def launch():
            try:
                Thread(target=run_job, args=(run_id, desired), daemon=True).start()
            except RuntimeError:
                CoverCryptCatalogJob.objects.filter(pk=1, run_id=run_id).update(
                    status='failed', message='Attribute synchronization could not start. Click Update CoverCrypt attributes to retry.')
        transaction.on_commit(launch)
    return {'enabled': True, 'pending': True, 'running': True, 'message': job.message}
