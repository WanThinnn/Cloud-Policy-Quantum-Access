"""Catalog growth and historical routing with synthetic authorities only."""
import copy
import hashlib
import json
import requests
from unittest.mock import Mock, patch

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APIRequestFactory, force_authenticate

from crypto_access.services import cpabe_service as crypto
from crypto_access.services import covercrypt_growth as growth
from crypto_access.services import covercrypt_jobs as jobs
from crypto_access.services.covercrypt_config import AUTHORITY_HISTORY_KEY, make_configuration
from crypto_access.services.vault_abe_contract import parse_public_authority
from crypto_access.views.covercrypt import covercrypt_catalog_sync
from crypto_access.models import CoverCryptCatalogJob
from security_tests.vault_contract_fixtures import authority_data


def configuration(values=('it',), extra=False):
    dimensions = [{'name': 'department', 'attributes': list(values), 'hierarchical': False}]
    if extra:
        dimensions.append({'name': 'role', 'attributes': ['analyst'], 'hierarchical': False})
    return make_configuration(dimensions, {item['name']: 1 for item in dimensions})


@override_settings(CPABE_SCHEME='covercrypt', USE_VAULT_ABE_PLUGIN=True)
class GrowthTests(SimpleTestCase):
    def setUp(self):
        self.before = configuration()
        self.desired = configuration(('it', 'finance'), extra=True)
        self.actual = authority_data(config_json=self.before.config_json, signed=True)
        self.service = object.__new__(crypto.CPABEService)
        self.service.use_vault_plugin, self.service._vault_verify = True, True
        authority = parse_public_authority(self.actual, 'covercrypt', self.before)
        self.state = self.service._covercrypt_record(crypto.CoverCryptVaultRoute('abe_covercrypt', self.before, authority))
        self.vault = Mock(get_addr='https://vault.test', get_token='fixture')
        self.vault.get_secrets.side_effect = lambda keys: copy.deepcopy({key: self.state[key] for key in keys if key in self.state})

        def compare(expected, values):
            if any(self.state.get(key) != value for key, value in expected.items()):
                return False
            self.state.update(copy.deepcopy(values))
            return True
        self.vault.compare_and_put_secrets.side_effect = compare
        self.put_calls = []
        self.fail_publication = False

        def get(url, **kwargs):
            response = Mock(status_code=200)
            if url.endswith('/authority'):
                response.json.return_value = {'data': self.actual}
            else:
                operation = url.rsplit('/', 1)[-1]
                fields = ['dimension_json'] if operation == 'add_dimension' else ['dimension', 'attribute']
                properties = {name: {'type': 'string'} for name in fields}
                if operation == 'add_attributes':
                    properties = {'dimension': {'type': 'string'}, 'attributes': {'type': 'array', 'items': {'type': 'string'}}}
                response.json.return_value = {'openapi': {'paths': {f'/{operation}': {'post': {'requestBody': {
                    'content': {'application/json': {'schema': {'properties': properties}}}
                }}}}}}
            return response

        def put(url, **kwargs):
            assert self.state[growth.GROWTH_KEY] is not None, 'intent must precede growth'
            self.put_calls.append(url.rsplit('/', 1)[-1])
            self.assertNotIn('/setup', url)
            config = json.loads(self.actual['config_json'])
            payload = kwargs['json']
            if url.endswith('/add_attribute'):
                next(item for item in config['dimensions'] if item['name'] == payload['dimension'])['attributes'].append(payload['attribute'])
            elif url.endswith('/add_attributes'):
                next(item for item in config['dimensions'] if item['name'] == payload['dimension'])['attributes'].extend(payload['attributes'])
            else:
                config['dimensions'].append(json.loads(payload['dimension_json']))
            self.actual['config_json'] = json.dumps(config)
            self.actual['revision'] += 1
            digest = hashlib.sha256(str(self.actual['revision']).encode()).hexdigest()
            self.actual.update(public_key_fingerprint=digest, public_key='vault-authority-sha256:' + digest)
            if self.fail_publication:
                self.vault.compare_and_put_secrets.return_value = False
                self.vault.compare_and_put_secrets.side_effect = lambda expected, values: False
            response = Mock(status_code=200)
            response.json.return_value = {'data': copy.deepcopy(self.actual)}
            return response

        for target, replacement in (
            ('crypto_access.services.cpabe_service.vault_service', self.vault),
            ('crypto_access.services.covercrypt_growth.vault_service', self.vault),
            ('crypto_access.services.covercrypt_growth.cpabe_service', self.service),
        ):
            context = patch(target, replacement)
            context.start()
            self.addCleanup(context.stop)
        self.get = patch.object(crypto.requests, 'get', side_effect=get).start()
        self.put = patch.object(crypto.requests, 'put', side_effect=put).start()
        self.addCleanup(patch.stopall)
        self.compare = compare

    def test_adds_values_and_dimensions_once_and_retains_historical_reads(self):
        original = parse_public_authority(self.actual, 'covercrypt', self.before)
        result = growth.update_catalog(desired=self.desired)
        self.assertFalse(result['pending'])
        self.assertEqual(self.put_calls, ['add_attribute', 'add_dimension'])
        route = growth.resolve_grown_route(self.service, self.state, f'{original.fingerprint}:1', {})
        self.assertEqual(route.configuration, self.before)
        self.assertEqual(route.authority.revision, 3)
        self.assertEqual(self.service.expand_hierarchical_attributes({'department': 'it'}, 'covercrypt', configuration=route.configuration), ['department::it'])
        with self.assertRaises(crypto.CPABEAccessDenied):
            self.service.expand_hierarchical_attributes({'department': 'finance'}, 'covercrypt', configuration=route.configuration)
        growth.update_catalog(desired=self.desired)
        self.assertEqual(len(self.put_calls), 2)

    def test_recovery_after_growth_commits_but_kv_publication_fails(self):
        self.fail_publication = True
        with self.assertRaises(crypto.CPABEError):
            growth.update_catalog(desired=configuration(('it', 'finance')))
        self.assertEqual(self.actual['revision'], 2)
        self.assertIsNotNone(self.state[growth.GROWTH_KEY])
        self.fail_publication = False
        self.vault.compare_and_put_secrets.side_effect = self.compare
        growth.update_catalog(desired=configuration(('it', 'finance')))
        self.assertEqual(self.put_calls, ['add_attribute'])
        self.assertIsNone(self.state[growth.GROWTH_KEY])

    def test_removed_value_rejected_before_any_write(self):
        with self.assertRaises(ValueError):
            growth.update_catalog(desired=configuration(('finance',)))
        self.put.assert_not_called()
        self.vault.compare_and_put_secrets.assert_not_called()

    def test_batch_values_commit_one_revision_and_reuse_verified_response(self):
        growth.update_catalog(desired=configuration(('it', 'finance', 'sales')))
        self.assertEqual(self.put_calls, ['add_attributes'])
        self.assertEqual(self.actual['revision'], 2)
        self.assertEqual(sum(call.args[0].endswith('/authority') for call in self.get.call_args_list), 2)
        self.assertEqual(sum(call.args[0].endswith('/add_attributes') for call in self.get.call_args_list), 1)

    def test_batch_unavailable_uses_existing_single_value_contract(self):
        original_get = self.get.side_effect
        self.get.side_effect = lambda url, **kwargs: Mock(status_code=404) if url.endswith('/add_attributes') else original_get(url, **kwargs)
        growth.update_catalog(desired=configuration(('it', 'finance', 'sales')))
        self.assertEqual(self.put_calls, ['add_attribute', 'add_attribute'])
        self.assertEqual(self.actual['revision'], 3)

    def test_lost_batch_response_reads_back_without_duplicate_growth(self):
        original_put = self.put.side_effect
        def lost_response(url, **kwargs):
            original_put(url, **kwargs)
            raise requests.Timeout('synthetic lost response')
        self.put.side_effect = lost_response
        growth.update_catalog(desired=configuration(('it', 'finance', 'sales')))
        self.assertEqual(self.put_calls, ['add_attributes'])
        self.assertIsNone(self.state[growth.GROWTH_KEY])

    def test_changed_signer_in_success_response_is_rejected(self):
        original_put = self.put.side_effect
        def changed_signer(url, **kwargs):
            response = original_put(url, **kwargs)
            response.json.return_value['data']['pqc_public_key'] = 'dGFtcGVyZWQ='
            return response
        self.put.side_effect = changed_signer
        with self.assertRaises(crypto.CPABEError):
            growth.update_catalog(desired=configuration(('it', 'finance')))
        self.assertIsNotNone(self.state[growth.GROWTH_KEY])

    def test_batch_journal_recovers_after_metadata_cas_failure(self):
        self.fail_publication = True
        desired = configuration(('it', 'finance', 'sales'))
        with self.assertRaises(crypto.CPABEError):
            growth.update_catalog(desired=desired)
        self.vault.compare_and_put_secrets.side_effect = self.compare
        self.fail_publication = False
        growth.update_catalog(desired=desired)
        self.assertEqual(self.put_calls, ['add_attributes'])
        self.assertIsNone(self.state[growth.GROWTH_KEY])

    def test_unknown_historical_identity_is_denied(self):
        with self.assertRaises(crypto.CPABEError):
            growth.resolve_grown_route(self.service, self.state, '0' * 64 + ':1', {})

    def test_obsolete_plugin_rejected_before_journaling(self):
        original_get = self.get.side_effect
        self.get.side_effect = lambda url, **kwargs: Mock(status_code=404) if url.endswith('/add_attribute') else original_get(url, **kwargs)
        with self.assertRaisesMessage(growth.CoverCryptGrowthError, 'does not support add_attribute'):
            growth.update_catalog(desired=self.desired)
        self.put.assert_not_called()
        self.vault.compare_and_put_secrets.assert_not_called()

    @override_settings(CPABE_SCHEME='ac17')
    def test_other_scheme_never_touches_vault(self):
        self.assertFalse(growth.update_catalog()['enabled'])
        self.assertFalse(growth.catalog_status()['enabled'])
        self.vault.get_secrets.assert_not_called()
        self.get.assert_not_called()
        self.put.assert_not_called()


@override_settings(CPABE_SCHEME='covercrypt', USE_VAULT_ABE_PLUGIN=True)
class JobTests(TestCase):
    def test_click_queues_background_work_without_running_crypto_in_request(self):
        with patch.object(jobs, 'build_covercrypt_configuration', return_value=configuration()), \
                patch.object(jobs, 'Thread') as thread, self.captureOnCommitCallbacks(execute=True):
            result = jobs.start_job()
            self.assertTrue(result['running'])
        thread.return_value.start.assert_called_once()
        with patch.object(jobs, 'build_covercrypt_configuration', return_value=configuration()), patch.object(jobs, 'Thread') as second:
            self.assertTrue(jobs.start_job()['running'])
            second.assert_not_called()

    def test_running_status_does_not_read_large_vault_authority(self):
        CoverCryptCatalogJob.objects.create(pk=1, status='running', message='Adding value finance…')
        with patch.object(jobs, 'catalog_status') as status:
            self.assertTrue(jobs.job_status()['running'])
            status.assert_not_called()

    def test_sync_endpoint_denies_ordinary_user_and_requires_csrf(self):
        user = User.objects.create_user('ordinary')
        factory = APIRequestFactory(enforce_csrf_checks=True)
        request = factory.get('/sync/')
        force_authenticate(request, user=user)
        with patch('crypto_access.views.covercrypt.start_job') as start:
            self.assertEqual(covercrypt_catalog_sync(request).status_code, 403)
            start.assert_not_called()
        admin = User.objects.create_superuser('admin', password='fixture')
        request = factory.post('/sync/', {}, format='json')
        force_authenticate(request, user=admin)
        self.assertEqual(covercrypt_catalog_sync(request).status_code, 403)
