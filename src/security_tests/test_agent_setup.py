import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from django.contrib.auth import get_user_model
from django.http import Http404
from django.test import RequestFactory, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from rest_framework.test import APIClient, APIRequestFactory, force_authenticate

from crypto_access.models import NativeSigningRequest, UserPublicKey
from crypto_access.views.auth import crypto_agent_download
from crypto_access.views.pki import UserPublicKeyViewSet
from crypto_access.services import agent_packages, native_signing


class SigningKeyMigrationTests(TransactionTestCase):
    def test_duplicate_migration_keeps_original_and_retains_all_public_records(self):
        import importlib
        from django.apps import apps
        from django.db import connection, IntegrityError, transaction
        key_constraint = next(item for item in UserPublicKey._meta.constraints
                              if item.name == 'one_active_signing_key_per_user')
        owner = get_user_model().objects.create_user(username='migration-fixture')
        with connection.schema_editor() as editor:
            editor.remove_constraint(UserPublicKey, key_constraint)
        try:
            original = UserPublicKey.objects.create(user=owner, pqc_public_key='original-public', ca_signature='original-cert')
            duplicate = UserPublicKey.objects.create(user=owner, pqc_public_key='duplicate-public', native_device_id=uuid4())
            migration = importlib.import_module('crypto_access.migrations.0034_one_active_signing_key')
            migration.retain_original_active_key(apps, SimpleNamespace(connection=connection))
            original.refresh_from_db()
            duplicate.refresh_from_db()
            self.assertEqual(original.status, 'active')
            self.assertEqual(duplicate.status, 'retired')
            self.assertEqual(original.ca_signature, 'original-cert')
            self.assertEqual(duplicate.pqc_public_key, 'duplicate-public')
            self.assertEqual(owner.pqc_keys.count(), 2)
        finally:
            with connection.schema_editor() as editor:
                editor.add_constraint(UserPublicKey, key_constraint)
        with self.assertRaises(IntegrityError), transaction.atomic():
            UserPublicKey.objects.create(user=owner, pqc_public_key='third-public')


class CryptoAgentDownloadTests(SimpleTestCase):
    @override_settings(CRYPTO_AGENT_MIN_VERSION='0.4.0')
    def test_local_catalog_does_not_offer_an_incompatible_agent(self):
        with TemporaryDirectory() as directory, override_settings(CRYPTO_AGENT_PACKAGE_DIR=directory):
            root = Path(directory)
            for version, expected in [('0.3.1', False), ('0.4.0', True), ('0.10.0', True)]:
                name = f'cpqa-crypto-agent-windows-x86_64-{version}.zip'
                (root / name).write_bytes(b'installer')
                (root / 'manifest.json').write_text(json.dumps({'revision': 1, 'packages': [{
                    'target': 'windows-x86_64', 'version': version, 'filename': name, 'sha256': 'a' * 64,
                }]}), encoding='utf-8')
                with self.subTest(version=version):
                    self.assertEqual(bool(agent_packages.package_catalog()), expected)

    @override_settings(NATIVE_SIGNING_ENABLED=True, CRYPTO_AGENT_PACKAGE_DIR='/unused-agent-test-path',
                       CRYPTO_AGENT_ORIGIN='https://tenant.example', CRYPTO_AGENT_GITHUB_REPOSITORY='org/repo',
                       CRYPTO_AGENT_RELEASE_TAG='crypto-agent-v0.4.0', CRYPTO_AGENT_MIN_VERSION='0.4.0')
    def test_prebuilt_github_package_uses_deployment_origin_and_verified_download(self):
        name = 'cpqa-crypto-agent-linux-x86_64-0.4.0.zip'
        data = b'prebuilt installer fixture'
        package = {'target': 'linux-x86_64', 'version': '0.4.0', 'filename': name,
                   'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data),
                   'url': 'https://github.com/org/repo/releases/download/crypto-agent-v0.4.0/' + name,
                   'universal': True, 'setup_script': 'setup.sh', 'chromium_extension_id': 'a' * 32}
        from django.core.cache import cache
        cache.clear()
        try:
            with patch('crypto_access.services.agent_releases.read_manifest', return_value={'linux-x86_64': package}):
                catalog = agent_packages.package_catalog()
                self.assertEqual(catalog['linux-x86_64']['install_command'],
                                 'bash ./setup.sh --origin https://tenant.example')
                request = RequestFactory().get('/auth/keys/crypto-agent/linux-x86_64/')
                request.user = SimpleNamespace(is_authenticated=True)
                from io import BytesIO
                with patch('crypto_access.services.agent_releases.open_package', return_value=BytesIO(data)):
                    response = crypto_agent_download(request, 'linux-x86_64')
                    try:
                        self.assertEqual(b''.join(response.streaming_content), data)
                    finally:
                        response.close()
        finally:
            cache.clear()

    def test_site_installation_commands_reject_shell_input(self):
        self.assertEqual(agent_packages.installation_command('windows-x86_64', 'https://company.example'),
                         r'powershell -NoProfile -File .\setup.ps1 -Origin https://company.example')
        for origin in ['http://company.example', 'https://company.example;echo', 'https://company.example/$(id)',
                       'https://company.example:443', 'https://company.example:65536']:
            self.assertEqual(agent_packages.installation_command('linux-x86_64', origin), '')

    @override_settings(NATIVE_SIGNING_ENABLED=True, CRYPTO_AGENT_CHROME_EXTENSION_ID='',
                       CRYPTO_AGENT_EDGE_EXTENSION_ID='', CRYPTO_AGENT_MIN_VERSION='0.2.0')
    def test_safari_is_enabled_by_the_published_macos_package(self):
        user = SimpleNamespace(is_authenticated=True, pk=1)
        with TemporaryDirectory() as directory, override_settings(CRYPTO_AGENT_PACKAGE_DIR=directory):
            root = Path(directory)
            version = '0.3.1'
            for target, bundled, enabled in [('windows-x86_64', True, False), ('macos-arm64', 'true', False),
                                              ('macos-arm64', True, True)]:
                with self.subTest(target=target, bundled=bundled):
                    name = f'cpqa-crypto-agent-{target}-{version}.zip'
                    (root / name).write_bytes(b'installer')
                    manifest = {'revision': 1, 'packages': [{
                        'target': target, 'version': version, 'filename': name, 'sha256': 'a' * 64,
                        'safari_bundled': bundled,
                    }]}
                    (root / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
                    self.assertEqual(agent_packages.public_config(user)['safariBundled'], enabled)

    def test_only_authenticated_users_can_download_a_valid_published_installer(self):
        factory = RequestFactory()
        with TemporaryDirectory() as directory, override_settings(
            CRYPTO_AGENT_PACKAGE_DIR=directory, NATIVE_SIGNING_ENABLED=True,
            CRYPTO_AGENT_ORIGIN='https://cpqa.example',
            CRYPTO_AGENT_CHROME_EXTENSION_ID='', CRYPTO_AGENT_MIN_VERSION='0.1.0',
        ):
            package_dir = Path(directory)
            name = 'cpqa-crypto-agent-windows-x86_64-0.1.0.zip'
            package = package_dir / name
            package.write_bytes(b'approved installer')
            manifest = {
                'revision': 1,
                'packages': [{
                    'target': 'windows-x86_64', 'version': '0.1.0', 'filename': name,
                    'setup_script': 'setup.ps1',
                    'origin': 'https://cpqa.example', 'chromium_extension_id': 'a' * 32,
                    'sha256': hashlib.sha256(package.read_bytes()).hexdigest(),
                }],
            }
            (package_dir / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
            self.assertEqual(agent_packages.package_catalog()['windows-x86_64']['install_command'],
                             r'powershell -NoProfile -File .\setup.ps1')
            request = factory.get('/auth/keys/crypto-agent/windows-x86_64/')
            request.user = SimpleNamespace(is_authenticated=False)
            self.assertEqual(crypto_agent_download(request, 'windows-x86_64').status_code, 302)
            request.user = SimpleNamespace(is_authenticated=True)
            response = crypto_agent_download(request, 'windows-x86_64')
            try:
                self.assertIn(name, response['Content-Disposition'])
                self.assertEqual(response['Cache-Control'], 'private, no-store')
                self.assertEqual(b''.join(response.streaming_content), b'approved installer')
            finally:
                response.close()
            with self.assertRaises(Http404):
                crypto_agent_download(request, '../windows-x86_64')
            request.user.pk = 1
            self.assertEqual(agent_packages.public_config(request.user)['chromeExtensionId'], 'a' * 32)
            with override_settings(CRYPTO_AGENT_ORIGIN='https://another.example'):
                self.assertEqual(agent_packages.package_catalog(), {})
            package.write_bytes(b'tampered installer')
            with self.assertRaises(Http404):
                crypto_agent_download(request, 'windows-x86_64')


@override_settings(NATIVE_SIGNING_ENABLED=True, CRYPTO_AGENT_ORIGIN='https://testserver')
class CryptoAgentEnrollmentTests(TestCase):
    def post(self, user, action, data=None):
        request = APIRequestFactory().post(f'/api/pki/keys/{action}/', data or {}, format='json')
        force_authenticate(request, user)
        return UserPublicKeyViewSet.as_view({'post': action})(request)

    def test_existing_agent_key_is_the_active_key_and_blocks_a_second_key(self):
        user = get_user_model().objects.create_user(username='single-key')
        key = UserPublicKey.objects.create(user=user, pqc_public_key='original', native_device_id=uuid4())
        request = APIRequestFactory().get('/api/pki/keys/active_key/')
        force_authenticate(request, user)
        result = UserPublicKeyViewSet.as_view({'get': 'active_key'})(request)
        self.assertEqual(result.data['id'], key.pk)
        self.assertEqual(str(result.data['native_device_id']), str(key.native_device_id))
        self.assertEqual(self.post(user, 'prepare_enrollment').status_code, 400)
        request = APIRequestFactory().post('/api/pki/keys/', {'pqc_public_key': 'second'}, format='json')
        force_authenticate(request, user)
        with patch('crypto_access.services.pki_service.PKIService.sign_payload') as ca:
            self.assertEqual(UserPublicKeyViewSet.as_view({'post': 'create'})(request).status_code, 400)
            ca.assert_not_called()
        self.assertEqual(user.pqc_keys.count(), 1)

    def test_transfer_keeps_the_key_certificate_recovery_and_historical_identity(self):
        user = get_user_model().objects.create_user(username='transfer-owner')
        key = UserPublicKey.objects.create(user=user, pqc_public_key='original-public', ca_signature='original-cert',
                                           encrypted_pqc_sk_primary='wrapped-primary', credential_id='credential',
                                           encrypted_pqc_sk_recovery='wrapped-recovery')
        prepared = self.post(user, 'prepare_transfer')
        self.assertEqual(prepared.status_code, 201)
        proof = {'request_id': str(prepared.data['request_id']), 'public_key': key.pqc_public_key, 'signature': 'proof'}
        with patch('crypto_access.services.native_signing.verify_signature') as verify:
            invalid = self.post(user, 'complete_transfer', {**proof, 'public_key': 'different-key'})
            self.assertEqual(invalid.status_code, 409)
            verify.assert_not_called()
            result = self.post(user, 'complete_transfer', proof)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.data['id'], key.pk)
            self.assertEqual(self.post(user, 'complete_transfer', proof).status_code, 409)
        key.refresh_from_db()
        self.assertIsNotNone(key.native_device_id)
        self.assertEqual(key.ca_signature, 'original-cert')
        self.assertEqual(key.encrypted_pqc_sk_primary, 'wrapped-primary')
        self.assertEqual(key.encrypted_pqc_sk_recovery, 'wrapped-recovery')
        self.assertEqual(key.credential_id, 'credential')
        self.assertEqual(user.pqc_keys.count(), 1)

    def test_new_agent_key_retires_old_key_only_after_proof_and_preserves_history(self):
        from rest_framework.exceptions import ValidationError
        user = get_user_model().objects.create_user(username='rotate-owner')
        old = UserPublicKey.objects.create(user=user, pqc_public_key='old-public', ca_signature='old-cert')
        prepared = self.post(user, 'prepare_enrollment', {'replace_existing': True})
        proof = {'request_id': str(prepared.data['request_id']), 'public_key': 'new-public', 'signature': 'proof'}
        old.refresh_from_db()
        self.assertEqual(old.status, 'active')
        with patch('crypto_access.services.native_signing.verify_signature', side_effect=ValidationError('bad proof')):
            self.assertEqual(self.post(user, 'complete_enrollment', proof).status_code, 400)
        old.refresh_from_db()
        self.assertEqual(old.status, 'active')
        with patch('crypto_access.services.native_signing.verify_signature'), patch(
            'crypto_access.services.pki_service.PKIService.sign_payload', return_value='new-cert',
        ):
            result = self.post(user, 'complete_enrollment', proof)
            self.assertEqual(result.status_code, 201)
            self.assertEqual(self.post(user, 'complete_enrollment', proof).status_code, 409)
        old.refresh_from_db()
        self.assertEqual((old.status, old.pqc_public_key, old.ca_signature), ('retired', 'old-public', 'old-cert'))
        self.assertEqual(user.pqc_keys.filter(status='active').count(), 1)
        self.assertEqual(user.pqc_keys.count(), 2)
        version = SimpleNamespace(user_signature='historic-signature', signer_public_key_id=old.pk,
                                  signer_public_key=old, signing_payload='', tsa_signature=None)
        with patch('crypto_access.services.native_signing.verify_signature') as verifier:
            self.assertEqual(native_signing.preview_verification(version, b'historical bytes')['X-CPQA-Origin'], 'verified')
            verifier.assert_called_once_with('old-public', 'historic-signature', b'historical bytes')

    def test_failed_certificate_issuance_rolls_back_retirement(self):
        user = get_user_model().objects.create_user(username='rotate-failure')
        key = UserPublicKey.objects.create(user=user, pqc_public_key='old-public')
        prepared = self.post(user, 'prepare_enrollment', {'replace_existing': True})
        proof = {'request_id': str(prepared.data['request_id']), 'public_key': 'new-public', 'signature': 'proof'}
        with patch('crypto_access.services.native_signing.verify_signature'), patch(
            'crypto_access.services.pki_service.PKIService.sign_payload', side_effect=RuntimeError('offline'),
        ):
            self.assertEqual(self.post(user, 'complete_enrollment', proof).status_code, 400)
        key.refresh_from_db()
        self.assertEqual(key.status, 'active')
        self.assertEqual(user.pqc_keys.count(), 1)
        self.assertIsNone(NativeSigningRequest.objects.get(pk=proof['request_id']).consumed_at)

    @override_settings(ROOT_URLCONF='security_tests.auth_urls')
    def test_revoke_route_disables_native_and_browser_keys_without_deleting_them(self):
        users = get_user_model().objects
        owner = users.create_user(username='key-owner')
        outsider = users.create_user(username='key-outsider')
        client = APIClient()

        for device_id in (None, uuid4()):
            with self.subTest(native=device_id is not None):
                key = UserPublicKey.objects.create(user=owner, pqc_public_key='fixture-key', native_device_id=device_id)
                url = f'/api/pki/keys/{key.pk}/revoke/'
                client.force_authenticate(outsider)
                self.assertEqual(client.post(url).status_code, 404)
                client.force_authenticate(owner)
                self.assertEqual(client.post(url).status_code, 200)
                key.refresh_from_db()
                self.assertEqual(key.status, 'revoked')
                self.assertEqual(key.pqc_public_key, 'fixture-key')

    def test_device_registration_is_single_use_and_status_is_scoped_to_account(self):
        users = get_user_model().objects
        owner = users.create_user(username='agent-owner')
        admin = users.create_superuser(username='agent-admin', password='ephemeral-password')
        factory = APIRequestFactory()

        def post(action, user, data):
            request = factory.post(f'/api/pki/keys/{action}/', data, format='json')
            force_authenticate(request, user)
            return UserPublicKeyViewSet.as_view({'post': action})(request)

        prepared = post('prepare_enrollment', owner, {})
        self.assertEqual(prepared.status_code, 201)
        payload = json.loads(prepared.data['payload'])
        self.assertEqual(payload['protocol'], native_signing.INTENT_PROTOCOL)
        data = {'request_id': str(prepared.data['request_id']), 'public_key': 'fixture-key',
                'signature': 'proof'}
        foreign_id = uuid4()
        UserPublicKey.objects.create(user=admin, pqc_public_key='foreign-key', native_device_id=foreign_id)
        with patch('crypto_access.views.pki.native_signing.verify_signature') as verifier, patch(
            'crypto_access.services.pki_service.PKIService.sign_payload', return_value='test-certificate',
        ):
            previous = {**payload, 'protocol': 'cpqa-crypto/v1'}
            requests = NativeSigningRequest.objects.filter(pk=data['request_id'])
            requests.update(payload=json.dumps(previous))
            self.assertEqual(post('complete_enrollment', owner, data).status_code, 409)
            verifier.assert_not_called()
            requests.update(payload=prepared.data['payload'])
            self.assertEqual(post('complete_enrollment', admin, data).status_code, 409)
            completed = post('complete_enrollment', owner, data)
            self.assertEqual(completed.status_code, 201)
            self.assertEqual(post('complete_enrollment', owner, data).status_code, 409)
            verifier.assert_called_once_with(
                'fixture-key', 'proof', f"{prepared.data['payload']}\nfixture-key".encode(),
            )

        request = factory.get('/api/pki/keys/signing_devices/')
        force_authenticate(request, admin)
        result = UserPublicKeyViewSet.as_view({'get': 'signing_devices'})(request)
        self.assertEqual(result.data, [{'device_id': foreign_id, 'status': 'active'}])
