"""Release package validation with generated ZIPs and no network/Docker."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
import zipfile

SPEC = importlib.util.spec_from_file_location('fetch_crypto_release', Path(__file__).resolve().parents[1] / 'docker/fetch-crypto-release.py')
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def metadata(self):
        name = 'vault-plugin-abe_linux_x86_64_v6.2.0.zip'
        return {'tag_name': 'v6.2.0', 'assets': [{'name': name, 'digest': 'sha256:' + 'a' * 64,
                'browser_download_url': f'https://github.com/WanThinnn/Hybrid-PQ-CP-ABE/releases/download/v6.2.0/{name}'}]}

    def test_missing_plugin_never_selects_a_different_sdk_package(self):
        metadata = self.metadata()
        metadata['assets'] = []
        with self.assertRaisesRegex(ValueError, 'no automatic source fallback'):
            release.select_asset(metadata, 'amd64')

    def test_unverified_or_changed_asset_is_rejected(self):
        metadata = self.metadata()
        with self.assertRaisesRegex(ValueError, 'selected build digest'):
            release.select_asset(metadata, 'amd64', 'b' * 64)
        metadata['assets'][0]['digest'] = None
        with self.assertRaises(ValueError):
            release.select_asset(metadata, 'amd64')

    def test_architecture_and_prerelease_are_explicit(self):
        with self.assertRaises(ValueError):
            release.select_asset(self.metadata(), 'arm64')
        metadata = self.metadata()
        metadata['prerelease'] = True
        with self.assertRaises(ValueError):
            release.select_asset(metadata, 'amd64')

    def test_package_contains_matched_version_and_elf_architecture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'test.zip'
            prefix = 'vault-plugin-abe_linux_x86_64_v6.2.0'
            header = b'\x7fELF\x02\x01' + b'\0' * 12 + b'\x3e\0'
            with zipfile.ZipFile(archive, 'w') as zipped:
                zipped.writestr(prefix + '/VERSION', '6.2.0\n')
                for name in ('vault-plugin-abe', 'libhybrid-pq-cp-abe.so'):
                    zipped.writestr(prefix + '/' + name, header)
            self.assertEqual(release.extract_package(archive, root / 'out', 'v6.2.0').name, prefix)

    def test_zip_traversal_is_rejected_before_extraction(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / 'test.zip'
            with zipfile.ZipFile(archive, 'w') as zipped:
                zipped.writestr('vault-plugin-abe_linux_x86_64_v6.2.0/../../outside', 'bad')
            with self.assertRaises(ValueError):
                release.extract_package(archive, Path(temporary) / 'out', 'v6.2.0')
            self.assertFalse((Path(temporary) / 'outside').exists())


if __name__ == '__main__':
    unittest.main()
