"""Isolated release publication/download regression; no Django services or credentials."""
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src/crypto_agent'))
from merge_release import merge

spec = importlib.util.spec_from_file_location('agent_releases', ROOT / 'src/crypto_access/services/agent_releases.py')
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)
REPOSITORY = 'WanThinnn/Cloud-Policy-Quantum-Access'
TAG = 'crypto-agent-v0.4.0'


def fixture(change=None):
    packages, payloads, assets = [], {}, []
    def asset(name, data):
        url = f'https://github.com/{REPOSITORY}/releases/download/{TAG}/{name}'
        payloads[url] = data
        assets.append({'name': name, 'browser_download_url': url, 'size': len(data),
                       'digest': 'sha256:' + hashlib.sha256(data).hexdigest()})
    for target in client.TARGETS:
        data = f'installer fixture {target}'.encode()
        name = f'cpqa-crypto-agent-{target}-0.4.0.zip'
        packages.append({'target': target, 'version': '0.4.0', 'filename': name, 'origin': '',
                         'universal': True, 'chromium_extension_id': 'a' * 32,
                         'setup_script': 'setup.ps1' if target.startswith('windows') else 'setup.sh',
                         'sha256': hashlib.sha256(data).hexdigest()})
        asset(name, data)
    if change:
        change(packages)
    asset(client.MANIFEST_NAME, json.dumps({'revision': 1, 'packages': packages}).encode())
    release = {'tag_name': TAG, 'draft': False, 'prerelease': False,
               'html_url': f'https://github.com/{REPOSITORY}/releases/tag/{TAG}', 'assets': assets}
    payloads[f'https://api.github.com/repos/{REPOSITORY}/releases/tags/{TAG}'] = json.dumps(release).encode()
    return packages, payloads


class AgentReleaseTests(unittest.TestCase):
    def read(self, payloads):
        with patch.object(client, 'open_url', side_effect=lambda url: io.BytesIO(payloads[url])):
            return client.read_manifest(REPOSITORY, TAG, '0.4.0')

    def test_complete_universal_release_is_validated_and_downloaded(self):
        _, payloads = fixture()
        catalog = self.read(payloads)
        self.assertEqual(set(catalog), set(client.TARGETS))
        package = catalog['linux-x86_64']
        with patch.object(client, 'open_url', side_effect=lambda url: io.BytesIO(payloads[url])):
            with client.open_package(package) as stream:
                self.assertEqual(stream.read(), b'installer fixture linux-x86_64')

    def test_incomplete_cross_origin_and_path_manipulated_catalogs_are_rejected(self):
        mutations = [lambda p: p.pop(), lambda p: p.append(copy.deepcopy(p[0])),
                     lambda p: p[0].update(origin='https://another.example'),
                     lambda p: p[0].update(universal=False),
                     lambda p: p[0].update(filename='../installer.zip'),
                     lambda p: p[0].update(sha256='b' * 64),
                     lambda p: p[0].update(chromium_extension_id='b' * 32)]
        for change in mutations:
            with self.subTest(change=change):
                _, payloads = fixture(change)
                with self.assertRaises(ValueError):
                    self.read(payloads)

    def test_tampered_manifest_and_installer_never_reach_the_user(self):
        _, payloads = fixture()
        catalog = self.read(payloads)
        manifest_url = f'https://github.com/{REPOSITORY}/releases/download/{TAG}/{client.MANIFEST_NAME}'
        payloads[manifest_url] += b' '
        with self.assertRaises(ValueError):
            self.read(payloads)
        package = catalog['windows-x86_64']
        for tampered in (b'bad', b'x' * (package['size'] + 1), b'x' * package['size']):
            with self.subTest(size=len(tampered)), patch.object(client, 'open_url', return_value=io.BytesIO(tampered)):
                with self.assertRaises(ValueError):
                    client.open_package(package)

    def test_repository_and_tag_cannot_redirect_metadata_requests(self):
        with patch.object(client, 'open_url') as network:
            for repository, tag in [('https://attacker.example/x', TAG), (REPOSITORY, '../../other')]:
                with self.assertRaises(ValueError):
                    client.read_manifest(repository, tag, '0.4.0')
            network.assert_not_called()

    def test_publish_requires_every_architecture_and_verifies_archive_bytes(self):
        packages, _ = fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'artifacts'
            source.mkdir()
            for item in packages:
                folder = source / item['target']
                folder.mkdir()
                (folder / item['filename']).write_bytes(f'installer fixture {item["target"]}'.encode())
                (folder / 'manifest.json').write_text(json.dumps({'revision': 1, 'packages': [item]}))
            output = root / 'release'
            merge(source, output)
            self.assertEqual(len(json.loads((output / client.MANIFEST_NAME).read_text())['packages']), 4)
            self.assertEqual(len((output / 'SHA256SUMS').read_text().splitlines()), 5)
            item = packages[0]
            archive = source / item['target'] / item['filename']
            archive.write_bytes(b'tampered')
            with self.assertRaises(ValueError):
                merge(source, root / 'bad-release')
            self.assertFalse((root / 'bad-release').exists())
            (archive.parent / 'manifest.json').unlink()
            with self.assertRaises(ValueError):
                merge(source, root / 'partial-release')


if __name__ == '__main__':
    unittest.main()
