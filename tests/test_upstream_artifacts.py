"""Pinned upstream SDK input with synthetic GitHub metadata and ZIPs only."""
import base64
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src/crypto_agent'))
import upstream_artifacts as sdk
import prepare_upstream as upstream

RUN = 12345
COMMIT = 'a' * 40
VERSION = '6.2.1-beta'


def fixture(target=('linux', 'x86_64'), *, checksum=None, version=VERSION, bridge='libcircl_ffi.dll'):
    label, libraries = upstream.TARGETS[target]
    filename = f'{upstream.LIBRARY}_{label}_{target[1]}_v{VERSION}.zip'
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, 'w') as archive:
        archive.writestr(filename[:-4] + '/VERSION', version)
        for library in libraries:
            archive.writestr(filename[:-4] + '/lib/' + library, b'synthetic-runtime')
        if target[0] == 'windows' and bridge:
            for name in bridge.split(','):
                archive.writestr(filename[:-4] + '/lib/' + name, b'synthetic-bridge')
    digest = checksum or hashlib.sha256(inner.getvalue()).hexdigest()
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, 'w') as archive:
        archive.writestr(filename, inner.getvalue())
        archive.writestr('SHA256SUMS.txt', digest + '  ' + filename + '\n')
    return outer.getvalue(), inner.getvalue(), filename


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.run = {'id': RUN, 'path': sdk.WORKFLOW, 'status': 'completed', 'conclusion': 'success',
                    'event': 'workflow_dispatch', 'head_sha': COMMIT,
                    'repository': {'full_name': sdk.REPO}, 'head_repository': {'full_name': sdk.REPO}}
        self.artifacts = []
        self.payloads = {}
        for index, target in enumerate(upstream.TARGETS, 1):
            payload, _, _ = fixture(target)
            artifact = {'id': index, 'name': f'release-{target[0]}-{target[1]}-v{VERSION}',
                        'expired': False, 'digest': 'sha256:' + hashlib.sha256(payload).hexdigest(),
                        'workflow_run': {'id': RUN, 'head_sha': COMMIT}}
            self.artifacts.append(artifact)
            self.payloads[index] = payload
        self.api = patch.object(sdk, 'api', side_effect=self.metadata).start()
        self.addCleanup(patch.stopall)

    def metadata(self, path):
        if path == f'actions/runs/{RUN}':
            return copy.deepcopy(self.run)
        if path.startswith('contents/VERSION-DEV?ref='):
            return {'encoding': 'base64', 'content': base64.b64encode(VERSION.encode()).decode()}
        if path.startswith(f'actions/runs/{RUN}/artifacts?'):
            return {'artifacts': copy.deepcopy(self.artifacts)}
        if path.startswith('actions/artifacts/'):
            return copy.deepcopy(next(item for item in self.artifacts if item['id'] == int(path.rsplit('/', 1)[-1])))
        raise AssertionError('unexpected metadata request: ' + path)

    def download(self, command, **kwargs):
        identifier = int(command[-1].split('/')[-2])
        kwargs['stdout'].write(self.payloads[identifier])
        return SimpleNamespace(returncode=0)

    def test_resolves_all_four_platforms_from_one_successful_commit(self):
        selection = sdk.resolve_sdk_run(str(RUN))
        self.assertEqual(selection['version'], VERSION)
        self.assertEqual(selection['commit'], COMMIT)
        self.assertEqual(set(selection['artifacts']), {f'{s}-{a}' for s, a in upstream.TARGETS})
        self.assertEqual(selection['version_file'], 'VERSION-DEV')

    def test_wrong_workflow_failed_runs_and_forks_are_rejected(self):
        original = copy.deepcopy(self.run)
        for change in ({'path': '.github/workflows/publish-vault.yml'}, {'conclusion': 'failure'},
                       {'status': 'in_progress'}, {'event': 'pull_request'}, {'head_repository': None},
                       {'head_repository': {'full_name': 'other/fork'}}, {'head_sha': 'invalid'}):
            with self.subTest(change=change):
                self.run = {**original, **change}
                with self.assertRaises(ValueError):
                    sdk.resolve_sdk_run(RUN)

    def test_missing_expired_duplicate_and_foreign_artifacts_are_rejected(self):
        original = copy.deepcopy(self.artifacts)
        variants = [original[:-1], [{**original[0], 'expired': True}, *original[1:]],
                    [*original, original[0]],
                    [{**original[0], 'workflow_run': {'id': RUN + 1, 'head_sha': COMMIT}}, *original[1:]],
                    [{**original[0], 'digest': None}, *original[1:]]]
        for artifacts in variants:
            with self.subTest(artifacts=artifacts):
                self.artifacts = artifacts
                with self.assertRaises(ValueError):
                    sdk.resolve_sdk_run(RUN)

    def test_artifact_listing_is_paginated(self):
        original = self.api.side_effect
        def metadata(path):
            if 'artifacts?per_page=100&page=1' in path:
                return {'artifacts': [{'name': f'other-{i}'} for i in range(100)]}
            if 'artifacts?per_page=100&page=2' in path:
                return {'artifacts': copy.deepcopy(self.artifacts)}
            return original(path)
        self.api.side_effect = metadata
        self.assertEqual(len(sdk.resolve_sdk_run(RUN)['artifacts']), 4)

    def test_sdk_checksum_version_and_pinned_artifact_are_verified(self):
        selection = sdk.resolve_sdk_run(RUN)
        with tempfile.TemporaryDirectory() as directory, patch.object(sdk.subprocess, 'run', side_effect=self.download):
            archive, metadata = sdk.download_sdk(selection, ('linux', 'x86_64'), Path(directory))
            self.assertEqual(archive.name, fixture()[2])
            self.assertEqual(metadata['archive_sha256'], upstream.sha256(archive))
            self.assertEqual(metadata['commit'], COMMIT)

    def test_tampered_download_checksum_and_version_fail_closed(self):
        for mutation in ('outer', 'checksum', 'version'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                if mutation == 'checksum':
                    payload = fixture(checksum='0' * 64)[0]
                elif mutation == 'version':
                    payload = fixture(version='6.2.0')[0]
                else:
                    payload = fixture()[0]
                item = next(a for a in self.artifacts if a['name'].startswith('release-linux-'))
                item['digest'] = 'sha256:' + hashlib.sha256(payload).hexdigest()
                selection = sdk.resolve_sdk_run(RUN)
                self.payloads[item['id']] = payload + (b'corrupt' if mutation == 'outer' else b'')
                with patch.object(sdk.subprocess, 'run', side_effect=self.download), self.assertRaises(ValueError):
                    sdk.download_sdk(selection, ('linux', 'x86_64'), Path(directory))

    def test_changed_artifact_or_commit_is_rejected_before_download(self):
        selection = sdk.resolve_sdk_run(RUN)
        item = next(a for a in self.artifacts if a['name'].startswith('release-linux-'))
        item['digest'] = 'sha256:' + '0' * 64
        with tempfile.TemporaryDirectory() as directory, patch.object(sdk.subprocess, 'run') as download:
            with self.assertRaises(ValueError):
                sdk.download_sdk(selection, ('linux', 'x86_64'), Path(directory))
            self.run['head_sha'] = 'b' * 40
            with self.assertRaises(ValueError):
                sdk.download_sdk(selection, ('linux', 'x86_64'), Path(directory))
            download.assert_not_called()

    def test_staged_runtime_records_source_and_refuses_existing_output(self):
        selection = sdk.resolve_sdk_run(RUN)
        with tempfile.TemporaryDirectory() as directory, patch.object(sdk, 'native_target', return_value=('linux', 'x86_64')), \
                patch.object(sdk.subprocess, 'run', side_effect=self.download):
            output = Path(directory) / 'bundle'
            sdk.stage_selection(selection, output)
            metadata = json.loads((output / 'upstream-manifest.json').read_text())
            self.assertEqual(metadata['source'], 'artifact')
            self.assertEqual(metadata['run_id'], RUN)
            self.assertEqual(metadata['libraries'][upstream.LIBRARY + '.so'], upstream.sha256(output / (upstream.LIBRARY + '.so')))
            with self.assertRaises(FileExistsError):
                sdk.stage_selection(selection, output)

    def test_invalid_run_id_never_reaches_github(self):
        for value in ('latest', '../123', '0', '123\nextra'):
            with self.assertRaises(ValueError):
                sdk.resolve_sdk_run(value)
        self.api.assert_not_called()


class WindowsRuntimeTests(unittest.TestCase):
    def test_sdk_uses_its_own_current_or_legacy_bridge(self):
        for bridge in upstream.WINDOWS_BRIDGES:
            with self.subTest(bridge=bridge), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                _, data, name = fixture(('windows', 'x86_64'), bridge=bridge)
                archive = root / name
                archive.write_bytes(data)
                destination = root / 'runtime'
                destination.mkdir()
                hashes = upstream.stage_runtime(archive, destination, upstream.TARGETS['windows', 'x86_64'][1])
                self.assertEqual(set(hashes), {upstream.LIBRARY + '.dll', bridge})

    def test_ambiguous_or_missing_windows_bridge_is_rejected(self):
        for bridge in ('', ','.join(upstream.WINDOWS_BRIDGES)):
            with self.subTest(bridge=bridge), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                _, data, name = fixture(('windows', 'x86_64'), bridge=bridge)
                archive = root / name
                archive.write_bytes(data)
                destination = root / 'runtime'
                destination.mkdir()
                with self.assertRaises(ValueError):
                    upstream.stage_runtime(archive, destination, upstream.TARGETS['windows', 'x86_64'][1])

    def test_missing_cross_repository_token_is_actionable(self):
        with patch.dict('os.environ', {'GH_TOKEN': ''}), patch.object(sdk.subprocess, 'run') as network:
            with self.assertRaisesRegex(ValueError, 'UPSTREAM_ACTIONS_TOKEN'):
                sdk.api(f'actions/runs/{RUN}')
            network.assert_not_called()


if __name__ == '__main__':
    unittest.main()
