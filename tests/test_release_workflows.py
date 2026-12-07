"""Publication guards and CI coverage, without Docker, network or credentials."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
import contextlib
import io
import sys
import fnmatch

import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('check_release', ROOT / 'scripts/check_release.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
spec = importlib.util.spec_from_file_location('run_ci_checks', ROOT / 'scripts/run_ci_checks.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)


class ReleaseGuardTests(unittest.TestCase):
    def fixture(self, directory, version='4.0.0', notes='## Release 4.0.0'):
        root = Path(directory)
        (root / 'VERSION').write_text(version, encoding='utf-8')
        (root / 'release_note').mkdir(exist_ok=True)
        (root / 'release_note' / f'release_{version}.md').write_text(notes, encoding='utf-8')
        return root

    def test_tag_version_and_nonempty_notes_are_required_together(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.fixture(directory)
            self.assertEqual(release.validate_release(root, 'v4.0.0'), '4.0.0')
            self.assertEqual(release.validate_release(root), '4.0.0')
            for tag in ('v3.0.0', '4.0.0', 'crypto-agent-v4.0.0', 'v4.0.0-beta'):
                with self.assertRaises(ValueError):
                    release.validate_release(root, tag)
            notes = root / 'release_note/release_4.0.0.md'
            notes.write_text(' \n', encoding='utf-8')
            with self.assertRaises(ValueError):
                release.validate_release(root, 'v4.0.0')
            notes.unlink()
            with self.assertRaises(ValueError):
                release.validate_release(root, 'v4.0.0')

    def test_unstable_version_cannot_publish_the_latest_application_images(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.fixture(directory, version='4.0.0-beta')
            with self.assertRaises(ValueError):
                release.validate_release(root, 'v4.0.0-beta')


class WorkflowCoverageTests(unittest.TestCase):
    def workflow(self, name):
        return yaml.safe_load((ROOT / '.github/workflows' / name).read_text(encoding='utf-8'))

    def test_docker_publication_waits_for_application_checks_and_real_contract_tests(self):
        jobs = self.workflow('docker.yml')['jobs']
        self.assertEqual(jobs['checks']['uses'], './.github/workflows/application-checks.yml')
        self.assertIn('checks', jobs['build']['needs'])
        steps = jobs['build']['steps']
        guard = next(i for i, step in enumerate(steps) if 'scripts/check_release.py' in step.get('run', ''))
        contract = next(i for i, step in enumerate(steps) if 'tests/smoke_vault_contract.py' in step.get('run', ''))
        self.assertIn('--internal-decrypt', steps[contract]['run'])
        publish = [i for i, step in enumerate(steps) if step.get('with', {}).get('push') is True]
        self.assertTrue(publish)
        for index in publish:
            self.assertLess(guard, index)
            self.assertLess(contract, index)
            arguments = steps[index]['with']['build-args']
            self.assertIn('CRYPTO_SOURCE=release', arguments)
            self.assertIn('steps.crypto_release.outputs.sha256', arguments)

    def test_application_regressions_run_on_source_changes_and_can_gate_a_release(self):
        workflow = self.workflow('application-checks.yml')
        events = workflow.get('on', workflow.get(True))
        self.assertIn('workflow_call', events)
        self.assertIn('pull_request', events)
        commands = '\n'.join(step.get('run', '') for step in workflow['jobs']['isolated']['steps'])
        self.assertIn('--settings=security_tests.settings', commands)
        self.assertIn('test_*.py', commands)
        for script in ('test_pqc_passkey.js', 'test_covercrypt_ui.js', 'test_agent_setup.js'):
            self.assertIn(script, commands)

    def test_manual_runs_only_create_artifacts(self):
        for path in (ROOT / '.github/workflows').glob('*.yml'):
            with self.subTest(workflow=path.name):
                workflow = self.workflow(path.name)
                events = workflow.get('on', workflow.get(True))
                self.assertIn('workflow_dispatch', events)
                steps = [step for job in workflow['jobs'].values() for step in job.get('steps', [])]
                self.assertTrue(any('actions/upload-artifact@' in step.get('uses', '') for step in steps))
                for step in steps:
                    publication = step.get('with', {}).get('push') is True or 'action-gh-release@' in step.get('uses', '')
                    login = 'docker/login-action@' in step.get('uses', '')
                    if publication or login:
                        self.assertIn("github.event_name == 'push'", step.get('if', ''))
                publish_job = workflow['jobs'].get('publish')
                if publish_job:
                    self.assertIn("github.event_name == 'push'", publish_job['if'])
                    self.assertNotIn('inputs.publish', publish_job['if'])

    def test_agent_diagnostics_cannot_be_selected_as_release_installers(self):
        workflow = self.workflow('crypto-agent.yml')
        download = next(step for step in workflow['jobs']['publish']['steps']
                        if 'actions/download-artifact@' in step.get('uses', ''))
        pattern = download['with']['pattern']
        uploads = [step['with'] for step in workflow['jobs']['build']['steps']
                   if 'actions/upload-artifact@' in step.get('uses', '')]
        for artifact in uploads:
            if artifact['path'] == 'ci-results/':
                self.assertFalse(fnmatch.fnmatch(artifact['name'], pattern))
            else:
                self.assertTrue(fnmatch.fnmatch(artifact['name'], pattern))

    def test_beta_sdk_selection_is_shared_across_the_agent_matrix(self):
        workflow = self.workflow('crypto-agent.yml')
        events = workflow.get('on', workflow.get(True))
        self.assertEqual(events['workflow_dispatch']['inputs']['sdk_run_id']['type'], 'string')
        prepare = workflow['jobs']['prepare']['steps']
        upload = next(step for step in prepare if step.get('name') == 'Share pinned upstream artifact selection')
        self.assertEqual(upload['with']['name'], 'upstream-sdk-selection')
        build = workflow['jobs']['build']['steps']
        download = next(step for step in build if step.get('name') == 'Download pinned upstream selection')
        self.assertEqual(download['with']['name'], upload['with']['name'])
        stage = next(step for step in build if step.get('name') == 'Prepare SDK beta from upstream Actions artifact')
        self.assertIn('upstream_artifacts.py', stage['run'])
        self.assertIn('UPSTREAM_ACTIONS_TOKEN', stage['env']['GH_TOKEN'])
        package = next(step for step in build if step.get('name') == 'Build universal installer')
        self.assertIn('--runtime-dir', package['run'])


class CheckReportTests(unittest.TestCase):
    def test_report_retains_output_and_failure_status(self):
        for status in (0, 7):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                log = Path(directory) / 'reports/check.log'
                with contextlib.redirect_stdout(io.StringIO()):
                    actual = checks.run_check(log, [sys.executable, '-c',
                        f'import sys; print("synthetic check"); print("diagnostic", file=sys.stderr); sys.exit({status})'])
                self.assertEqual(actual, status)
                self.assertIn('synthetic check', log.read_text(encoding='utf-8'))
                self.assertIn('diagnostic', log.read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
