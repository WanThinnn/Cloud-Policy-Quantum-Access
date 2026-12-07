"""Consume the native SDK artifacts produced by upstream release.yml."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from prepare_upstream import REPO, TARGETS, LIBRARY, native_target, sha256, stage_runtime

WORKFLOW = '.github/workflows/release.yml'
VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+-[A-Za-z0-9.-]+')


def api(path):
    if not os.environ.get('GH_TOKEN'):
        raise ValueError('Set UPSTREAM_ACTIONS_TOKEN with Actions/Contents read access to the upstream repository.')
    try:
        result = subprocess.run(['gh', 'api', f'repos/{REPO}/{path}'], capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        raise ValueError('Upstream Actions metadata request timed out. Retry the build.') from None
    if result.returncode:
        raise ValueError('Cannot read upstream Actions metadata. Check UPSTREAM_ACTIONS_TOKEN and the run ID.')
    return json.loads(result.stdout)


def verified_run(run_id, expected_sha=None):
    if not re.fullmatch(r'[1-9][0-9]*', str(run_id)):
        raise ValueError('sdk_run_id must be a numeric upstream Actions run ID.')
    run = api(f'actions/runs/{run_id}')
    if (run.get('id') != int(run_id) or run.get('path') != WORKFLOW or
            run.get('status') != 'completed' or run.get('conclusion') != 'success' or
            run.get('event') not in ('workflow_dispatch', 'push', 'release') or
            (run.get('repository') or {}).get('full_name', '').lower() != REPO.lower() or
            (run.get('head_repository') or {}).get('full_name', '').lower() != REPO.lower()):
        raise ValueError('Select a successful upstream release.yml run from the upstream repository.')
    commit = run.get('head_sha', '')
    if not re.fullmatch(r'[0-9a-f]{40}', commit) or (expected_sha and commit != expected_sha):
        raise ValueError('Upstream SDK run commit does not match the pinned selection.')
    return commit


def verify_artifact(artifact, name, run_id, commit):
    workflow_run = artifact.get('workflow_run') or {}
    if (type(artifact.get('id')) is not int or artifact['id'] <= 0 or
            artifact.get('name') != name or artifact.get('expired') is not False or
            workflow_run.get('id') != int(run_id) or workflow_run.get('head_sha') != commit or
            not re.fullmatch(r'sha256:[0-9a-f]{64}', artifact.get('digest') or '')):
        raise ValueError('SDK artifact is expired, unverified or belongs to a different run/commit.')
    return {key: artifact[key] for key in ('id', 'name', 'digest')}


def resolve_sdk_run(run_id):
    commit = verified_run(run_id)
    content = api(f'contents/VERSION-DEV?ref={commit}')
    if content.get('encoding') != 'base64':
        raise ValueError('Cannot read upstream VERSION-DEV at the selected commit.')
    version = base64.b64decode(''.join(content['content'].split()), validate=True).decode('utf-8').strip()
    if not VERSION.fullmatch(version):
        raise ValueError('The selected VERSION-DEV is not a beta/development version.')
    available = []
    for page in range(1, 101):
        entries = api(f'actions/runs/{run_id}/artifacts?per_page=100&page={page}')['artifacts']
        available.extend(entries)
        if len(entries) < 100:
            break
    else:
        raise ValueError('Too many artifacts in the selected SDK run.')
    artifacts = {}
    for system, arch in TARGETS:
        name = f'release-{system}-{arch}-v{version}'
        matches = [item for item in available if item.get('name') == name and item.get('expired') is False]
        if len(matches) != 1:
            raise ValueError(f'The selected run must provide exactly one available {name} artifact.')
        artifacts[f'{system}-{arch}'] = verify_artifact(matches[0], name, run_id, commit)
    return {'source': 'artifact', 'repository': REPO, 'workflow': WORKFLOW, 'run_id': int(run_id),
            'commit': commit, 'version': version, 'version_file': 'VERSION-DEV', 'artifacts': artifacts}


def download_sdk(selection, target, work):
    if (selection.get('source') != 'artifact' or selection.get('repository') != REPO or
            selection.get('workflow') != WORKFLOW or selection.get('version_file') != 'VERSION-DEV' or
            not VERSION.fullmatch(selection.get('version', ''))):
        raise ValueError('Invalid pinned upstream SDK selection.')
    run_id, commit, version = selection['run_id'], selection['commit'], selection['version']
    verified_run(run_id, commit)
    system, arch = target
    pinned = selection['artifacts'][f'{system}-{arch}']
    name = f'release-{system}-{arch}-v{version}'
    if type(pinned.get('id')) is not int or pinned['id'] <= 0:
        raise ValueError('Invalid pinned SDK artifact ID.')
    actual = verify_artifact(api(f'actions/artifacts/{pinned["id"]}'), name, run_id, commit)
    if actual != pinned:
        raise ValueError('SDK artifact changed after selection; start a new CPQA build.')
    outer = work / 'artifact.zip'
    with outer.open('xb') as output:
        try:
            result = subprocess.run(['gh', 'api', f'repos/{REPO}/actions/artifacts/{pinned["id"]}/zip'],
                                    stdout=output, stderr=subprocess.PIPE, timeout=600)
        except subprocess.TimeoutExpired:
            raise ValueError('Upstream SDK artifact download timed out. Retry the build.') from None
    if result.returncode or sha256(outer) != pinned['digest'][7:]:
        raise ValueError('SDK artifact download failed its integrity check; verify token access and artifact availability.')
    label = TARGETS[target][0]
    filename = f'{LIBRARY}_{label}_{arch}_v{version}.zip'
    archive = work / filename
    with zipfile.ZipFile(outer) as package:
        for member in (filename, 'SHA256SUMS.txt'):
            if package.namelist().count(member) != 1:
                raise ValueError('SDK artifact must contain the expected archive and SHA256SUMS.txt.')
        if package.getinfo('SHA256SUMS.txt').file_size > 1024 * 1024:
            raise ValueError('Oversized SDK checksum manifest.')
        entries = [line.split() for line in package.read('SHA256SUMS.txt').decode('utf-8').splitlines()]
        checksums = [parts[0] for parts in entries if len(parts) == 2 and parts[1].lstrip('*') == filename]
        if len(checksums) != 1 or not re.fullmatch(r'[0-9a-f]{64}', checksums[0]):
            raise ValueError('Missing or ambiguous SDK archive checksum.')
        # Copy only the expected file; never extract arbitrary ZIP paths.
        with package.open(filename) as source, archive.open('xb') as output:
            shutil.copyfileobj(source, output)
    if sha256(archive) != checksums[0]:
        raise ValueError('SDK archive SHA-256 mismatch.')
    with zipfile.ZipFile(archive) as package:
        member = f'{archive.stem}/VERSION'
        if package.namelist().count(member) != 1 or package.read(member).decode('utf-8').strip() != version:
            raise ValueError('SDK archive VERSION differs from the pinned VERSION-DEV.')
    metadata = {key: value for key, value in selection.items() if key != 'artifacts'}
    metadata.update(artifact_id=pinned['id'], artifact_sha256=pinned['digest'][7:],
                    archive_sha256=checksums[0], url=f'https://github.com/{REPO}/actions/runs/{run_id}')
    return archive, metadata


def stage_selection(selection, output):
    target = native_target()
    if output.exists():
        raise FileExistsError('Choose a new output directory for the SDK runtime.')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.cpqa-sdk-', dir=output.parent) as directory:
        work = Path(directory)
        archive, metadata = download_sdk(selection, target, work)
        staging = work / 'runtime'
        staging.mkdir()
        metadata.update(revision=1, platform=target[0], arch=target[1],
                        libraries=stage_runtime(archive, staging, TARGETS[target][1]))
        (staging / 'upstream-manifest.json').write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
        staging.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selection', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    try:
        stage_selection(json.loads(args.selection.read_text(encoding='utf-8')), args.output_dir.absolute())
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
        parser.exit(1, f'Upstream SDK artifact preparation failed: {error}\n')


if __name__ == '__main__':
    main()
