"""Download immutable, checksummed Crypto Agent packages from a GitHub release."""
import hashlib
import json
import re
import tempfile
from urllib.request import Request, urlopen

TARGETS = ('windows-x86_64', 'linux-x86_64', 'macos-x86_64', 'macos-arm64')
MANIFEST_NAME = 'crypto-agent-manifest.json'
MAX_MANIFEST_BYTES = 32_768
MAX_PACKAGE_BYTES = 256 * 1024 * 1024
VERSION = re.compile(r'[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}')


def open_url(url):
    return urlopen(Request(url, headers={
        'User-Agent': 'CPQA-Crypto-Agent', 'Accept': 'application/vnd.github+json',
    }), timeout=30)


def asset(release, repository, tag, name, limit):
    matches = [item for item in release['assets'] if item['name'] == name]
    if len(matches) != 1:
        raise ValueError('The release must contain exactly one asset for each package.')
    item = matches[0]
    url = f'https://github.com/{repository}/releases/download/{tag}/{name}'
    size, digest = item['size'], item.get('digest', '')
    if (item['browser_download_url'] != url or type(size) is not int or not 0 < size <= limit
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', digest)):
        raise ValueError('Invalid release asset identity, size or digest.')
    return {'url': url, 'size': size, 'sha256': digest[7:]}


def read_manifest(repository, tag, min_version):
    if (not re.fullmatch(r'[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+', repository)
            or not re.fullmatch(r'crypto-agent-v[0-9]+\.[0-9]+\.[0-9]+', tag)
            or not VERSION.fullmatch(min_version)):
        raise ValueError('Invalid Crypto Agent release configuration.')
    with open_url(f'https://api.github.com/repos/{repository}/releases/tags/{tag}') as response:
        raw = response.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError('Release metadata is too large.')
    release = json.loads(raw)
    if (release['tag_name'] != tag or release['draft'] or release['prerelease']
            or release['html_url'] != f'https://github.com/{repository}/releases/tag/{tag}'):
        raise ValueError('The configured public stable release is not available.')
    published = asset(release, repository, tag, MANIFEST_NAME, MAX_MANIFEST_BYTES)
    with open_url(published['url']) as response:
        raw = response.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) != published['size'] or hashlib.sha256(raw).hexdigest() != published['sha256']:
        raise ValueError('The release catalog failed its integrity check.')
    manifest = json.loads(raw)
    if manifest['revision'] != 1 or not isinstance(manifest['packages'], list):
        raise ValueError('Unsupported release catalog.')
    catalog = {}
    for item in manifest['packages']:
        target, version = item['target'], item['version']
        if (target not in TARGETS or target in catalog or not VERSION.fullmatch(version)
                or tag != f'crypto-agent-v{version}' or item.get('universal') is not True
                or item.get('origin') != ''
                or tuple(map(int, version.split('.'))) < tuple(map(int, min_version.split('.')))
                or not re.fullmatch(r'[a-p]{32}', item['chromium_extension_id'])):
            raise ValueError('Invalid universal package catalog entry.')
        filename = f'cpqa-crypto-agent-{target}-{version}.zip'
        setup = 'setup.ps1' if target.startswith('windows-') else 'setup.sh'
        if item['filename'] != filename or item.get('setup_script') != setup:
            raise ValueError('Unexpected installer name or entry point.')
        published = asset(release, repository, tag, filename, MAX_PACKAGE_BYTES)
        if item['sha256'] != published['sha256']:
            raise ValueError('Package checksum does not match the release asset.')
        catalog[target] = {**item, **published}
    if set(catalog) != set(TARGETS):
        raise ValueError('The release must include all four supported architectures.')
    if len({item['chromium_extension_id'] for item in catalog.values()}) != 1:
        raise ValueError('The platform packages must share one extension identity.')
    return catalog


def open_package(package):
    """Verify the complete GitHub asset before returning a stream to the browser."""
    stream = tempfile.TemporaryFile(mode='w+b')
    try:
        digest, size = hashlib.sha256(), 0
        with open_url(package['url']) as response:
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > package['size'] or size > MAX_PACKAGE_BYTES:
                    raise ValueError('Installer exceeds its published size.')
                digest.update(chunk)
                stream.write(chunk)
        if size != package['size'] or digest.hexdigest() != package['sha256']:
            raise ValueError('Installer failed its integrity check.')
        stream.seek(0)
        return stream
    except BaseException:
        stream.close()
        raise
