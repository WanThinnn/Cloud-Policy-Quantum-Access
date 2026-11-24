"""Read the operator-published Crypto Agent download catalog."""

import json
import logging
import re
from pathlib import Path

from django.conf import settings
from django.core.cache import cache

TARGETS = {
    'windows-x86_64': 'Windows x64',
    'linux-x86_64': 'Linux x64',
    'macos-x86_64': 'macOS Intel',
    'macos-arm64': 'macOS Apple silicon',
}
INSTALLERS = {'windows': 'msi', 'linux': 'deb', 'macos': 'pkg'}
VERSION = re.compile(r'[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}')
MAX_CATALOG_BYTES = 32_768
logger = logging.getLogger(__name__)


def installation_command(target, origin):
    # Keep shell fragments limited to a validated, canonical HTTPS authority.
    from urllib.parse import urlsplit
    try:
        parsed = urlsplit(origin)
        if (not re.fullmatch(r'https://[a-z0-9.-]+(?::[1-9][0-9]{0,4})?', origin)
                or parsed.port == 443 or parsed.port == 0 or parsed.netloc != origin[8:]):
            return ''
    except (TypeError, ValueError):
        return ''
    if target.startswith('windows-'):
        return f'powershell -NoProfile -File .\\setup.ps1 -Origin {origin}'
    return f'bash ./setup.sh --origin {origin}'


def github_catalog():
    from . import agent_releases
    repository = getattr(settings, 'CRYPTO_AGENT_GITHUB_REPOSITORY', '')
    tag = getattr(settings, 'CRYPTO_AGENT_RELEASE_TAG', '')
    if not repository or not tag or not getattr(settings, 'NATIVE_SIGNING_ENABLED', False):
        return {}
    minimum = getattr(settings, 'CRYPTO_AGENT_MIN_VERSION', '0.4.0')
    key = f'cpqa-agent-release:{repository}:{tag}:{minimum}'
    catalog = cache.get(key)
    if catalog is None:
        try:
            catalog = agent_releases.read_manifest(repository, tag, minimum)
        except (OSError, KeyError, TypeError, ValueError) as error:
            logger.warning('Crypto Agent release unavailable (%s).', type(error).__name__)
            cache.set(key, {}, 60)
            return {}
        cache.set(key, catalog, 3600)
    origin = getattr(settings, 'CRYPTO_AGENT_ORIGIN', '') or getattr(settings, 'WEBAUTHN_ORIGIN', '')
    result = {}
    for target, item in catalog.items():
        command = installation_command(target, origin)
        if command:
            result[target] = {**item, 'label': TARGETS[target], 'install_command': command}
    return result


def chromium_extension_id(value):
    return value if isinstance(value, str) and re.fullmatch(r'[a-p]{32}', value) else ''


def catalog_extension_id(catalog, field):
    identities = {package[field] for package in catalog.values() if package.get(field)}
    return identities.pop() if len(identities) == 1 else ''


def public_config(user, catalog=None):
    if not getattr(settings, 'NATIVE_SIGNING_ENABLED', False) or not user.is_authenticated:
        return None

    chrome_id = chromium_extension_id(getattr(settings, 'CRYPTO_AGENT_CHROME_EXTENSION_ID', ''))
    if catalog is None and getattr(settings, 'CRYPTO_AGENT_PACKAGE_DIR', None):
        catalog = package_catalog()
    catalog = catalog or {}

    return {
        'userId': user.pk,
        'chromeExtensionId': chrome_id or catalog_extension_id(catalog, 'chromium_extension_id'),
        'edgeExtensionId': chromium_extension_id(getattr(settings, 'CRYPTO_AGENT_EDGE_EXTENSION_ID', '')),
        'safariBundled': any(package.get('safari_bundled') for package in catalog.values()),
        'minVersion': settings.CRYPTO_AGENT_MIN_VERSION,
        'required': getattr(settings, 'NATIVE_SIGNING_REQUIRED', False),
    }


def package_catalog():
    directory = Path(settings.CRYPTO_AGENT_PACKAGE_DIR).resolve()
    if not (directory / 'manifest.json').exists():
        return github_catalog()
    try:
        with (directory / 'manifest.json').open('rb') as stream:
            raw = stream.read(MAX_CATALOG_BYTES + 1)
        if len(raw) > MAX_CATALOG_BYTES:
            return {}
        manifest = json.loads(raw)
        if manifest['revision'] != 1 or not isinstance(manifest['packages'], list):
            return {}
    except (KeyError, OSError, ValueError, TypeError):
        return {}

    catalog = {}
    configured_origin = getattr(settings, 'CRYPTO_AGENT_ORIGIN', '')
    for item in manifest['packages']:
        try:
            target, version, name, digest = (item[key] for key in ('target', 'version', 'filename', 'sha256'))
            if target not in TARGETS or not VERSION.fullmatch(version):
                continue
            minimum = getattr(settings, 'CRYPTO_AGENT_MIN_VERSION', '0.4.0')
            if (not VERSION.fullmatch(minimum)
                    or tuple(map(int, version.split('.'))) < tuple(map(int, minimum.split('.')))):
                continue
            platform = target.split('-', 1)[0]
            if not re.fullmatch(rf'cpqa-crypto-agent-{target}-{re.escape(version)}\.(zip|{INSTALLERS[platform]})', name):
                continue
            if not re.fullmatch(r'[0-9a-f]{64}', digest):
                continue
            if item.get('origin') and configured_origin and item['origin'] != configured_origin:
                continue
            path = (directory / name).resolve(strict=True)
            if path.parent != directory or not path.is_file() or target in catalog:
                continue
            catalog[target] = {'label': TARGETS[target], 'version': version, 'filename': name,
                               'sha256': digest, 'path': path}
            if platform == 'macos' and item.get('safari_bundled') is True:
                catalog[target]['safari_bundled'] = True
            chromium_id = chromium_extension_id(item.get('chromium_extension_id'))
            if chromium_id:
                catalog[target]['chromium_extension_id'] = chromium_id
            if path.suffix == '.zip':
                setup = 'setup.ps1' if platform == 'windows' else 'setup.sh'
                if item.get('setup_script') == setup:
                    catalog[target]['setup_script'] = setup
                    catalog[target]['install_command'] = (
                        r'powershell -NoProfile -File .\setup.ps1' if platform == 'windows' else 'bash ./setup.sh'
                    )
                    if item.get('universal') is True:
                        catalog[target]['install_command'] = installation_command(target, configured_origin)
                else:
                    catalog[target]['install_command'] = (
                        r'powershell -File .\install.ps1' if platform == 'windows' else 'bash ./install.sh'
                    )
        except (KeyError, OSError, TypeError, ValueError):
            continue
    return catalog
