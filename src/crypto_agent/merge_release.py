"""Verify four CI package outputs and assemble the public release catalog."""
import argparse
import json
from pathlib import Path
import re
import shutil

from prepare_upstream import sha256

TARGETS = ('windows-x86_64', 'linux-x86_64', 'macos-x86_64', 'macos-arm64')


def merge(source, output):
    entries = {}
    for manifest in sorted(source.glob('*/manifest.json')):
        value = json.loads(manifest.read_text(encoding='utf-8'))
        if value['revision'] != 1 or len(value['packages']) != 1:
            raise ValueError('Each job must publish exactly one verified package.')
        item, = value['packages']
        target, version = item['target'], item['version']
        if (target not in TARGETS or target in entries or item.get('universal') is not True
                or item.get('origin') != '' or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version)
                or item['filename'] != f'cpqa-crypto-agent-{target}-{version}.zip'
                or not re.fullmatch(r'[a-p]{32}', item['chromium_extension_id'])):
            raise ValueError('Invalid or duplicate platform output.')
        archive = manifest.parent / item['filename']
        if archive.is_symlink() or sha256(archive) != item['sha256']:
            raise ValueError('CI archive failed its integrity check.')
        entries[target] = item
    if set(entries) != set(TARGETS):
        raise ValueError('All four architecture jobs must pass before publishing.')
    if (len({item['version'] for item in entries.values()}) != 1
            or len({item['chromium_extension_id'] for item in entries.values()}) != 1):
        raise ValueError('Version and extension identity must agree across platforms.')
    output.mkdir()
    for target in TARGETS:
        item = entries[target]
        candidates = list(source.glob(f'*/{item["filename"]}'))
        if len(candidates) != 1:
            raise ValueError('Ambiguous CI package.')
        shutil.copyfile(candidates[0], output / item['filename'])
    catalog = {'revision': 1, 'packages': [entries[target] for target in TARGETS]}
    (output / 'crypto-agent-manifest.json').write_text(json.dumps(catalog, indent=2) + '\n', encoding='utf-8')
    files = sorted(output.iterdir())
    (output / 'SHA256SUMS').write_text(''.join(f'{sha256(path)}  {path.name}\n' for path in files), encoding='ascii')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    merge(args.input, args.output)
