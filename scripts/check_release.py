"""Validate an application release before publishing images or release notes."""
import argparse
import os
from pathlib import Path
import re


def validate_release(root, tag=None):
    version = (root / 'VERSION').read_text(encoding='utf-8').strip()
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise ValueError('VERSION must contain a stable application version.')
    if tag is not None and tag != 'v' + version:
        raise ValueError('The application tag must match VERSION.')
    notes = root / 'release_note' / f'release_{version}.md'
    if not notes.is_file() or not notes.read_text(encoding='utf-8').strip():
        raise ValueError('The selected release note is missing or empty.')
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tag', help='Required by tag publication; omit for artifact-only builds.')
    args = parser.parse_args()
    try:
        version = validate_release(Path(__file__).resolve().parents[1], args.tag)
    except ValueError as error:
        raise SystemExit(str(error)) from None
    result = f'version={version}\nalias=latest\n'
    output = os.environ.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write(result)
    print(result, end='')


if __name__ == '__main__':
    main()
