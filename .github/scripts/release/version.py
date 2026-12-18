# -*- coding: utf-8 -*-
"""Prepare and check a single workspace crate for release."""

import json
import os
import re
import sys
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

VERSION = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')
PACKAGE = re.compile(r'[a-z][a-z0-9_-]*')


def fail(message):
    raise SystemExit(message)


def manifest_for(name):
    matches = []
    for path in Path('crates').glob('*/Cargo.toml'):
        with path.open('rb') as file:
            package = tomllib.load(file)['package']
        if package['name'] == name:
            matches.append((path, package['version']))
    if len(matches) != 1:
        fail(f'Expected exactly one workspace manifest for {name}')
    return matches[0]


def index_path(name):
    # Crates.io sparse-index paths depend on the name length.
    if len(name) == 1:
        return f'1/{name}'
    if len(name) == 2:
        return f'2/{name}'
    if len(name) == 3:
        return f'3/{name[0]}/{name}'
    return f'{name[:2]}/{name[2:4]}/{name}'


def is_published(name, version):
    try:
        with urllib.request.urlopen(
            f'https://index.crates.io/{index_path(name)}', timeout=30
        ) as response:
            entries = response.read().decode('utf-8').splitlines()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise
    return any(json.loads(entry)['vers'] == version for entry in entries)


def check_unpublished(name, version):
    if is_published(name, version):
        fail(f'{name} {version} already exists on crates.io')


def main():
    if sys.argv[1:] == ['tag']:
        tag = os.environ['GITHUB_REF_NAME']
        if tag.startswith('v'):
            name, version = 'cosmian_crypto_core', tag[1:]
        elif '/v' in tag:
            name, version = tag.split('/v', 1)
            if name == 'cosmian_crypto_core':
                fail('CryptoCore tags must use the vX.Y.Z form')
        else:
            fail('Invalid release tag')
        if not PACKAGE.fullmatch(name) or not VERSION.fullmatch(version):
            fail('Invalid release tag')
        _, current = manifest_for(name)
        if current != version:
            fail(f'{name} is at {current}, not {version}')
        # A rerun after a partial publication must not publish twice.
        published = str(is_published(name, version)).lower()
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
            output.write(
                f'package={name}\nversion={version}\npublished={published}\n'
            )
        return

    name = os.environ['RELEASE_PACKAGE']
    old = os.environ['OLD_VERSION']
    new = os.environ['NEW_VERSION']
    if (
        not PACKAGE.fullmatch(name)
        or not VERSION.fullmatch(old)
        or not VERSION.fullmatch(new)
    ):
        fail('Invalid package name or version')
    path, current = manifest_for(name)
    if sys.argv[1:] == ['prepare']:
        if current != old:
            fail(f'{name} is at {current}, not {old}')
        if old != new:
            text = path.read_text()
            pattern = rf'(?m)^(version\s*=\s*"){re.escape(old)}(".*)$'
            updated, count = re.subn(pattern, rf'\g<1>{new}\g<2>', text, count=1)
            if count != 1 or tomllib.loads(updated)['package']['version'] != new:
                fail(f'Could not update package version in {path}')
            path.write_text(updated)
    elif sys.argv[1:] == ['verify']:
        if current != new:
            fail(f'{name} is at {current}, not {new}')
        check_unpublished(name, new)
    else:
        fail('Expected prepare or verify')


if __name__ == '__main__':
    main()
