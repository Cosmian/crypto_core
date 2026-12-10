# -*- coding: utf-8 -*-
"""Tests for selecting and validating a single release crate."""

import importlib.util
import io
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / '.github/scripts/release/version.py'
SPEC = importlib.util.spec_from_file_location('release_version', SCRIPT)
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        previous = Path.cwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(self.temp.name)
        self.manifest = Path('crates/base/Cargo.toml')
        self.manifest.parent.mkdir(parents=True)
        self.manifest.write_text(
            '[package]\nname = "cosmian_crypto_base"\nversion = "3.1.0"\n'
        )
        self.output = Path(self.temp.name) / 'output'

    def run_release(self, mode, **environment):
        defaults = {
            'RELEASE_PACKAGE': 'cosmian_crypto_base',
            'OLD_VERSION': '3.1.0',
            'NEW_VERSION': '3.1.0',
            'GITHUB_OUTPUT': str(self.output),
        }
        with patch.dict(os.environ, defaults | environment), patch.object(
            sys, 'argv', [str(SCRIPT), mode]
        ):
            release.main()

    def test_prepare_changes_only_selected_version(self):
        self.run_release('prepare', NEW_VERSION='3.2.0')
        self.assertIn('version = "3.2.0"', self.manifest.read_text())

    def test_prepare_rejects_wrong_old_version(self):
        with self.assertRaisesRegex(SystemExit, 'not 3.0.0'):
            self.run_release('prepare', OLD_VERSION='3.0.0', NEW_VERSION='3.2.0')
        self.assertIn('version = "3.1.0"', self.manifest.read_text())

    def test_prepared_version_is_unchanged(self):
        before = self.manifest.read_bytes()
        self.run_release('prepare')
        self.assertEqual(self.manifest.read_bytes(), before)

    def test_tag_selection_and_mismatch(self):
        self.run_release('tag', GITHUB_REF_NAME='cosmian_crypto_base/v3.1.0')
        self.assertEqual(
            self.output.read_text(), 'package=cosmian_crypto_base\nversion=3.1.0\n'
        )
        for tag in (
            'cosmian_crypto_base/v3.2.0',
            'cosmian_crypto_base/v3.1.0/extra',
            'cosmian_crypto_core/v3.1.0',
            '../v3.1.0',
        ):
            with self.subTest(tag=tag), self.assertRaises(SystemExit):
                self.run_release('tag', GITHUB_REF_NAME=tag)

    def test_core_tag_uses_v_prefix(self):
        self.manifest.write_text(
            '[package]\nname = "cosmian_crypto_core"\nversion = "12.0.0"\n'
        )
        self.run_release('tag', GITHUB_REF_NAME='v12.0.0')
        self.assertEqual(
            self.output.read_text(), 'package=cosmian_crypto_core\nversion=12.0.0\n'
        )

    def test_verify_rejects_already_published_version(self):
        body = io.BytesIO(b'{"vers":"3.1.0","yanked":true}\n')
        with patch.object(release.urllib.request, 'urlopen', return_value=body):
            with self.assertRaisesRegex(SystemExit, 'already exists'):
                self.run_release('verify')

    def test_verify_accepts_missing_crate_but_not_network_failure(self):
        missing = urllib.error.HTTPError('url', 404, 'missing', {}, None)
        with patch.object(release.urllib.request, 'urlopen', side_effect=missing):
            self.run_release('verify')
        failure = urllib.error.URLError('network unavailable')
        with patch.object(release.urllib.request, 'urlopen', side_effect=failure):
            with self.assertRaises(urllib.error.URLError):
                self.run_release('verify')


if __name__ == '__main__':
    unittest.main()
