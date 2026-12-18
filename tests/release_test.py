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

    def not_published(self):
        missing = urllib.error.HTTPError('url', 404, 'missing', {}, None)
        return patch.object(release.urllib.request, 'urlopen', side_effect=missing)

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
        with self.not_published():
            self.run_release('tag', GITHUB_REF_NAME='cosmian_crypto_base/v3.1.0')
        self.assertEqual(
            self.output.read_text(),
            'package=cosmian_crypto_base\nversion=3.1.0\npublished=false\n',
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
        with self.not_published():
            self.run_release('tag', GITHUB_REF_NAME='v12.0.0')
        self.assertEqual(
            self.output.read_text(),
            'package=cosmian_crypto_core\nversion=12.0.0\npublished=false\n',
        )

    def test_tag_reports_an_already_published_version(self):
        body = io.BytesIO(b'{"vers":"3.0.0"}\n{"vers":"3.1.0"}\n')
        with patch.object(release.urllib.request, 'urlopen', return_value=body):
            self.run_release('tag', GITHUB_REF_NAME='cosmian_crypto_base/v3.1.0')
        self.assertIn('published=true', self.output.read_text())

    def test_prepare_only_touches_the_selected_manifest(self):
        other = Path('crates/core/Cargo.toml')
        other.parent.mkdir(parents=True)
        other.write_text('[package]\nname = "cosmian_crypto_core"\nversion = "3.1.0"\n')
        self.run_release('prepare', NEW_VERSION='3.2.0')
        self.assertIn('version = "3.2.0"', self.manifest.read_text())
        self.assertIn('version = "3.1.0"', other.read_text())

    def test_prepare_keeps_a_trailing_comment(self):
        self.manifest.write_text(
            '[package]\nname = "cosmian_crypto_base"\nversion = "3.1.0" # current\n'
        )
        self.run_release('prepare', NEW_VERSION='3.2.0')
        self.assertIn('version = "3.2.0" # current', self.manifest.read_text())

    def test_invalid_names_and_versions_are_rejected(self):
        cases = (
            {'RELEASE_PACKAGE': '../cosmian_crypto_base'},
            {'RELEASE_PACKAGE': 'Cosmian'},
            {'NEW_VERSION': '3.2'},
            {'NEW_VERSION': '03.2.0'},
            {'NEW_VERSION': '3.2.0\nx'},
            {'OLD_VERSION': 'v3.1.0'},
        )
        for case in cases:
            with self.subTest(case=case), self.assertRaisesRegex(
                SystemExit, 'Invalid package name or version'
            ):
                self.run_release('prepare', **case)

    def test_unknown_package_and_unknown_mode_are_rejected(self):
        with self.assertRaisesRegex(SystemExit, 'exactly one workspace manifest'):
            self.run_release('prepare', RELEASE_PACKAGE='cosmian_missing')
        with self.assertRaisesRegex(SystemExit, 'Expected prepare or verify'):
            self.run_release('other')

    def test_verify_rejects_a_version_that_was_not_prepared(self):
        with self.not_published(), self.assertRaisesRegex(SystemExit, 'not 3.2.0'):
            self.run_release('verify', OLD_VERSION='3.1.0', NEW_VERSION='3.2.0')

    def test_index_paths_depend_on_the_name_length(self):
        self.assertEqual(release.index_path('a'), '1/a')
        self.assertEqual(release.index_path('ab'), '2/ab')
        self.assertEqual(release.index_path('abc'), '3/a/abc')
        self.assertEqual(release.index_path('cosmian_crypto_base'), 'co/sm/cosmian_crypto_base')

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
