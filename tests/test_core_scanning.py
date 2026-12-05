import json
import unittest
from unittest import mock

from core import core_scanning


class ScannerTest(unittest.TestCase):
    @mock.patch('core.core_scanning.subprocess.run')
    def test_scans_requested_platform_and_reports_os(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = json.dumps({'Metadata': {'OS': {'Family': 'alpine', 'Name': '3.20', 'EOSL': True}}, 'Results': [{'Class': 'os-pkgs', 'Type': 'alpine', 'Vulnerabilities': [{'VulnerabilityID': 'CVE-1', 'Severity': 'HIGH', 'PkgName': 'pkg'}]}]})
        findings, family, release, eosl = core_scanning.scan_image('example:tag', 'docker', '/cache', 'linux/arm64/v8')
        self.assertEqual((family, release, eosl), ('alpine', '3.20', True))
        self.assertEqual(findings[0]['id'], 'CVE-1')
        command = run.call_args.args[0]
        self.assertEqual(command[command.index('--platform') + 1], 'linux/arm64/v8')
        self.assertEqual(command[command.index('--cache-dir') + 1], '/cache')

    @mock.patch('core.core_scanning.subprocess.run')
    def test_rejects_invalid_platform_without_running_scanner(self, run):
        with self.assertRaises(ValueError):
            core_scanning.scan_image('example', 'docker', '/cache', 'linux/arm64;bad')
        run.assert_not_called()
