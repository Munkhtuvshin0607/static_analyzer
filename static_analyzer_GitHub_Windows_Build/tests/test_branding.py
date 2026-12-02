import tempfile
import unittest
from pathlib import Path
from main import analyze_file

class BrandingTests(unittest.TestCase):
    def test_report_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / 'sample.bin'
            sample.write_bytes(b'MZ' + b'\x00' * 150)
            report = analyze_file(sample)[2]
            self.assertIn('static_analyzer', report)
            self.assertIn('static_analyzer — STATIC ANALYSIS', report)
            self.assertNotIn('static_analyzer v6', report)

    def test_clean_ui_branding(self):
        source = (Path(__file__).resolve().parents[1] / 'main.py').read_text(encoding='utf-8')
        self.assertNotIn('Unified Edition v6', source)
        self.assertNotIn('Midnight Gold Theme', source)
        self.assertNotIn('Midnight Gold UI', source)
        self.assertNotIn('Do not execute suspicious samples', source)

    def test_installer_artifact_name_in_sources(self):
        root = Path(__file__).resolve().parents[1]
        self.assertIn('static_analyzer_Setup.exe', (root/'package_release.py').read_text(encoding='utf-8'))
        self.assertIn('static_analyzer.exe', (root/'installer/windows.iss').read_text(encoding='utf-8'))

if __name__ == '__main__':
    unittest.main()
