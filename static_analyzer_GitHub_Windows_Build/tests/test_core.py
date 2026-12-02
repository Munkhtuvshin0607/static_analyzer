import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path

from main import analyze_file, detect_type, entropy, resolve_macos_bundle

class StaticAnalyzerTests(unittest.TestCase):
    def test_detect_types(self):
        self.assertEqual(detect_type(b'MZ'+b'\0'*20), 'Windows PE/MZ executable (header-based)')
        self.assertEqual(detect_type(b'PK\x03\x04xxxx'), 'ZIP archive')
        self.assertEqual(detect_type(b'\xcf\xfa\xed\xfe'), 'Mach-O 64-bit (little endian)')

    def test_entropy(self):
        self.assertEqual(entropy(b'AAAA'), 0)
        self.assertGreater(entropy(b'ABAB'), 0)

    def test_direct_file_and_txt(self):
        with tempfile.TemporaryDirectory() as d:
            file = Path(d) / 'sample.bin'
            file.write_bytes(b'MZ' + b'\0'*100 + b'WriteProcessMemory\0CreateRemoteThread\0VirtualAllocEx\0')
            tech, summary, report, level, best = analyze_file(file)
            self.assertIn('SHA-256', report)
            self.assertIn('MALWARE ASSESSMENT', report)
            self.assertIn('Process Injection', summary)
            self.assertEqual(level, 'MEDIUM')

    def test_macos_app_bundle_resolution(self):
        with tempfile.TemporaryDirectory() as d:
            bundle = Path(d)/'Example.app'
            contents = bundle/'Contents'
            executable_dir = contents/'MacOS'
            executable_dir.mkdir(parents=True)
            executable = executable_dir/'Example'
            executable.write_bytes(b'\xcf\xfa\xed\xfe')
            with (contents/'Info.plist').open('wb') as fh:
                plistlib.dump({'CFBundleExecutable':'Example'},fh)
            self.assertEqual(Path(resolve_macos_bundle(bundle)),executable)

    def test_zip_sample_in_memory(self):
        with tempfile.TemporaryDirectory() as d:
            archive = Path(d) / 'test.zip'
            with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr('inside.exe', b'MZ'+b'\0'*100 + b'WriteProcessMemory\0')
            tech, summary, report, level, best = analyze_file(archive)
            self.assertIn('inside.exe', tech)
            self.assertIn('SHA-256 (Embedded File)', tech)
            self.assertFalse((Path(d)/'inside.exe').exists())

if __name__ == '__main__':
    unittest.main()
