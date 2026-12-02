#!/usr/bin/env python3
"""Offline read-only static inspection; a heuristic, not a malware verdict."""
import io
import plistlib
import sys
import hashlib
import ipaddress
import math
import re
import struct
import threading
import traceback
import tkinter as tk
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

MAX_SCAN = 32 * 1024 * 1024
MAX_ITEMS = 40
SIGNALS = {
    b'curl ': ('curl command', 6), b'wget ': ('wget command', 6),
    b'/bin/sh': ('shell path', 4), b'/bin/bash': ('bash shell path', 4),
    b'osascript': ('AppleScript execution reference', 9),
    b'launchctl': ('macOS service management reference', 7),
    b'keychain': ('keychain reference', 6), b'ptrace': ('debug/process inspection reference', 5),
    b'virtualalloc': ('Windows memory allocation API reference', 5),
    b'writeprocessmemory': ('Windows process memory write API reference', 12),
    b'createremotethread': ('Windows remote thread API reference', 12),
    b'powershell': ('PowerShell reference', 8), b'cmd.exe': ('Windows command shell reference', 6),
}
URL_RE = re.compile(rb'https?://[^\s\x00<>"\']{4,180}', re.I)
IP_RE = re.compile(rb'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])')
ASCII_RE = re.compile(rb'[\x20-\x7e]{5,}')
MACH_MAGICS = {b'\xfe\xed\xfa\xce': 'Mach-O 32-bit (big endian)',
               b'\xce\xfa\xed\xfe': 'Mach-O 32-bit (little endian)',
               b'\xfe\xed\xfa\xcf': 'Mach-O 64-bit (big endian)',
               b'\xcf\xfa\xed\xfe': 'Mach-O 64-bit (little endian)',
               b'\xca\xfe\xba\xbe': 'Mach-O fat/universal binary',
               b'\xbe\xba\xfe\xca': 'Mach-O fat/universal binary',
               b'\xca\xfe\xba\xbf': 'Mach-O universal 64-bit',
               b'\xbf\xba\xfe\xca': 'Mach-O universal 64-bit'}
EXECUTABLE_EXTS = {'.exe', '.dll', '.scr', '.com', '.bat', '.cmd', '.ps1', '.sh', '.command', '.app', '.dylib', '.so', '.jar'}
MACRO_EXTS = {'.docm', '.xlsm', '.pptm'}


def detect_type(header):
    if header.startswith(b'MZ'):
        return 'Windows PE/MZ executable (header-based)'
    if header[:4] in MACH_MAGICS:
        return MACH_MAGICS[header[:4]]
    if header.startswith(b'\x7fELF'):
        return 'Linux/Unix ELF binary'
    if header.startswith((b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08')):
        return 'ZIP archive'
    if header.startswith(b'#!'):
        return 'Script with shebang'
    return 'Unknown/data'


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum((v/n) * math.log2(v/n) for v in Counter(data).values())


def inspect_zip(path):
    """Only inspect archive metadata; do not extract or execute contents."""
    findings, archive_details = [], []
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        exe = [i.filename for i in entries if Path(i.filename).suffix.lower() in EXECUTABLE_EXTS]
        macro = [i.filename for i in entries if Path(i.filename).suffix.lower() in MACRO_EXTS]
        encrypted = [i.filename for i in entries if i.flag_bits & 1]
        traversals = [i.filename for i in entries if '..' in Path(i.filename.replace('\\', '/')).parts or i.filename.startswith(('/', '\\'))]
        ratios = [i.filename for i in entries if i.file_size > 5_000_000 and i.compress_size > 0 and i.file_size / i.compress_size > 100]
        total_uncompressed = sum(i.file_size for i in entries)
        archive_details += [f'Entries: {len(entries)}', f'Uncompressed total (metadata): {total_uncompressed:,} bytes',
                            f'Executable/script extensions: {len(exe)}', f'Macro-enabled Office extensions: {len(macro)}',
                            f'Encrypted entries: {len(encrypted)}', f'Path traversal-looking entries: {len(traversals)}',
                            f'Extreme compression-ratio entries: {len(ratios)}']
        if exe:
            findings.append(('Archive contains executable/script extensions', 12, '; '.join(exe[:8])))
        if macro:
            findings.append(('Archive contains macro-enabled Office files', 12, '; '.join(macro[:8])))
        if encrypted:
            findings.append(('Archive has encrypted entries (contents not inspected)', 8, '; '.join(encrypted[:5])))
        if traversals:
            findings.append(('Archive has suspicious relative/absolute paths', 20, '; '.join(traversals[:5])))
        if ratios:
            findings.append(('Archive has unusually high compression ratio', 15, '; '.join(ratios[:5])))
        archive_details.append('First entries: ' + ', '.join(i.filename for i in entries[:15]) if entries else 'Archive is empty')
    return findings, archive_details


def inspect_pe_bytes(blob):
    """Inspect PE headers, sections, and import names without executing the file."""
    out, findings = [], []
    with io.BytesIO(blob) as f:
        f.seek(0, 2)
        length = f.tell()
        if length < 0x40:
            return ['PE: incomplete DOS header'], [('Invalid/truncated PE header', 12, 'file too short')]
        f.seek(0x3c)
        pe_offset = struct.unpack('<I', f.read(4))[0]
        if pe_offset + 24 > length or pe_offset > 50_000_000:
            return ['PE: bad signature offset'], [('Invalid PE header offset', 12, str(pe_offset))]
        f.seek(pe_offset)
        if f.read(4) != b'PE\x00\x00':
            return ['DOS MZ file without valid PE signature'], []
        coff = f.read(20)
        machine, num_sections, timestamp, _, _, optional_size, characteristics = struct.unpack('<HHIIIHH', coff)
        out += [f'Machine: 0x{machine:04x} ({"x64" if machine == 0x8664 else "x86" if machine == 0x14c else "ARM64" if machine == 0xaa64 else "other"})',
                f'Sections: {num_sections}', f'Timestamp (COFF): {timestamp}', f'Characteristics: 0x{characteristics:04x}']
        if num_sections > 96 or optional_size > 8192:
            return out + ['Implausible PE headers; parser stopped'], [('Unusual PE header fields', 12, 'section count or optional header size')]
        optional = f.read(optional_size)
        if len(optional) != optional_size or len(optional) < 2:
            return out + ['Truncated optional header'], [('Truncated PE optional header', 10, '')]
        magic = struct.unpack_from('<H', optional, 0)[0]
        is64 = magic == 0x20b
        out.append('PE format: ' + ('PE32+' if is64 else 'PE32' if magic == 0x10b else f'Unknown ({magic:#x})'))
        directories_offset = 112 if is64 else 96
        import_rva = 0
        if magic in (0x10b, 0x20b) and len(optional) >= directories_offset + 16:
            import_rva = struct.unpack_from('<I', optional, directories_offset + 8)[0]
        section_table = pe_offset + 24 + optional_size
        if section_table + num_sections * 40 > length:
            return out + ['Truncated section headers'], [('Truncated PE sections', 10, '')]
        sections = []
        f.seek(section_table)
        for _ in range(num_sections):
            rec = f.read(40)
            name = rec[:8].split(b'\0')[0].decode('ascii', 'replace')
            virtual_size, virtual_address, raw_size, raw_ptr = struct.unpack_from('<IIII', rec, 8)
            flags = struct.unpack_from('<I', rec, 36)[0]
            sections.append((name, virtual_address, max(virtual_size, raw_size), raw_ptr, raw_size, flags))
            out.append(f'Section {name}: RVA=0x{virtual_address:x} raw={raw_size:,} flags=0x{flags:x}')
            if flags & 0x20000000 and flags & 0x80000000:
                findings.append(('Writable and executable PE section', 14, name))
        def rva_to_offset(rva):
            for name, va, size, pos, raw_size, flags in sections:
                if va <= rva < va + size and rva - va < raw_size:
                    offset = pos + rva - va
                    return offset if offset < length else None
            return None
        def read_cstr(offset, limit=256):
            if offset is None or offset >= length:
                return ''
            f.seek(offset)
            return f.read(min(limit, length-offset)).split(b'\0', 1)[0].decode('ascii', 'replace')
        if import_rva:
            import_offset = rva_to_offset(import_rva)
            if import_offset is None:
                out.append('Import table: invalid/unmapped RVA')
            else:
                imported = []
                for i in range(256):
                    at = import_offset + i * 20
                    if at + 20 > length:
                        break
                    f.seek(at)
                    oft, _, _, name_rva, first_thunk = struct.unpack('<IIIII', f.read(20))
                    if (oft, name_rva, first_thunk) == (0, 0, 0):
                        break
                    dll = read_cstr(rva_to_offset(name_rva))
                    if not dll:
                        continue
                    imported.append(dll)
                    thunk_offset = rva_to_offset(oft or first_thunk)
                    if thunk_offset is None:
                        continue
                    width = 8 if is64 else 4
                    ordinal_mask = 1 << (width*8-1)
                    thunk_fmt = '<Q' if is64 else '<I'
                    apis = []
                    for j in range(2048):
                        off = thunk_offset + j*width
                        if off + width > length: break
                        f.seek(off)
                        value = struct.unpack(thunk_fmt, f.read(width))[0]
                        if not value: break
                        if value & ordinal_mask: continue
                        hint_name_off = rva_to_offset(value)
                        if hint_name_off is None: continue
                        api = read_cstr(hint_name_off+2)
                        if api: apis.append(api)
                    out.append(f'Imports {dll}: {", ".join(apis[:65])}' + (f' ... ({len(apis)} total)' if len(apis)>65 else ''))
                    risky = {
                        'writeprocessmemory': 12, 'createremotethread': 12,
                        'virtualallocex': 7, 'ntunmapviewofsection': 10,
                        'setwindowshookexa': 8, 'setwindowshookexw': 8,
                        'openprocess': 4, 'createprocessa': 3, 'createprocessw': 3,
                        'winexec': 5, 'shellexecutea': 3, 'shellexecutew': 3,
                        'internetopena': 3, 'internetopenw': 3,
                    }
                    for api in apis:
                        if api.lower() in risky:
                            findings.append(('PE import associated with powerful system operation', risky[api.lower()], f'{dll}!{api}'))
                out.insert(min(4,len(out)), 'Imported DLLs: ' + (', '.join(imported[:35]) if imported else 'none parsed'))
        else:
            out.append('Import directory: missing/empty (may be expected for some binaries)')
    return out, findings



# These capability labels are behavioral hypotheses, NOT malware family identifications.
BEHAVIORS = {
 'Process Injection': (['WriteProcessMemory','CreateRemoteThread','NtCreateThreadEx','VirtualAllocEx','QueueUserAPC','NtUnmapViewOfSection'], 'Process injection techniques', 4),
 'Keyboard / Input Monitoring': (['GetAsyncKeyState','SetWindowsHookEx','GetKeyboardState','GetKeyState'], 'Input/keyboard monitoring capability', 3),
 'Network Communication / Download': (['InternetOpen','InternetConnect','HttpSendRequest','URLDownloadToFile','WinHttpOpen','WinHttpConnect','WSAStartup','connect'], 'Networking capability', 2),
 'Cryptographic Operations': (['CryptEncrypt','CryptDecrypt','BCryptEncrypt','BCryptDecrypt','CryptGenKey'], 'Cryptography API use', 2),
 'Persistence / Autostart': (['RegSetValueEx','CreateService','StartService','SchTasks','CurrentVersion\\Run'], 'Persistence mechanisms', 3),
 'Command Execution': (['CreateProcess','WinExec','ShellExecute','powershell.exe','cmd.exe'], 'Command execution', 2),
 'File Modification': (['DeleteFile','MoveFile','CreateFile','WriteFile'], 'File modifications', 1),
 'Anti-Debugging / Evasion': (['IsDebuggerPresent','CheckRemoteDebuggerPresent','NtQueryInformationProcess'], 'Anti-analysis behavior', 2),
 'Screen Capture': (['BitBlt','GetDC','PrintWindow'], 'Screen capture capability', 2),
}

def bounded_printable(data, limit=100):
    # Don't flood report with meaningless binary artifacts.
    return [x.decode('ascii', 'replace')[:180] for x in ASCII_RE.findall(data) if len(x) >= 7][:limit]

def resolve_macos_bundle(bundle):
    """Return main executable path from a local macOS .app bundle, without running it."""
    bundle = Path(bundle)
    info_path = bundle / 'Contents' / 'Info.plist'
    executables = bundle / 'Contents' / 'MacOS'
    if not (bundle.is_dir() and bundle.suffix.lower() == '.app' and info_path.is_file()):
        raise ValueError('Choose a valid macOS .app bundle.')
    with info_path.open('rb') as f:
        info = plistlib.load(f)
    target = info.get('CFBundleExecutable', '')
    if not isinstance(target, str) or not target or '/' in target or "\\" in target or target in {'.', '..'}:
        raise ValueError('No valid CFBundleExecutable in Info.plist.')
    exe = executables / target
    if not exe.is_file() or not exe.resolve().is_relative_to(executables.resolve()):
        raise ValueError('The bundle executable was not found within Contents/MacOS.')
    return str(exe)


def scan_executable(blob, label):
    typ = detect_type(blob[:512]); sample = blob[:MAX_SCAN]
    text = sample.decode('latin1', 'ignore')
    strings = bounded_printable(sample)
    pe_info, pe_find = [], []
    errors=[]
    if typ.startswith('Windows PE/MZ'):
        try:
            pe_info, pe_find = inspect_pe_bytes(blob)
        except (ValueError, OSError, OverflowError, struct.error) as exc:
            errors.append('PE parsing error: '+str(exc))
    # Only use import names and recognizable string artifacts for classification.
    # Compressed/obfuscated samples can lack visible APIs and strings.
    api_text='\n'.join(pe_info)
    hit_info=[]
    for title, (terms, en, weight) in BEHAVIORS.items():
        hits=[]
        for term in terms:
            pat=re.compile(r'(?<![A-Za-z0-9_])'+re.escape(term)+r'(?![A-Za-z0-9_])',re.I)
            if pat.search(api_text) or pat.search(text):
                hits.append(term)
        if hits:
            hit_info.append((title, list(dict.fromkeys(hits)), weight))
    URLs=list(dict.fromkeys(v.decode('utf8','replace')[:150] for v in URL_RE.findall(sample)))[:25]
    ip_addresses=[]
    for raw in IP_RE.findall(sample):
        try:
            ip=str(ipaddress.IPv4Address(raw.decode()))
            if ip not in ip_addresses: ip_addresses.append(ip)
        except (ValueError, UnicodeError): pass
        if len(ip_addresses)>=25: break
    ent=entropy(sample)
    points=min(100, sum(min(24, len(hits)*weight*2) for _,hits,weight in hit_info) + sum(x[1] for x in pe_find) + (8 if ent>7.45 and len(sample)>4096 else 0))
    return {'name':label,'type':typ,'sha256':hashlib.sha256(blob).hexdigest(),
            'md5':hashlib.md5(blob).hexdigest(),'size':len(blob), 'entropy':ent,
            'pe_details':pe_info, 'findings':pe_find,'behaviors':hit_info,
            'urls':URLs,'ips':ip_addresses,'strings':strings, 'score':points,'errors':errors}

def analyze_file(path):
    p=Path(path)
    if not p.is_file(): raise ValueError('Select a regular file, not a folder.')
    if p.stat().st_size > 300*1024*1024:
        raise ValueError('Maximum input file size: 300 MB.')
    raw=p.read_bytes()
    outerkind=detect_type(raw[:512]); scanned=[]; skipped=[]; zip_info=[]
    if outerkind=='ZIP archive':
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            entries=z.infolist()
            if len(entries)>1500: raise ValueError('ZIP has more than 1500 entries; scan stopped.')
            zip_info=[f'Archive entries: {len(entries)}']
            for item in entries:
                if item.is_dir(): continue
                # MalwareBazaar samples are often ZIP-encrypted with 'infected'.
                # Only decrypt into memory; never write samples to disk or execute them.
                pwd = b'infected' if (item.flag_bits & 1) else None
                if item.file_size>55*1024*1024:
                    skipped.append(item.filename+' (over 55MB limit)'); continue
                # cap total decompression; no file is extracted to disk.
                if len(scanned)>=12:
                    skipped.append('Remaining entries skipped: 12 file scan limit');break
                filename=item.filename
                ext=Path(filename).suffix.lower()
                if ext not in EXECUTABLE_EXTS and ext not in {'.bin','.dat'}: continue
                # Ignore extreme decompression ratios to limit ZIP bomb risk.
                if item.file_size>2*1024*1024 and item.file_size/max(1,item.compress_size)>200:
                    skipped.append(filename+' (extreme compression ratio)');continue
                try:
                    with z.open(item, pwd=pwd) as f: data=f.read(55*1024*1024+1)
                    if len(data)>55*1024*1024:
                        skipped.append(filename+' (size limit)');continue
                    scanned.append(scan_executable(data, filename))
                except (RuntimeError, ValueError, EOFError, OSError, zipfile.BadZipFile) as exc:
                    skipped.append(filename+' (read error: '+str(exc)[:100]+')')
    else:
        if len(raw)>100*1024*1024:
            raise ValueError('Direct executables: maximum 100 MB supported.')
        scanned.append(scan_executable(raw,p.name))
    best=max(scanned,key=lambda x:x['score']) if scanned else None
    if not best: 
        level='UNKNOWN'; score=None
    else:
        score=best['score']; level='HIGH' if score>=55 else 'MEDIUM' if score>=22 else 'LOW'
    # A high score is not confirmed infection; low score does not imply clean.
    evidence=[]
    if best:
        for title,hits,weight in best['behaviors']:
            evidence.append(f'• {title}\n  Evidence: {", ".join(hits[:12])}')
        for desc,pts,proof in best['findings']:
            evidence.append(f'• {desc}\n  Evidence: {proof}')
    tech=['static_analyzer v6 — STATIC ANALYSIS','='*64,
          'Date: '+datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
          'File: '+p.name,'File Size: '+f'{len(raw):,} bytes', 'File Type: '+outerkind,
          'SHA-256 (Container): '+hashlib.sha256(raw).hexdigest(),
          'MD5 (Container): '+hashlib.md5(raw).hexdigest(),
          'Note: Inner executable hashes are different from the container ZIP hash.', '',
          *zip_info, 'Scanned Files: '+str(len(scanned)),
          'Skipped Files: '+str(len(skipped)),*['  '+s for s in skipped[:25]],'']
    for i, r in enumerate(scanned,1):
        tech.extend([f'[{i}] {r["name"]}','-'*58,
             'Header: '+r['type'],'Length: '+f'{r["size"]:,} bytes',
             'SHA-256 (Embedded File): '+r['sha256'], 'MD5: '+r['md5'],
             'Entropy (First 32 MB): '+f'{r["entropy"]:.3f}/8',
             'Heuristic Score: '+str(r['score'])+'/100','',
             'PE HEADER, SECTIONS, IMPORTS:',*(r['pe_details'] or ['No PE data found']),
             '','URL:',*(r['urls'] or ['None detected']),'','IP:',*(r['ips'] or ['None detected']),
             '','PRINTABLE STRINGS (First 100):',*(r['strings'] or ['None detected']),'',*r['errors'],''])
    verdict=['MALWARE ASSESSMENT','='*64,
             'TARGET FILE: '+(best['name'] if best else p.name),
             'RISK LEVEL: '+level,
             'HEURISTIC SCORE: '+(str(score)+'/100' if score is not None else 'Unknown'),
             'MALWARE FAMILY: UNKNOWN (no signature or verified threat intelligence match)',
             'CLASSIFICATION: Heuristic capability assessment based on observed APIs and strings',
             'ASSESSMENT NOTE: Зөвхөн статик шинжилгээний үр дүн тул халдвартай эсэхийг батлахгүй.', '',
             '1. BEHAVIOR INDICATORS',
             *(evidence or ['• Уг шалгуураар тодорхой сэжигтэй API/strings илрээгүй.']), '',
             '2. ANALYSIS SUMMARY']
    if not best:
        verdict.append('Архивын агуулгыг шинжилж чадаагүй. Эрсдэл тодорхойгүй.')
    elif score>=55:
        verdict.append('Олон хүчтэй индикатор илэрсэн. Ажиллуулахгүй, тусгаарласан судалгааны орчинд нэмэлт шинжилгээ хийнэ.')
    elif score>=22:
        verdict.append('Сэжигтэй чадавхууд илэрсэн. Эдгээр API-ийг хууль ёсны программ ч ашиглаж болно.')
    else:
        verdict.append('Энэ хязгаарлагдмал шинжилгээгээр хүчтэй индикатор цөөн илэрсэн; аюулгүй гэсэн үг биш.')
    verdict.extend(['','3. VERIFICATION STEPS','• Дотоод EXE-ийн SHA-256-г албан threat intelligence сан дахь бичлэгтэй харьцуул.',
       '• MalwareBazaar дээр family/tag байгаа бол зөвхөн hash-н баталгаатай таарсан бичлэгийг ашигла.',
       '• Offline tool нь malware family-г автоматаар баталгаажуулах мэдээллийн сантай холбогддоггүй.',
       '• Гаднах ZIP-ийн нэр, hash-ийг дотоод EXE-ийн нэр, hash-тай андуурч болохгүй.',
       '• Сэжигтэй файл ажиллуулах хэрэггүй. Энэ tool файлыг гүйцэтгэхгүй, диск рүү задлахгүй.',
       '','4. LIMITATIONS',
       '• PE parsing, import/strings танилт нь эвристик; anti-virus engine биш.',
       '• Packed/obfuscated файл API/strings-ээ нууж болно.',
       '• Өндөр оноо нь батлагдсан malware гэсэн үг биш, бага оноо нь аюулгүй гэсэн үг биш.',
       '• ZIP-д 12 файлыг 55MB/файл хүртэл санах ойд уншина. Нууц үгтэй ZIP-д infected-г туршина.',
       '• URL/IP илэрсэн нь өөрөө command-and-control болох нотолгоо биш.'])
    summary='\n'.join(verdict)
    full='\n'.join(tech)+'\n\n'+'='*64+'\n\n'+summary+'\n'
    return '\n'.join(tech),summary,full,level,best



def resource_path(relative):
    base = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent))
    return str(base / relative)

def write_error_log(detail):
    """Write diagnostics outside the installation folder (per-user access)."""
    import os
    local = os.environ.get('LOCALAPPDATA')
    directory = (Path(local) if local else Path.home()) / 'static_analyzer' / 'logs'
    try:
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / 'last_error.txt'
        target.write_text(datetime.now().isoformat(timespec='seconds') + '\n' + detail,
                          encoding='utf-8')
        return target
    except OSError:
        return Path('Unable to write diagnostic log')

class AnalyzerApp(tk.Tk):
    BG = '#0b1220'
    PANEL = '#111827'
    PANEL_2 = '#0f172a'
    GOLD = '#d4af37'
    GOLD_2 = '#f2d675'
    FG = '#f8fafc'
    MUTED = '#cbd5e1'
    TEXT_BG = '#0a0f1a'
    SUCCESS = '#22c55e'
    WARN = '#f59e0b'
    DANGER = '#ef4444'

    def __init__(self):
        super().__init__()
        self.title('static_analyzer')
        self.geometry('1380x860')
        self.minsize(980, 620)
        self.after(150, self._maximize_window)
        self.configure(bg=self.BG)
        self.path = None
        self.report = ''
        self.pathvar = tk.StringVar(value='No file selected')
        self.status = tk.StringVar(value='Offline • Read-only • Executables are never executed')
        self.risk = tk.StringVar(value='RISK LEVEL: —')
        self.family = tk.StringVar(value='MALWARE FAMILY: —')
        self._set_icon()
        self._build_ui()
        self.bind('<Escape>', lambda e: self.attributes('-fullscreen', False))

    def _maximize_window(self):
        """Start maximized on Windows while remaining resizable."""
        try:
            self.state('zoomed')
        except tk.TclError:
            # Window managers without the 'zoomed' state keep a normal window.
            try:
                self.geometry(f'{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0')
            except tk.TclError:
                pass

    def report_callback_exception(self, exception_type, exception, traceback_obj):
        """Surface GUI errors instead of silently failing."""
        report = ''.join(traceback.format_exception(exception_type, exception, traceback_obj))
        destination = write_error_log(report)
        try:
            messagebox.showerror('Application Error',
                                 'An unexpected error occurred.\nDetails saved to:\n' + str(destination))
        except Exception:
            pass

    def _set_icon(self):
        try:
            icon_path = resource_path('assets/app.ico')
            if Path(icon_path).exists():
                self.iconbitmap(icon_path)
        except Exception:
            try:
                png_path = resource_path('assets/app_icon.png')
                if Path(png_path).exists():
                    self._icon = tk.PhotoImage(file=png_path)
                    self.iconphoto(True, self._icon)
            except Exception:
                pass

    def _style_text(self, widget, font):
        widget.configure(
            wrap='word',
            bg=self.TEXT_BG,
            fg=self.FG,
            insertbackground=self.GOLD_2,
            selectbackground='#7c5c17',
            selectforeground=self.FG,
            relief='flat',
            borderwidth=0,
            padx=10,
            pady=10,
            font=font,
        )

    def _build_ui(self):
        outer = tk.Frame(self, bg=self.BG, padx=16, pady=14)
        outer.pack(fill='both', expand=True)

        header = tk.Frame(outer, bg=self.PANEL, highlightbackground=self.GOLD, highlightthickness=1)
        header.pack(fill='x', pady=(0, 12))
        tk.Label(header, text='static_analyzer', font=('Segoe UI', 24, 'bold'), bg=self.PANEL, fg=self.GOLD_2).pack(anchor='w', padx=16, pady=(14, 0))
        tk.Label(header, text='Unified Edition v6 • Midnight Gold Theme • Offline Static Analysis • EXE / DLL / ZIP / Mach-O',
                 font=('Segoe UI', 10), bg=self.PANEL, fg=self.MUTED).pack(anchor='w', padx=16, pady=(2, 14))

        toolbar = tk.Frame(outer, bg=self.BG)
        toolbar.pack(fill='x', pady=(0, 8))
        self.btn_choose = self._gold_button(toolbar, 'Choose File', self.choose)
        self.btn_choose.pack(side='left', padx=(0, 8))
        if sys.platform == 'darwin':
            self.btn_app = self._gold_button(toolbar, 'Choose macOS .app', self.choose_app)
            self.btn_app.pack(side='left', padx=(0, 8))
        self.run_btn = self._gold_button(toolbar, 'Start Analysis', self.run)
        self.run_btn.pack(side='left', padx=(0, 8))
        self.save_btn = self._gold_button(toolbar, 'Save TXT Report', self.save)
        self.save_btn.pack(side='left', padx=(0, 8))
        self.full_btn = self._gold_button(toolbar, 'Full Screen / Exit', self.togglefullscreen)
        self.full_btn.pack(side='left')

        info = tk.Frame(outer, bg=self.BG)
        info.pack(fill='x', pady=(0, 10))
        tk.Label(info, textvariable=self.pathvar, anchor='w', bg=self.BG, fg=self.FG, font=('Segoe UI', 10, 'bold')).pack(fill='x')
        tk.Label(info, textvariable=self.status, anchor='w', bg=self.BG, fg=self.MUTED, font=('Segoe UI', 9)).pack(fill='x', pady=(3, 4))
        badges = tk.Frame(info, bg=self.BG)
        badges.pack(fill='x')
        self.risk_lbl = tk.Label(badges, textvariable=self.risk, anchor='w', bg=self.BG, fg=self.GOLD_2, font=('Segoe UI', 16, 'bold'))
        self.risk_lbl.pack(side='left')
        self.family_lbl = tk.Label(badges, textvariable=self.family, anchor='w', bg=self.BG, fg=self.MUTED, font=('Segoe UI', 10, 'bold'))
        self.family_lbl.pack(side='left', padx=(16, 0))

        pane = tk.PanedWindow(outer, orient='horizontal', sashwidth=8, bg=self.BG, showhandle=False)
        pane.pack(fill='both', expand=True)

        left_wrap = tk.Frame(pane, bg=self.PANEL, highlightbackground=self.GOLD, highlightthickness=1)
        right_wrap = tk.Frame(pane, bg=self.PANEL_2, highlightbackground=self.GOLD, highlightthickness=1)
        pane.add(left_wrap, stretch='always', minsize=530)
        pane.add(right_wrap, stretch='always', minsize=360)

        tk.Label(left_wrap, text='1. STATIC ANALYSIS — PE / DLL / API / HASH', bg=self.PANEL, fg=self.GOLD_2, font=('Segoe UI', 12, 'bold')).pack(anchor='w', padx=12, pady=(10, 6))
        tk.Label(right_wrap, text='2. MALWARE ASSESSMENT / EVIDENCE', bg=self.PANEL_2, fg=self.GOLD_2, font=('Segoe UI', 12, 'bold')).pack(anchor='w', padx=12, pady=(10, 6))

        self.tech = scrolledtext.ScrolledText(left_wrap)
        self._style_text(self.tech, ('Consolas' if sys.platform == 'win32' else 'Menlo', 10))
        self.tech.pack(fill='both', expand=True, padx=10, pady=(0, 10))

        self.verdict = scrolledtext.ScrolledText(right_wrap)
        self._style_text(self.verdict, ('Consolas' if sys.platform == 'win32' else 'Menlo', 11))
        self.verdict.pack(fill='both', expand=True, padx=10, pady=(0, 10))

        footer = tk.Frame(outer, bg=self.PANEL)
        footer.pack(fill='x', pady=(10, 0))
        tk.Label(footer, text='Midnight Gold UI • Offline only • Read-only inspection • Do not execute suspicious samples',
                 bg=self.PANEL, fg=self.MUTED, font=('Segoe UI', 9)).pack(anchor='w', padx=12, pady=8)

        self.text(self.tech, 'Choose File → Start Analysis')
        self.text(self.verdict, 'Analysis findings will appear here.\n\nMalware family identification requires verified hash/signature evidence.')

    def _gold_button(self, parent, text, command):
        return tk.Button(parent, text=text, command=command,
                         bg=self.GOLD, fg='#111111', activebackground=self.GOLD_2,
                         activeforeground='#111111', relief='flat', bd=0,
                         padx=16, pady=8, font=('Segoe UI', 10, 'bold'), cursor='hand2')

    def togglefullscreen(self):
        self.attributes('-fullscreen', not self.attributes('-fullscreen'))

    @staticmethod
    def text(w, content):
        w.configure(state='normal')
        w.delete('1.0', 'end')
        w.insert('1.0', content)
        w.configure(state='disabled')

    def choose(self):
        f = filedialog.askopenfilename(title='Select an executable or ZIP for read-only inspection')
        if f:
            self.path = f
            self.pathvar.set(Path(f).name)
            self.report = ''
            self.risk.set('RISK LEVEL: —')
            self.family.set('MALWARE FAMILY: —')
            self.risk_lbl.configure(fg=self.GOLD_2)

    def choose_app(self):
        bundle = filedialog.askopenfilename(title='Select a macOS .app bundle', filetypes=[('macOS App Bundle', '*.app'), ('All Files', '*')])
        if not bundle:
            return
        try:
            exe = resolve_macos_bundle(bundle)
        except (ValueError, OSError, plistlib.InvalidFileException) as exc:
            messagebox.showerror('Invalid .app bundle', str(exc))
            return
        self.path = exe
        self.pathvar.set(Path(bundle).name + ' → ' + Path(exe).name)
        self.report = ''
        self.risk.set('RISK LEVEL: —')
        self.family.set('MALWARE FAMILY: —')
        self.risk_lbl.configure(fg=self.GOLD_2)

    def run(self):
        if not self.path:
            messagebox.showinfo('Choose File', 'Эхлээд файл сонгоно уу.')
            return
        self.run_btn.configure(state='disabled')
        self.status.set('Analyzing locally (do not execute sample)…')
        threading.Thread(target=self.worker, args=(self.path,), daemon=True).start()

    def worker(self, path):
        try:
            result = analyze_file(path)
        except Exception as exc:
            self.after(0, lambda msg=str(exc): self.fail(msg))
        else:
            self.after(0, lambda res=result: self.done(res))

    def fail(self, msg):
        self.run_btn.configure(state='normal')
        self.status.set('Analysis error')
        messagebox.showerror('Analysis failed', msg)

    def done(self, result):
        technical, summary, report, level, best = result
        self.report = report
        self.text(self.tech, technical)
        self.text(self.verdict, summary)
        score_txt = (str(best['score']) + '/100' if best else 'Unknown')
        self.risk.set('RISK LEVEL: ' + level + ' — ' + score_txt + ' (Heuristic)')
        self.family.set('MALWARE FAMILY: UNKNOWN — requires verified hash/signature match')
        self.status.set('Analysis complete • File not executed • ZIP not extracted to disk')
        self.run_btn.configure(state='normal')
        color = self.SUCCESS if level == 'LOW' else self.WARN if level == 'MEDIUM' else self.DANGER if level == 'HIGH' else self.GOLD_2
        self.risk_lbl.configure(fg=color)

    def save(self):
        if not self.report:
            messagebox.showinfo('No report', 'Эхлээд шинжилгээ хийнэ үү.')
            return
        f = filedialog.asksaveasfilename(
            title='Save technical + malware assessment TXT',
            defaultextension='.txt',
            initialfile=Path(self.path).stem + '_static_analysis_report.txt',
            filetypes=[('Text report', '*.txt')]
        )
        if f:
            Path(f).write_text(self.report, encoding='utf-8')
            self.status.set('Saved: ' + f)

if __name__ == '__main__':
    try:
        AnalyzerApp().mainloop()
    except Exception:
        detail = traceback.format_exc()
        logfile = write_error_log(detail)
        try:
            if sys.platform == 'win32':
                import ctypes
                ctypes.windll.user32.MessageBoxW(None,
                    'static_analyzer failed to start.\nError log: ' + str(logfile),
                    'static_analyzer - Startup Error', 0x10)
            else:
                print(detail, file=sys.stderr)
        except Exception:
            print(detail, file=sys.stderr)
        raise SystemExit(1)

