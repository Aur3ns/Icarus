#!/usr/bin/env python3
"""
Polymorphic build — each binary is unique.

Randomizes: XOR key, junk section, string tables.
Targets: linux, macos, windows. Linux supports cross-arch.

Usage:
    python3 build.py                              # Linux x86_64 native
    python3 build.py --arch arm                   # Linux ARM (cross)
    python3 build.py --arch aarch64               # Linux AARCH64 (cross)
    python3 build.py --arch mips                  # Linux MIPS (cross)
    python3 build.py --target macos               # macOS native
    python3 build.py --target windows             # Windows x64 (mingw cross)
    python3 build.py --target windows --arch i686  # Windows x86 (mingw cross)
    python3 build.py --debug                      # Debug build (no strip)
    python3 build.py --all                        # Build all available targets
"""

import argparse
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

OLD_XK = 0x5A

LINUX_CROSS = {
    'x86_64':  {'cc': 'gcc',                          'strip': 'strip'},
    'i686':    {'cc': 'i686-linux-gnu-gcc',            'strip': 'i686-linux-gnu-strip'},
    'arm':     {'cc': 'arm-linux-gnueabihf-gcc',       'strip': 'arm-linux-gnueabihf-strip'},
    'aarch64': {'cc': 'aarch64-linux-gnu-gcc',         'strip': 'aarch64-linux-gnu-strip'},
    'mips':    {'cc': 'mips-linux-gnu-gcc',            'strip': 'mips-linux-gnu-strip'},
    'mipsel':  {'cc': 'mipsel-linux-gnu-gcc',          'strip': 'mipsel-linux-gnu-strip'},
}

WIN_CROSS = {
    'x86_64': {'cc': 'x86_64-w64-mingw32-gcc',  'strip': 'x86_64-w64-mingw32-strip'},
    'i686':   {'cc': 'i686-w64-mingw32-gcc',     'strip': 'i686-w64-mingw32-strip'},
}


def random_xk():
    while True:
        k = secrets.randbelow(255) + 1
        if k != OLD_XK:
            return k


def patch_source(src, new_xk):
    patched = src.replace(f'#define XK 0x{OLD_XK:02X}', f'#define XK 0x{new_xk:02X}')
    pattern = re.compile(
        r'(static const unsigned char _s_\w+\[\] = \{)\n((?:\s+0x[0-9a-fA-F]{2},?\s*)+)\n(\};)',
        re.MULTILINE
    )
    def replacer(m):
        header, body, footer = m.group(1), m.group(2), m.group(3)
        hex_vals = re.findall(r'0x([0-9a-fA-F]{2})', body)
        new_vals = [f'0x{int(h, 16) ^ OLD_XK ^ new_xk:02x}' for h in hex_vals]
        lines = [f'    {", ".join(new_vals[i:i+12])}' for i in range(0, len(new_vals), 12)]
        return header + '\n' + ',\n'.join(lines) + '\n' + footer
    return pattern.sub(replacer, patched)


def add_junk_section(binary_path):
    junk = secrets.token_bytes(secrets.randbelow(512) + 256)
    with open(binary_path, 'ab') as f:
        f.write(junk)


def build(target, arch, debug, output):
    src_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'icarus.c')
    with open(src_path, 'r') as f:
        src = f.read()

    new_xk = random_xk()
    patched = patch_source(src, new_xk)

    with tempfile.NamedTemporaryFile(mode='w', suffix='.c', delete=False) as tmp:
        tmp.write(patched)
        tmp_path = tmp.name

    try:
        cflags = ['-Wall', '-Wextra', '-O2', '-D_FORTIFY_SOURCE=2', '-fPIE', '-fvisibility=hidden']
        ldflags = []
        strip_cmd = 'strip'

        if target == 'linux':
            toolchain = LINUX_CROSS.get(arch, LINUX_CROSS['x86_64'])
            cc = os.environ.get('CC', toolchain['cc'])
            strip_cmd = toolchain['strip']
            ldflags = ['-lcrypto', '-ldl', '-lz', '-lm', '-pie']
            if not output:
                output = f'icarus-linux-{arch}'

        elif target == 'macos':
            cc = os.environ.get('CC', 'cc')
            strip_cmd = 'strip'
            ldflags = ['-lcrypto', '-lz', '-pie']
            if not output:
                output = 'icarus-macos'

        elif target == 'windows':
            toolchain = WIN_CROSS.get(arch, WIN_CROSS['x86_64'])
            cc = os.environ.get('CC', toolchain['cc'])
            strip_cmd = toolchain['strip']
            ldflags = ['-lcrypto', '-lz', '-lws2_32', '-static']
            if not output:
                output = f'icarus-win-{arch}.exe'

        if debug:
            cflags.append('-g')

        cmd = [cc] + cflags + ['-o', output, tmp_path] + ldflags
        label = f'{target}/{arch}'
        print(f'[*] XOR key: 0x{new_xk:02X}  target: {label}')
        print(f'[*] {" ".join(cmd)}')

        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            print(f'[-] {label} build failed:\n{result.stderr}', file=sys.stderr)
            return False

        if result.stderr.strip():
            for line in result.stderr.strip().split('\n'):
                if 'warning' in line.lower():
                    print(f'[!] {line}')

        if not debug:
            subprocess.run([strip_cmd, '-s', output], capture_output=True)
            add_junk_section(output)

        size = os.path.getsize(output)
        print(f'[+] {label}: {output} ({size} bytes)\n')
        return True
    finally:
        os.unlink(tmp_path)


def build_all(debug):
    results = {}
    for arch in LINUX_CROSS:
        if shutil.which(LINUX_CROSS[arch]['cc']):
            ok = build('linux', arch, debug, None)
            results[f'linux/{arch}'] = ok
        else:
            print(f'[~] linux/{arch}: {LINUX_CROSS[arch]["cc"]} not found, skipped')
            results[f'linux/{arch}'] = None

    for arch in WIN_CROSS:
        if shutil.which(WIN_CROSS[arch]['cc']):
            ok = build('windows', arch, debug, None)
            results[f'windows/{arch}'] = ok
        else:
            print(f'[~] windows/{arch}: {WIN_CROSS[arch]["cc"]} not found, skipped')
            results[f'windows/{arch}'] = None

    if sys.platform == 'darwin':
        ok = build('macos', 'x86_64', debug, None)
        results['macos/native'] = ok

    print('=== Summary ===')
    for label, ok in results.items():
        status = '[+] OK' if ok else ('[-] FAIL' if ok is False else '[~] SKIP')
        print(f'  {status}  {label}')
    return all(v is not False for v in results.values())


def main():
    ap = argparse.ArgumentParser(description='Polymorphic Icarus build')
    ap.add_argument('--target', choices=['linux', 'macos', 'windows'], default='linux')
    ap.add_argument('--arch', default='x86_64',
                    help='Architecture (linux: x86_64/i686/arm/aarch64/mips/mipsel, '
                         'windows: x86_64/i686)')
    ap.add_argument('--debug', action='store_true')
    ap.add_argument('-o', '--output', help='Output binary name')
    ap.add_argument('--all', action='store_true', help='Build all available targets')
    args = ap.parse_args()

    if args.all:
        sys.exit(0 if build_all(args.debug) else 1)
    else:
        sys.exit(0 if build(args.target, args.arch, args.debug, args.output) else 1)


if __name__ == '__main__':
    main()
