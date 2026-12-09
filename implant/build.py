#!/usr/bin/env python3
"""
Polymorphic build — each binary is unique.

Randomizes: XOR key, junk section, section names.
Targets: linux, macos, windows (cross-compile via mingw).

Usage:
    python3 build.py                    # Linux native
    python3 build.py --target macos     # macOS native
    python3 build.py --target windows   # Cross-compile via x86_64-w64-mingw32-gcc
    python3 build.py --debug            # Debug build (no strip)
"""

import argparse
import os
import re
import secrets
import struct
import subprocess
import sys
import tempfile

OLD_XK = 0x5A

def random_xk():
    while True:
        k = secrets.randbelow(255) + 1
        if k != OLD_XK:
            return k

def re_xor_bytes(match, old_key, new_key):
    hex_vals = re.findall(r'0x([0-9a-fA-F]{2})', match.group(0))
    new_vals = []
    for h in hex_vals:
        b = int(h, 16) ^ old_key ^ new_key
        new_vals.append(f'0x{b:02x}')
    lines = []
    for i in range(0, len(new_vals), 12):
        chunk = ', '.join(new_vals[i:i+12])
        lines.append(f'    {chunk}')
    return ',\n'.join(lines)

def patch_source(src, new_xk):
    patched = src.replace(f'#define XK 0x{OLD_XK:02X}', f'#define XK 0x{new_xk:02X}')
    pattern = re.compile(
        r'(static const unsigned char _s_\w+\[\] = \{)\n((?:\s+0x[0-9a-fA-F]{2},?\s*)+)\n(\};)',
        re.MULTILINE
    )
    def replacer(m):
        header = m.group(1)
        body = m.group(2)
        footer = m.group(3)
        hex_vals = re.findall(r'0x([0-9a-fA-F]{2})', body)
        new_vals = []
        for h in hex_vals:
            b = int(h, 16) ^ OLD_XK ^ new_xk
            new_vals.append(f'0x{b:02x}')
        lines = []
        for i in range(0, len(new_vals), 12):
            chunk = ', '.join(new_vals[i:i+12])
            lines.append(f'    {chunk}')
        return header + '\n' + ',\n'.join(lines) + '\n' + footer
    patched = pattern.sub(replacer, patched)
    return patched

def add_junk_section(binary_path):
    junk = secrets.token_bytes(secrets.randbelow(512) + 256)
    with open(binary_path, 'ab') as f:
        f.write(junk)

def build(target, debug, output):
    src_path = os.path.join(os.path.dirname(__file__), 'icarus.c')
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

        if target == 'linux':
            cc = os.environ.get('CC', 'gcc')
            ldflags = ['-lcrypto', '-ldl', '-lz', '-lm', '-pie']
            if not output:
                output = 'icarus'
        elif target == 'macos':
            cc = os.environ.get('CC', 'cc')
            ldflags = ['-lcrypto', '-lz', '-pie']
            cflags.append('-D__APPLE__') if '__APPLE__' not in patched else None
            if not output:
                output = 'icarus'
        elif target == 'windows':
            cc = os.environ.get('CC', 'x86_64-w64-mingw32-gcc')
            ldflags = ['-lcrypto', '-lz', '-lws2_32', '-static']
            if not output:
                output = 'icarus.exe'

        if debug:
            cflags.append('-g')

        cmd = [cc] + cflags + ['-o', output, tmp_path] + ldflags
        print(f'[*] XOR key: 0x{new_xk:02X}')
        print(f'[*] Target: {target}')
        print(f'[*] {" ".join(cmd)}')

        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            print(f'[-] Build failed:\n{result.stderr}', file=sys.stderr)
            return False

        if result.stderr.strip():
            print(f'[!] Warnings:\n{result.stderr}')

        if not debug:
            strip_cmd = 'strip' if target != 'windows' else 'x86_64-w64-mingw32-strip'
            subprocess.run([strip_cmd, '-s', output], capture_output=True)
            add_junk_section(output)

        size = os.path.getsize(output)
        print(f'[+] Built: {output} ({size} bytes)')
        return True
    finally:
        os.unlink(tmp_path)

def main():
    ap = argparse.ArgumentParser(description='Polymorphic Icarus build')
    ap.add_argument('--target', choices=['linux', 'macos', 'windows'], default='linux')
    ap.add_argument('--debug', action='store_true')
    ap.add_argument('-o', '--output', help='Output binary name')
    args = ap.parse_args()
    sys.exit(0 if build(args.target, args.debug, args.output) else 1)

if __name__ == '__main__':
    main()
