# -*- coding: utf-8 -*-
"""Offline Windows Prefetch reader with MAM (XPRESS Huffman) decompression on the ANALYSIS host.

Run this script on the ANALYSIS machine against copied .pf files (never run decompression via Add-Type on
a protected target host). Pure standard library; read-only on input files.

Exit codes:
  0 = all .pf files decoded (or read uncompressed) successfully
  2 = at least one .pf had a bad MAM header or decompression failure (see decode= and decode_failed summary)
  1 = input directory missing / bad arguments

Usage:
  python prefetch-mam-extract.py --input-dir <dir-with-pf> --out-dir <output-dir> [--vol-map "<PREFIX>=C:" ...]
"""
import os, sys, re, json, ctypes, argparse, datetime

VOL_PATTERN = re.compile(r'\\VOLUME\{[0-9a-fA-F-]+\}')


class Parser(argparse.ArgumentParser):
    def error(self, message):
        sys.stderr.write('argument error: %s\n' % message)
        sys.exit(1)


def load_ntdll_decompressor():
    ntdll = ctypes.windll.ntdll
    ntdll.RtlGetCompressionWorkSpaceSize.argtypes = [ctypes.c_ushort, ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong)]
    ntdll.RtlGetCompressionWorkSpaceSize.restype = ctypes.c_ulong
    ntdll.RtlDecompressBufferEx.argtypes = [
        ctypes.c_ushort, ctypes.c_void_p, ctypes.c_ulong,
        ctypes.c_char_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p,
    ]
    ntdll.RtlDecompressBufferEx.restype = ctypes.c_ulong

    def dec_mam(buf):
        if buf[:3] != b'MAM':
            return buf, 'uncompressed-or-other'
        if len(buf) < 8:
            return b'', 'short-header'
        fmt = buf[3]
        if fmt != 4:
            return b'', 'unsupported-format-0x%02x' % fmt
        expected = int.from_bytes(buf[4:8], 'little')
        if expected <= 0 or expected > 256 * 1024 * 1024:
            return b'', 'bad-expected-size'
        comp = buf[8:]
        ws, frag = ctypes.c_ulong(0), ctypes.c_ulong(0)
        st = ntdll.RtlGetCompressionWorkSpaceSize(ctypes.c_ushort(4), ctypes.byref(ws), ctypes.byref(frag))
        if st != 0:
            return b'', 'ws-error-0x%x' % st
        workspace = ctypes.create_string_buffer(ws.value)
        dst = ctypes.create_string_buffer(expected)
        final = ctypes.c_ulong(0)
        st = ntdll.RtlDecompressBufferEx(ctypes.c_ushort(4), dst, expected, comp, len(comp), ctypes.byref(final), workspace)
        if st != 0:
            return b'', 'decompress-error-0x%x' % st
        return dst.raw[:final.value], 'ok'
    return dec_mam


def extract_strings(raw, min_len=8):
    out = set()

    def keep_u16(arr):
        if len(arr) < min_len:
            return
        s = ''.join(arr)
        if '.exe' in s.lower() or VOL_PATTERN.search(s):
            out.add(s)

    cur = []
    for b in raw:
        if 32 <= b < 127:
            cur.append(chr(b))
        else:
            if len(cur) >= min_len:
                s = ''.join(cur)
                if '.exe' in s.lower() or VOL_PATTERN.search(s):
                    out.add(s)
            cur = []
    if len(cur) >= min_len:
        s = ''.join(cur)
        if '.exe' in s.lower() or VOL_PATTERN.search(s):
            out.add(s)

    # scan UTF-16LE at both even and odd alignments, flushing at loop end as well as at separators
    n = len(raw)
    for start in (0, 1):
        i = start
        u = []
        while i + 1 < n:
            b0, b1 = raw[i], raw[i + 1]
            if 32 <= b0 < 127 and b1 == 0:
                u.append(chr(b0))
            else:
                keep_u16(u)
                u = []
            i += 2
        keep_u16(u)
    return sorted(out)


def clean_path_string(s):
    m = re.search(r'(\\VOLUME\{[0-9a-fA-F-]+\}[^\x00]*|[A-Za-z]:\\[^\x00]*|\\\\\?\\[^\x00]+)', s)
    return m.group(1) if m else s


def main():
    ap = Parser()
    ap.add_argument('--input-dir', required=True)
    ap.add_argument('--out-dir', required=True)
    ap.add_argument('--vol-map', action='append', default=[], help='map VOL prefix to drive letter, e.g. "\\VOLUME{...}=C:"')
    ap.add_argument('--max-per-pf', type=int, default=80)
    args = ap.parse_args()

    if not os.path.isdir(args.input_dir):
        print('input-dir does not exist: %s' % args.input_dir, file=sys.stderr)
        return 1
    vol_map = {}
    for spec in args.vol_map:
        if '=' in spec:
            k, v = spec.split('=', 1)
            vol_map[k.upper()] = v.rstrip('\\')

    dec_mam = load_ntdll_decompressor() if os.name == 'nt' else None
    os.makedirs(args.out_dir, exist_ok=True)

    pf_files = sorted(f for f in os.listdir(args.input_dir) if f.lower().endswith('.pf'))
    report = []
    json_rows = []
    failed = 0
    for fn in pf_files:
        fp = os.path.join(args.input_dir, fn)
        raw_bytes = open(fp, 'rb').read()
        st_mtime = datetime.datetime.fromtimestamp(os.stat(fp).st_mtime).strftime('%Y-%m-%d %H:%M:%S')
        if raw_bytes[:3] == b'MAM':
            if dec_mam is None:
                dec, info = b'', 'mam-requires-windows-analysis-host'
            else:
                dec, info = dec_mam(raw_bytes)
        else:
            dec, info = raw_bytes, 'uncompressed-or-other'
        if info not in ('ok', 'uncompressed-or-other'):
            failed += 1
        paths = []
        for s in extract_strings(dec):
            p = clean_path_string(s)
            for vk, dv in vol_map.items():
                if p.upper().startswith(vk + '\\'):
                    p = dv + '\\' + p[len(vk) + 1:]
                    break
            up = p.upper()
            if not p.lower().endswith('.exe') and '.exe' not in p.lower():
                continue
            if (':\\WINDOWS\\SYSTEM32\\' in up or ':\\WINDOWS\\SYSWOW64\\' in up) and not any(t in up for t in ('SETUP', 'INSTALL', 'UNINST')):
                continue
            if p not in paths:
                paths.append(p)
        report.append('=== %s | mtime %s | decode=%s ===' % (fn, st_mtime, info))
        for p in paths[:args.max_per_pf]:
            report.append('   ' + p)
        json_rows.append({'file': fn, 'mtime': st_mtime, 'decode': info, 'exe_paths': paths[:args.max_per_pf]})

    summary_line = 'SUMMARY files=%d decode_failed=%d' % (len(pf_files), failed)
    report.append(summary_line)
    with open(os.path.join(args.out_dir, 'prefetch-paths.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(report) + '\n')
    with open(os.path.join(args.out_dir, 'prefetch-paths.json'), 'w', encoding='utf-8') as f:
        json.dump(json_rows, f, ensure_ascii=False, indent=2)
    print('processed %d .pf files, decode_failed=%d -> %s' % (len(pf_files), failed, args.out_dir))
    return 2 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
