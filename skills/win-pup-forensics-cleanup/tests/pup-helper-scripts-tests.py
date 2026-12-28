# -*- coding: utf-8 -*-
"""Offline fixture tests for prefetch-mam-extract.py, audit-pending-reboot.py, browser-downloads-extract.py."""
import os, sys, json, ctypes, shutil, sqlite3, tempfile, subprocess, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(os.path.dirname(HERE), 'scripts')


def run(script_name, *args):
    p = subprocess.run([sys.executable, '-X', 'utf8', os.path.join(SCRIPTS, script_name)] + list(args),
                       capture_output=True, timeout=60)
    return p.returncode, p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace')


def make_synth_mam(raw):
    """Compress raw bytes with Windows ntdll XPRESS Huffman (format 4) into a real MAM blob."""
    if os.name != 'nt':
        return None
    nt = ctypes.windll.ntdll
    nt.RtlGetCompressionWorkSpaceSize.argtypes = [ctypes.c_ushort, ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong)]
    nt.RtlGetCompressionWorkSpaceSize.restype = ctypes.c_ulong
    nt.RtlCompressBuffer.argtypes = [ctypes.c_ushort, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p]
    nt.RtlCompressBuffer.restype = ctypes.c_ulong
    ws, frag = ctypes.c_ulong(0), ctypes.c_ulong(0)
    if nt.RtlGetCompressionWorkSpaceSize(4, ctypes.byref(ws), ctypes.byref(frag)) != 0:
        return None
    work = ctypes.create_string_buffer(ws.value)
    out = ctypes.create_string_buffer(len(raw) + 1024)
    outlen = ctypes.c_ulong(0)
    st = nt.RtlCompressBuffer(4, raw, len(raw), out, len(out), 4096, ctypes.byref(outlen), work)
    if st != 0:
        return None
    return b'MAM\x04' + len(raw).to_bytes(4, 'little') + out.raw[:outlen.value]


def main():
    d = tempfile.mkdtemp(prefix='pup-helper-tests-')
    results = []

    def check(name, cond, detail=''):
        results.append((name, bool(cond)))
        print('%s %s %s' % ('PASS' if cond else 'FAIL', name, '' if cond else str(detail)[:500]))

    try:
        # ==================== 1. audit-pending-reboot.py ====================
        plan_path = os.path.join(d, 'plan.json')
        plan2_path = os.path.join(d, 'plan2.json')
        json.dump({'schemaVersion': 1, 'paths': [{'path': 'C:\\Program Files (x86)\\Foo', 'kind': 'directory'}]}, open(plan_path, 'w'))
        json.dump({'schemaVersion': 1, 'paths': [{'path': 'C:\\Users\\Tester\\AppData\\Roaming\\Bar', 'kind': 'directory'}]}, open(plan2_path, 'w'))
        rdir = os.path.join(d, 'r'); os.makedirs(rdir)
        res_file = os.path.join(rdir, 'results.json')

        json.dump({'results': [{'target': 'C:\\Program Files (x86)\\Foo\\bin\\a.dll', 'status': 'PENDING'},
                              {'target': 'C:\\Users\\Tester\\AppData\\Roaming\\Bar\\x.exe', 'status': 'PENDING'},
                              {'target': 'C:\\Program Files (x86)\\Foo\\keep.txt', 'status': 'PASS'}]}, open(res_file, 'w'))
        rc, out, err = run('audit-pending-reboot.py', '--plans', plan_path, plan2_path, '--results-dir', rdir, '--out', os.path.join(d, 'a1.txt'))
        check('audit-clean-pending-exit0', rc == 0 and 'VERDICT = PASS' in open(os.path.join(d, 'a1.txt')).read(), out + err)

        # escape via .. and forbidden substring (both must fail with rc=1)
        json.dump({'results': [{'target': 'C:\\Program Files (x86)\\Foo\\..\\..\\Windows\\evil.sys', 'status': 'PENDING'},
                              {'target': 'C:\\Program Files (x86)\\Foo\\WPS Office\\a.exe', 'status': 'PENDING'}]}, open(res_file, 'w'))
        rc, out, err = run('audit-pending-reboot.py', '--plans', plan_path, '--results-dir', rdir,
                           '--forbid-substring', 'wps office', '--out', os.path.join(d, 'a2.txt'))
        txt2 = open(os.path.join(d, 'a2.txt')).read()
        check('audit-dotdot-escape-and-forbidden-rejected', rc == 1 and 'VERDICT = FAIL' in txt2 and 'outside declared plan paths = 1' in txt2 and 'forbidden target/substring hits (within plan) = 1' in txt2, txt2)

        # false-green guards: missing dir / dir without results.json / no sources / missing pending-list -> rc=2
        rc1, _, _ = run('audit-pending-reboot.py', '--plans', plan_path, '--results-dir', os.path.join(d, 'no-such-dir'), '--out', os.path.join(d, 'am1.txt'))
        emptydir = os.path.join(d, 'empty-results'); os.makedirs(emptydir)
        rc2, _, _ = run('audit-pending-reboot.py', '--plans', plan_path, '--results-dir', emptydir, '--out', os.path.join(d, 'am2.txt'))
        rc3, _, _ = run('audit-pending-reboot.py', '--plans', plan_path, '--out', os.path.join(d, 'am3.txt'))
        rc4, _, _ = run('audit-pending-reboot.py', '--plans', plan_path, '--pending-list', os.path.join(d, 'no-list.txt'), '--out', os.path.join(d, 'am4.txt'))
        check('audit-missing-or-empty-inputs-never-pass', (rc1, rc2, rc3, rc4) == (2, 2, 2, 2), (rc1, rc2, rc3, rc4))

        # unsafe plan roots (drive root, bare C:, Windows root, Program Files root) -> rc=2
        bad_roots_rc = []
        for idx, bad_root in enumerate(['C:\\', 'C:', 'C:\\Windows', 'C:\\Program Files', 'relative\\dir']):
            bp = os.path.join(d, 'badplan%d.json' % idx)
            json.dump({'schemaVersion': 1, 'paths': [{'path': bad_root}]}, open(bp, 'w'))
            plist = os.path.join(d, 'pl.txt')
            with open(plist, 'w') as f: f.write('C:\\Windows\n')
            rc, _, _ = run('audit-pending-reboot.py', '--plans', bp, '--pending-list', plist, '--out', os.path.join(d, 'ab%d.txt' % idx))
            bad_roots_rc.append(rc)
        check('audit-broad-or-nonabsolute-plan-roots-rejected', bad_roots_rc == [2, 2, 2, 2, 2], bad_roots_rc)

        # exact Windows target + mixed prefixes/case/slashes via pending-list (BOM + blank lines + \??\ prefix)
        json.dump({'results': []}, open(res_file, 'w'))
        rc0, _, _ = run('audit-pending-reboot.py', '--plans', plan_path, '--results-dir', rdir, '--out', os.path.join(d, 'az.txt'))
        plist2 = os.path.join(d, 'pl2.txt')
        with open(plist2, 'w', encoding='utf-8-sig', newline='') as f:
            f.write('\n\\??\\c:/program files (x86)/foo/sub/..\\a.dll\n\n')
        rcmix, _, _ = run('audit-pending-reboot.py', '--plans', plan_path, '--pending-list', plist2, '--out', os.path.join(d, 'amix.txt'))
        with open(plist2, 'w', encoding='utf-8-sig') as f:
            f.write('C:\\Windows\n')
        rcwin, _, _ = run('audit-pending-reboot.py', '--plans', plan_path, '--pending-list', plist2, '--out', os.path.join(d, 'awin.txt'))
        # legitimate approved subdir under C:\Windows\Temp must NOT be false-flagged by built-in rules
        plan_temp = os.path.join(d, 'plan_temp.json')
        json.dump({'schemaVersion': 1, 'paths': [{'path': 'C:\\Windows\\Temp\\pup-case-123'}]}, open(plan_temp, 'w'))
        with open(plist2, 'w') as f:
            f.write('C:\\Windows\\Temp\\pup-case-123\\left.dll\n')
        rctemp, _, _ = run('audit-pending-reboot.py', '--plans', plan_temp, '--pending-list', plist2, '--out', os.path.join(d, 'atemp.txt'))
        check('audit-zero-pending-valid-mixed-prefix-and-temp-subdir-ok',
              rc0 == 0 and rcmix == 0 and rcwin == 1 and rctemp == 0, (rc0, rcmix, rcwin, rctemp))

        # ==================== 2. browser-downloads-extract.py ====================
        db_ok = os.path.join(d, 'History')
        con = sqlite3.connect(db_ok)
        con.execute('CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, total_bytes INTEGER, state INTEGER, tab_url TEXT)')
        us = int((datetime.datetime(2026, 12, 1, 3, 4, 5, tzinfo=datetime.timezone.utc).timestamp() + 11644473600) * 1000000)
        con.execute('INSERT INTO downloads (id, target_path, start_time, total_bytes, state, tab_url) VALUES (1, ?, ?, ?, ?, ?)',
                    ('C:\\dl\\FakeWeChat.exe', us, 12345, 1, 'https://promo.invalid/page'))
        con.execute('CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT)')
        # insert out of order (1 first, then 0) to prove ORDER BY chain_index is real
        con.execute('INSERT INTO downloads_url_chains VALUES (1, 1, ?)', ('https://mirror.invalid/final.exe',))
        con.execute('INSERT INTO downloads_url_chains VALUES (1, 0, ?)', ('https://cdn.invalid/dl/fake.exe?token=abc',))
        con.execute('CREATE TABLE urls (url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)')
        con.execute('INSERT INTO urls VALUES (?, ?, 1, ?)', ('https://example.invalid/help?ref=x', 'help', us))
        con.commit(); con.close()

        enc_db = os.path.join(d, '360History')
        open(enc_db, 'wb').write(b'\x25\xf5\xd9\xa0' + b'\x00' * 200)

        outdir1 = os.path.join(d, 'b-out')
        rc, out, err = run('browser-downloads-extract.py', '--db', db_ok, '--url-filter', 'ref=', '--out-dir', outdir1)
        j = json.load(open(os.path.join(outdir1, 'browser-downloads.json'), encoding='utf-8'))
        check('browser-sqlite-download-extract-and-chain-order',
              rc == 0 and len(j[0]['downloads']) == 1 and j[0]['downloads'][0]['url'] == 'https://cdn.invalid/dl/fake.exe?token=abc'
              and j[0]['downloads'][0]['url_chain'] == ['https://cdn.invalid/dl/fake.exe?token=abc', 'https://mirror.invalid/final.exe']
              and j[0]['downloads'][0]['start_utc'] == '2026-12-01T03:04:05Z' and len(j[0]['urls']) == 1,
              'rc=%d out=%s err=%s' % (rc, out, err))

        outdir2 = os.path.join(d, 'b-out2')
        rc, out, err = run('browser-downloads-extract.py', '--db', db_ok, '--db', enc_db, '--out-dir', outdir2)
        j2 = json.load(open(os.path.join(outdir2, 'browser-downloads.json'), encoding='utf-8'))
        st2 = [r['status'] for r in j2]
        check('browser-non-sqlite-flagged-not-as-empty',
              rc == 2 and st2 == ['ok', 'non-standard-sqlite'] and j2[1].get('head_hex_32', '').startswith('25f5d9a0') and len(j2[1]['downloads']) == 0,
              'rc=%d statuses=%s' % (rc, st2))

        # legacy schema: downloads.url fallback, no downloads_url_chains, no start_time, urls missing last_visit_time
        legacy_db = os.path.join(d, 'LegacyHistory')
        lc = sqlite3.connect(legacy_db)
        lc.execute('CREATE TABLE downloads (id INTEGER PRIMARY KEY, url TEXT, target_path TEXT)')
        lc.execute('INSERT INTO downloads VALUES (5, ?, ?)', ('https://legacy.invalid/a.exe', 'C:\\dl\\a.exe'))
        lc.execute('CREATE TABLE urls (url TEXT, visit_count INTEGER)')
        lc.execute('INSERT INTO urls VALUES (?, 3)', ('https://legacy.invalid/page',))
        lc.commit(); lc.close()
        outl = os.path.join(d, 'b-legacy')
        rcl, out, err = run('browser-downloads-extract.py', '--db', legacy_db, '--out-dir', outl)
        jl = json.load(open(os.path.join(outl, 'browser-downloads.json'), encoding='utf-8'))
        check('browser-legacy-schema-fallback-keeps-downloads',
              rcl == 0 and jl[0]['status'] == 'ok' and jl[0]['downloads'][0]['url'] == 'https://legacy.invalid/a.exe'
              and jl[0]['urls'][0]['url'] == 'https://legacy.invalid/page', (rcl, jl))

        # legacy chain table missing chain_index (uses rowid ordering), downloads missing start_time
        legacy2_db = os.path.join(d, 'Legacy2.db')
        l2 = sqlite3.connect(legacy2_db)
        l2.execute('CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT)')
        l2.execute('INSERT INTO downloads (id, target_path) VALUES (9, ?)', ('C:\\dl\\b.exe',))
        l2.execute('CREATE TABLE downloads_url_chains (id INTEGER, url TEXT)')
        l2.execute('INSERT INTO downloads_url_chains VALUES (9, ?)', ('https://legacy2.invalid/direct.exe',))
        l2.commit(); l2.close()
        outl2 = os.path.join(d, 'b-legacy2')
        rcl2, _, _ = run('browser-downloads-extract.py', '--db', legacy2_db, '--out-dir', outl2)
        jl2 = json.load(open(os.path.join(outl2, 'browser-downloads.json'), encoding='utf-8'))
        check('browser-chain-without-chain-index-uses-rowid',
              rcl2 == 0 and jl2[0]['downloads'][0]['url'] == 'https://legacy2.invalid/direct.exe', (rcl2, jl2))

        # real uncheckpointed WAL sidecar read while connection stays open
        wal_db = os.path.join(d, 'WalHistory.db')
        wc = sqlite3.connect(wal_db)
        wc.execute('PRAGMA journal_mode=WAL')
        wc.execute('PRAGMA wal_autocheckpoint=0')
        wc.execute('CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, url TEXT, start_time INTEGER)')
        wc.commit()
        wc.execute('INSERT INTO downloads (id, target_path, url) VALUES (77, ?, ?)', ('C:\\dl\\wal.exe', 'https://wal.invalid/wal.exe'))
        wc.commit()
        try:
            has_wal = os.path.exists(wal_db + '-wal') and os.path.getsize(wal_db + '-wal') > 0
            outw = os.path.join(d, 'b-wal')
            rcw, _, _ = run('browser-downloads-extract.py', '--db', wal_db, '--out-dir', outw)
            jw = json.load(open(os.path.join(outw, 'browser-downloads.json'), encoding='utf-8'))
            check('browser-uncheckpointed-wal-sidecar-read',
                  has_wal and rcw == 0 and len(jw[0]['downloads']) == 1 and jw[0]['downloads'][0]['url'] == 'https://wal.invalid/wal.exe',
                  'has_wal=%s rcw=%d jw=%s' % (has_wal, rcw, jw))
        finally:
            wc.close()

        # invalid regex -> rc=1; missing db file -> status missing-file and rc=2
        rcbad, _, _ = run('browser-downloads-extract.py', '--db', db_ok, '--url-filter', '([bad', '--out-dir', os.path.join(d, 'b-badre'))
        rcmiss, _, _ = run('browser-downloads-extract.py', '--db', os.path.join(d, 'no-such-db'), '--out-dir', os.path.join(d, 'b-miss'))
        check('browser-bad-regex-rc1-and-missing-db-rc2', rcbad == 1 and rcmiss == 2, (rcbad, rcmiss))

        # ==================== 3. prefetch-mam-extract.py ====================
        # synthetic uncompressed + MAM-compressed positive fixtures (deterministic on Windows, no Prefetch ACL needed)
        pfin = os.path.join(d, 'pf-in'); os.makedirs(pfin)
        vol = '\\VOLUME{11111111-2222-3333-4444-555555555555}'
        u_payload = (vol + '\\USERS\\X\\APPDATA\\LOCAL\\TEMP\\CR_ABC.TMP\\SETUP.EXE').encode('utf-16-le') + b'\x00\x00'
        # prefix 1 byte (odd offset) for a second UTF-16LE path to prove offset 0/1 scanning works
        odd_payload = b'\x01' + 'C:\\Tools\\OddInstaller.exe'.encode('utf-16-le') + b'\x00\x00'
        a_payload = b'C:\\Windows\\System32\\notepad.exe\x00C:\\Windows\\System32\\SETUP.EXE\x00' + b'C:\\Tools\\Tail.exe'  # EOF string flush check (no trailing NUL)
        raw_content = b'SCCA' + b'\x00' * 64 + u_payload + odd_payload + a_payload
        blob_mam = make_synth_mam(raw_content)
        open(os.path.join(pfin, 'RAW_SAMPLE.pf'), 'wb').write(raw_content)
        if blob_mam:
            open(os.path.join(pfin, 'SYNTH_MAM-12345678.pf'), 'wb').write(blob_mam)

        pfout = os.path.join(d, 'pf-out')
        rc, out, err = run('prefetch-mam-extract.py', '--input-dir', pfin, '--out-dir', pfout, '--vol-map', vol + '=C:')
        pj = {r['file']: r for r in json.load(open(os.path.join(pfout, 'prefetch-paths.json'), encoding='utf-8'))}

        def has_path(row, want_lower):
            return any(want_lower == p.lower() for p in row['exe_paths'])

        raw_row = pj.get('RAW_SAMPLE.pf', {})
        check('prefetch-uncompressed-volmap-odd-offset-noise-filter-and-eof-flush',
              rc == 0 and raw_row.get('decode') == 'uncompressed-or-other'
              and has_path(raw_row, 'c:\\users\\x\\appdata\\local\\temp\\cr_abc.tmp\\setup.exe')
              and has_path(raw_row, 'c:\\tools\\oddinstaller.exe')
              and not has_path(raw_row, 'c:\\windows\\system32\\notepad.exe')
              and has_path(raw_row, 'c:\\windows\\system32\\setup.exe')
              and has_path(raw_row, 'c:\\tools\\tail.exe'),
              json.dumps(pj, ensure_ascii=False)[:400])

        if blob_mam:
            mam_row = pj.get('SYNTH_MAM-12345678.pf', {})
            check('prefetch-synthetic-real-mam-decode-ok',
                  mam_row.get('decode') == 'ok' and has_path(mam_row, 'c:\\users\\x\\appdata\\local\\temp\\cr_abc.tmp\\setup.exe')
                  and has_path(mam_row, 'c:\\tools\\oddinstaller.exe'),
                  json.dumps(mam_row))
        else:
            check('prefetch-synthetic-real-mam-decode-ok', False, 'failed to synthesize MAM via RtlCompressBuffer')

        # broken MAM headers / corrupt bodies -> rc=2 and decode_failed summary
        badin = os.path.join(d, 'pf-bad-in'); os.makedirs(badin)
        open(os.path.join(badin, 'BADBODY.pf'), 'wb').write(b'MAM\x04' + (100).to_bytes(4, 'little') + b'garbage-body-bytes')
        open(os.path.join(badin, 'SHORT.pf'), 'wb').write(b'MAM\x04\x64')
        open(os.path.join(badin, 'FMT3.pf'), 'wb').write(b'MAM\x03' + (100).to_bytes(4, 'little') + b'00')
        badout = os.path.join(d, 'pf-bad-out')
        rcb, outb, _ = run('prefetch-mam-extract.py', '--input-dir', badin, '--out-dir', badout)
        jbad = json.load(open(os.path.join(badout, 'prefetch-paths.json'), encoding='utf-8'))
        txtbad = open(os.path.join(badout, 'prefetch-paths.txt'), encoding='utf-8').read()
        decodes = sorted(r['decode'] for r in jbad)
        check('prefetch-bad-mam-files-return-rc2-and-failed-count',
              rcb == 2 and len(jbad) == 3 and all(d not in ('ok', 'uncompressed-or-other') for d in decodes)
              and 'SUMMARY files=3 decode_failed=3' in txtbad and 'decode_failed=3' in outb,
              'rc=%d decodes=%s' % (rcb, decodes))

    finally:
        shutil.rmtree(d, ignore_errors=True)

    fails = [n for n, ok in results if not ok]
    print('helper tests: %d passed, %d failed' % (len(results) - len(fails), len(fails)))
    return 1 if fails else 0


if __name__ == '__main__':
    raise SystemExit(main())
