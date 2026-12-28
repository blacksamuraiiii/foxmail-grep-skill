# -*- coding: utf-8 -*-
"""Offline Chromium-family History extractor (downloads, download URLs, filtered visited URLs).

Read-only on original DB: works on temporary copies of the DB and -wal/-shm sidecars (copied one by one,
NOT an atomic snapshot — capture a consistent copy first if the browser is still writing).
Non-standard file headers (first 16 bytes != b"SQLite format 3\\0", e.g. proprietary encrypted containers)
are reported explicitly as `non-standard-sqlite` with the first 32 bytes hex, never as "0 downloads".

Exit codes:
  0 = all supplied databases parsed (missing optional columns appear in `warnings` without failing exit code)
  1 = bad arguments (argparse usage error, invalid --url-filter regex) or output failure
  2 = coverage incomplete: missing DB, non-standard/encrypted header, or downloads/urls query execution failure
      (on urls query failure, already-parsed downloads are still written to JSON/TXT for inspection)
"""
import os, sys, re, json, shutil, sqlite3, argparse, datetime, pathlib

SQLITE_MAGIC = b'SQLite format 3\x00'
EPOCH_DELTA_SEC = 11644473600  # 1601-01-01 UTC -> 1970-01-01 UTC


class Parser(argparse.ArgumentParser):
    def error(self, message):
        sys.stderr.write('argument error: %s\n' % message)
        sys.exit(1)


def chrome_time_iso(us):
    if not us:
        return ''
    try:
        dt = datetime.datetime.fromtimestamp(us / 1_000_000.0 - EPOCH_DELTA_SEC, tz=datetime.timezone.utc)
        return dt.strftime('%Y-%m-%dT%H:%M:%SZ')
    except Exception:
        return 'RAW:%s' % us


def extract_db(db_path, work_dir, compiled_filter=None, top_urls=200):
    head = open(db_path, 'rb').read(32)
    if head[:16] != SQLITE_MAGIC:
        return {
            'db': db_path, 'status': 'non-standard-sqlite',
            'head_hex_32': head.hex(), 'downloads': [], 'urls': [], 'warnings': [],
            'note': 'file header is not SQLite format 3 (proprietary/encrypted container); do not report as 0 downloads',
        }
    base_name = os.path.basename(db_path)
    stem = base_name[:-3] if base_name.lower().endswith('.db') else base_name
    tmp_db = os.path.join(work_dir, 'work-%s-%s.db' % (stem, hashlib8(db_path)))
    try:
        shutil.copyfile(db_path, tmp_db)
        for ext in ('-wal', '-shm'):
            if os.path.exists(db_path + ext):
                shutil.copyfile(db_path + ext, tmp_db + ext)
        uri = pathlib.Path(tmp_db).as_uri() + '?mode=ro'
        con = sqlite3.connect(uri, uri=True)
        try:
            cur = con.cursor()
            tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            downloads, warnings = [], []
            if 'downloads' in tables:
                try:
                    cols = [r[1] for r in cur.execute('PRAGMA table_info(downloads)').fetchall()]
                    want = [c for c in ('id', 'url', 'target_path', 'current_path', 'start_time', 'end_time',
                                        'total_bytes', 'received_bytes', 'state', 'tab_url', 'tab_referrer_url',
                                        'site_url', 'tab_title') if c in cols]
                    if not want:
                        raise RuntimeError('downloads table has no usable columns')
                    urlmap = {}
                    if 'downloads_url_chains' in tables:
                        ccols = {r[1] for r in cur.execute('PRAGMA table_info(downloads_url_chains)').fetchall()}
                        if {'id', 'url'} <= ccols:
                            ordcol = 'chain_index' if 'chain_index' in ccols else 'rowid'
                            q = 'SELECT id, %s AS chain_index, url FROM downloads_url_chains ORDER BY id, %s' % (ordcol, ordcol)
                            cur.execute(q)
                            for did, cidx, u in cur.fetchall():
                                if did is not None and u:
                                    urlmap.setdefault(did, []).append((cidx if cidx is not None else 0, u))
                        else:
                            warnings.append('downloads_url_chains lacks id/url columns; url fallback used where available')
                    order = ' ORDER BY start_time DESC' if 'start_time' in cols else ''
                    cur.execute('SELECT %s FROM downloads%s' % (', '.join('"%s"' % c for c in want), order))
                    for r in cur.fetchall():
                        rd = dict(zip(want, r))
                        chain = [u for _, u in sorted(urlmap.get(rd.get('id'), []), key=lambda t: t[0])]
                        if not chain and rd.get('url'):
                            chain = [rd['url']]
                        downloads.append({
                            'start_utc': chrome_time_iso(rd.get('start_time')),
                            'end_utc': chrome_time_iso(rd.get('end_time')),
                            'url': chain[0] if chain else '',
                            'url_chain': chain,
                            'target_path': rd.get('target_path') or rd.get('current_path') or '',
                            'total_bytes': rd.get('total_bytes'),
                            'state': rd.get('state'),
                            'tab_url': rd.get('tab_url') or '',
                            'tab_referrer_url': rd.get('tab_referrer_url') or rd.get('site_url') or '',
                        })
                except Exception as ex:
                    warnings.append('downloads query failed: %s' % ex)
                    return {'db': db_path, 'status': 'parse-error', 'error': str(ex),
                            'downloads': [], 'urls': [], 'warnings': warnings}
            else:
                warnings.append('no downloads table in database')

            visited = []
            urls_exec_error = False
            if 'urls' in tables:
                try:
                    ucols = [r[1] for r in cur.execute('PRAGMA table_info(urls)').fetchall()]
                    sel = [c for c in ('url', 'title', 'visit_count', 'last_visit_time') if c in ucols]
                    if 'url' in sel:
                        order = ' ORDER BY last_visit_time DESC' if 'last_visit_time' in ucols else ''
                        cur.execute('SELECT %s FROM urls%s LIMIT ?' % (', '.join(sel), order), (top_urls * 5,))
                        cnt = 0
                        for tup in cur.fetchall():
                            d = dict(zip(sel, tup))
                            u = d.get('url') or ''
                            if compiled_filter and not compiled_filter.search(u):
                                continue
                            visited.append({
                                'last_visit_utc': chrome_time_iso(d.get('last_visit_time')),
                                'visit_count': d.get('visit_count') or 0,
                                'url': u, 'title': d.get('title') or '',
                            })
                            cnt += 1
                            if cnt >= top_urls:
                                break
                    else:
                        warnings.append('urls table lacks url column; visited URLs skipped')
                except Exception as ex:
                    urls_exec_error = True
                    warnings.append('urls query failed (downloads preserved, coverage incomplete): %s' % ex)
            st = 'urls-query-error' if urls_exec_error else 'ok'
            return {'db': db_path, 'status': st, 'downloads': downloads, 'urls': visited, 'warnings': warnings}
        finally:
            con.close()
    except Exception as ex:
        return {'db': db_path, 'status': 'parse-error', 'error': str(ex), 'downloads': [], 'urls': [], 'warnings': []}
    finally:
        for ext in ('', '-wal', '-shm'):
            p = tmp_db + ext
            if os.path.exists(p):
                try: os.remove(p)
                except OSError: pass


def hashlib8(s):
    import hashlib
    return hashlib.sha256(s.encode('utf-8')).hexdigest()[:8]


def main():
    ap = Parser()
    ap.add_argument('--db', action='append', required=True, help='path to one History DB (repeatable)')
    ap.add_argument('--out-dir', required=True)
    ap.add_argument('--url-filter', default='', help='regex filter applied to visited URLs (e.g. download|setup|gdt)')
    ap.add_argument('--top-urls', type=int, default=200)
    args = ap.parse_args()

    compiled_filter = None
    if args.url_filter:
        try:
            compiled_filter = re.compile(args.url_filter, re.I)
        except re.error as ex:
            print('invalid --url-filter regex: %s' % ex, file=sys.stderr)
            return 1

    os.makedirs(args.out_dir, exist_ok=True)
    import tempfile
    work = tempfile.mkdtemp(prefix='hist-extract-')
    rows = []
    try:
        for db in args.db:
            if not os.path.isfile(db):
                rows.append({'db': db, 'status': 'missing-file', 'downloads': [], 'urls': [], 'warnings': []})
            else:
                rows.append(extract_db(db, work, compiled_filter, args.top_urls))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    txt = []
    any_partial = False
    for r in rows:
        if r['status'] not in ('ok', 'urls-query-error'):
            any_partial = True
            txt.append('=== %s : %s %s ===' % (r['db'], r['status'], r.get('head_hex_32', r.get('error', ''))))
            txt.append('   NOTE: %s' % r.get('note', 'database not parsed or missing; coverage incomplete'))
            continue
        if r['status'] != 'ok':
            any_partial = True
        txt.append('=== %s : %s (downloads=%d, urls=%d) ===' % (r['db'], r['status'], len(r['downloads']), len(r['urls'])))
        for w in r.get('warnings', []):
            txt.append('  WARN: %s' % w)
        for d in r['downloads']:
            chain_s = ' -> '.join(d.get('url_chain') or []) if len(d.get('url_chain') or []) > 1 else ''
            txt.append('  DL %s | state=%s | bytes=%s | url=%s | tab=%s | ref=%s | path=%s%s' % (
                d['start_utc'], d['state'], d['total_bytes'], d['url'], d['tab_url'], d['tab_referrer_url'], d['target_path'],
                (' | chain=' + chain_s) if chain_s else ''))
        if r['urls']:
            txt.append('  -- visited URLs (%d) --' % len(r['urls']))
            for u in r['urls']:
                txt.append('  URL %s | visits=%s | %s | %s' % (u['last_visit_utc'], u['visit_count'], u['url'], u['title'][:60]))
    with open(os.path.join(args.out_dir, 'browser-downloads.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(txt) + ('\n' if txt else ''))
    with open(os.path.join(args.out_dir, 'browser-downloads.json'), 'w', encoding='utf-8') as f:
        json.dump(rows, f, ensure_ascii=False, indent=2)
    print('databases=%d partial_or_failed=%s -> %s' % (len(rows), any_partial, args.out_dir))
    return 2 if any_partial else 0


if __name__ == '__main__':
    raise SystemExit(main())
