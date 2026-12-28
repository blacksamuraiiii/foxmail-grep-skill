# -*- coding: utf-8 -*-
"""Audit pending reboot-deletion paths against declared plan.json paths before reboot.

Reads PENDING targets from results.json files (status == 'PENDING') and/or a plain-text
--pending-list (one target path per line, e.g. exported from PendingFileRenameOperations
source entries after stripping '\\??\\'). Does not read the live registry itself.

Exit codes:
  0 = at least one non-empty pending source was read and 0 paths are out of plan / forbidden
      (a valid results.json with zero PENDING entries is a legitimate 0-pending PASS)
  1 = one or more pending paths are outside declared plan roots or hit forbidden targets/substrings
  2 = input/parameter error (missing/unreadable input, zero results.json found, unsafe plan root)
"""
import os, sys, json, re, argparse, ntpath

BROAD_ROOT_RES = [
    re.compile(r'^[a-z]:$'),
    re.compile(r'^[a-z]:\\windows(\\(system32|syswow64|temp))?$'),
    re.compile(r'^[a-z]:\\(program files|program files \(x86\)|programdata|users)$'),
    re.compile(r'^\\\\[^\\]+\\[^\\]+$'),
]
# exact directory targets that should never be reboot-deleted even if a root somehow overlaps
EXACT_FORBIDDEN_RES = [
    re.compile(r'(^|\\)windows(\.)?$'),          # e.g. C:\Windows or ...\Windows.
    re.compile(r'(^|\\)system32$'),
    re.compile(r'(^|\\)syswow64$'),
    re.compile(r'windowsapps'),
]


class Parser(argparse.ArgumentParser):
    def error(self, message):
        sys.stderr.write('argument error: %s\n' % message)
        sys.exit(2)


def norm(p):
    p = str(p).strip()
    if p.lower().startswith('\\??\\'):
        p = p[4:]
    # ntpath.normpath resolves '..' segments with Windows path semantics (prevent prefix-check bypass via '..\\')
    return ntpath.normpath(p).rstrip('\\').lower()


def validate_root(r):
    if not r:
        return 'empty root'
    if not (re.match(r'^[a-z]:\\', r) or re.match(r'^\\\\[^\\]+\\[^\\]+\\.+', r)):
        return 'not a specific absolute directory (drive/share roots not allowed): %r' % r
    for pat in BROAD_ROOT_RES:
        if pat.search(r):
            return 'broad system root not allowed as plan root: %r' % r
    return None


def main():
    ap = Parser()
    ap.add_argument('--plans', nargs='+', required=True, help='one or more plan.json files whose paths[*].path are the approved roots')
    ap.add_argument('--results-dir', default='', help='directory searched recursively for results.json containing PENDING entries')
    ap.add_argument('--pending-list', default='', help='text file with one pending source path per line')
    ap.add_argument('--forbid-substring', action='append', default=[], help='additional forbidden substring (repeatable), e.g. "wps office"')
    ap.add_argument('--out', required=True, help='output audit text file path')
    ap.add_argument('--list-out', default='', help='optional output file of deduplicated pending paths')
    args = ap.parse_args()

    if not args.results_dir and not args.pending_list:
        print('need --results-dir or --pending-list', file=sys.stderr)
        return 2

    roots = []
    try:
        for pf in args.plans:
            d = json.load(open(pf, encoding='utf-8-sig'))
            for e in d.get('paths', []):
                roots.append(str(e.get('path', '')))
    except Exception as ex:
        print('cannot read plans: %s' % ex, file=sys.stderr)
        return 2

    roots_norm = [norm(r) for r in roots if r.strip()]
    if not roots_norm:
        print('no plan paths roots declared', file=sys.stderr)
        return 2
    for rn in roots_norm:
        err = validate_root(rn)
        if err:
            print('unsafe plan root (%s)' % err, file=sys.stderr)
            return 2

    pend = set()
    matched_results = 0
    try:
        if args.results_dir:
            if not os.path.isdir(args.results_dir):
                print('results-dir does not exist: %s' % args.results_dir, file=sys.stderr)
                return 2
            for r, ds, fs in os.walk(args.results_dir):
                for fn in fs:
                    if fn.lower() == 'results.json':
                        matched_results += 1
                        d = json.load(open(os.path.join(r, fn), encoding='utf-8-sig'))
                        for item in d.get('results', []):
                            if item.get('status') == 'PENDING':
                                pend.add(str(item.get('target', '')))
            if matched_results == 0:
                print('no results.json found under %s' % args.results_dir, file=sys.stderr)
                return 2
        if args.pending_list:
            if not os.path.isfile(args.pending_list):
                print('pending-list does not exist: %s' % args.pending_list, file=sys.stderr)
                return 2
            for line in open(args.pending_list, encoding='utf-8-sig'):
                if line.strip():
                    pend.add(line.strip())
    except Exception as ex:
        print('cannot read pending sources: %s' % ex, file=sys.stderr)
        return 2

    def is_within(pn, rn):
        return pn == rn or pn.startswith(rn + '\\')

    user_subs = [s.lower() for s in args.forbid_substring if s.strip()]
    out_of_plan = []
    hit_forbid = []
    for p in sorted(pend):
        pn = norm(p)
        if not pn:
            out_of_plan.append(p)
            continue
        if not any(is_within(pn, rn) for rn in roots_norm):
            out_of_plan.append(p)
        elif any(pat.search(pn) for pat in EXACT_FORBIDDEN_RES) or any(sub in pn for sub in user_subs):
            hit_forbid.append(p)

    lines = [
        'Pending reboot deletion scope audit',
        'declared plan roots count = %d (results.json files read = %d)' % (len(roots_norm), matched_results),
        'unique pending paths checked = %d' % len(pend),
        'outside declared plan paths = %d' % len(out_of_plan),
        'forbidden target/substring hits (within plan) = %d' % len(hit_forbid),
    ]
    for p in out_of_plan:
        lines.append('OUTSIDE: ' + p)
    for p in hit_forbid:
        lines.append('FORBIDDEN: ' + p)
    verdict = 'PASS' if (not out_of_plan and not hit_forbid) else 'FAIL'
    lines.append('VERDICT = ' + verdict)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    if args.list_out:
        with open(args.list_out, 'w', encoding='utf-8') as f:
            f.write('\n'.join(sorted(pend)) + ('\n' if pend else ''))
    print('\n'.join(lines[:5] + ['VERDICT = ' + verdict]))
    return 0 if verdict == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
