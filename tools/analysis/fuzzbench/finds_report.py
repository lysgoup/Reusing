#!/usr/bin/env python3
"""Coverage-increasing finds of every trial, with what they opened and where
they came from -- the raw material for a motivating example.

For each trial of the given FuzzBench workdir, lists every corpus entry that
is not a seed, in the order the fuzzer found them. A find is an entry whose
content hash is not in the benchmark's seed corpus (arm-agnostic: arms
without Origin metadata, and finds a fuzzer admitted for something other
than edge coverage -- storfuzz's data feedback, hitcount buckets -- are all
caught). For each one:

  * the llvm-cov branch outcomes it was the first to cover, measured by
    replaying the trial's finds in order on top of a full-seed-corpus
    baseline profile (file:line:col:T|F@function, one per branch region
    record; the fuzzer's edge metric and llvm-cov branches differ, so a find
    can legitimately open zero),
  * its parent (the entry being fuzzed when it was found) and whether that
    parent is itself a seed, read from the Origin metadata the campaign
    recorded in the corpus -- arms built without origin recording (storfuzz,
    libafl_vanilla, libafl_cmplog) say so instead,
  * the stage that produced it, and for a reusing write the full detail the
    stage recorded: which seed was written over, which range set, and what
    bytes replaced what.

Finds that opened a new llvm-cov branch carry a star and the count in their
heading; the rest stay listed (edge-only or data-feedback finds), so each
arm's share of branch-opening finds is in the file too.

Everything lands in one Markdown file.

Runs inside gcr.io/fuzzbench/dispatcher-image (llvm-profdata / llvm-cov on
PATH); use run_finds_report.sh, which mounts the workdir and pins the CPUs.

usage: finds_report.py WORKDIR OUT_MD SCRATCH N_WORKERS \
           [--fuzzers a,b] [--benchmarks x,y] [--trials 1,2]
"""
import argparse
import hashlib
import json
import multiprocessing
import os
import shutil
import subprocess
import tarfile
import tempfile

RUN_ARGS = ['-rss_limit_mb=2560', '-timeout=25']
SEED_SIZE_LIMIT = 1024 * 1024  # runner._clean_seed_corpus drops bigger seeds
BATCH = 400  # seeds per coverage-binary invocation for the baseline
FIND_BATCH = 256  # finds per batch of the batch+bisect replay

# benchmark -> fuzz target binary name inside coverage-build-<bench>.tar.gz
TARGETS = {
    'bloaty_fuzz_target': 'fuzz_target',
    'curl_curl_fuzzer_http': 'curl_fuzzer_http',
    'freetype2_ftfuzzer': 'ftfuzzer',
    'harfbuzz_hb-shape-fuzzer': 'hb-shape-fuzzer',
    'jsoncpp_jsoncpp_fuzzer': 'jsoncpp_fuzzer',
    'libpcap_fuzz_both': 'fuzz_both',
    'libpng_libpng_read_fuzzer': 'libpng_read_fuzzer',
    'libxml2_xml': 'xml',
    'libxslt_xpath': 'xpath',
    'mbedtls_fuzz_dtlsclient': 'fuzz_dtlsclient',
    'openh264_decoder_fuzzer': 'decoder_fuzzer',
    'openthread_ot-ip6-send-fuzzer': 'ot-ip6-send-fuzzer',
    're2_fuzzer': 'fuzzer',
    'stb_stbi_read_fuzzer': 'stbi_read_fuzzer',
    'vorbis_decode_fuzzer': 'decode_fuzzer',
    'woff2_convert_woff2ttf_fuzzer': 'convert_woff2ttf_fuzzer',
    'zlib_zlib_uncompress_fuzzer': 'zlib_uncompress_fuzzer',
}


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument('workdir', nargs='?')
    p.add_argument('out_dir', nargs='?',
                   help='report folder: one <benchmark>.md per benchmark, '
                        'written as soon as that benchmark finishes')
    p.add_argument('scratch', nargs='?')
    p.add_argument('workers', type=int, nargs='?')
    p.add_argument('--resummarize', metavar='MD',
                   help='rebuild only the per-pair branch-summary sections '
                        'of an existing report, in place (no replays)')
    p.add_argument('--fuzzers', default='')
    p.add_argument('--benchmarks', default='')
    p.add_argument('--trials', default='')
    p.add_argument('--scan-dir', default='',
                   help='taint_scan root (<dir>/<benchmark>/trial-*): adds, '
                        'to every reusing find, where the written value came '
                        'from (source seed and byte offsets, or a comparison '
                        'constant) and the source location of the comparison '
                        'it was observed at')
    return p.parse_args()


# --- corpus reading ---------------------------------------------------------


def origin_of(meta_json):
    """The Origin object of one .metadata file's map, or None: serdeany keys
    are type-id numbers, so the Origin is recognized by its fields."""
    for _key, val in meta_json.get('metadata', {}).get('map', {}).items():
        obj = val[1] if isinstance(val, list) and len(val) == 2 else val
        if isinstance(obj, dict) and 'parent' in obj and 'stage' in obj \
                and 'mutations' in obj:
            return obj
    return None


def read_trial_corpus(trial_dir, tmp):
    """Extracts the final corpus; returns (entries, queue_dir) where entries
    is {name: {'mtime', 'origin', 'sha1'}} for the visible queue files."""
    queue_dir = os.path.join(tmp, 'queue')
    os.makedirs(queue_dir, exist_ok=True)
    entries = {}
    metas = {}
    archive = os.path.join(trial_dir, 'corpus', 'full_output_final.tar.gz')
    with tarfile.open(archive) as tar:
        for m in tar:
            if not m.isfile() or '/queue/' not in m.name:
                continue
            # direct children only: queue/signal/dryrun_finish and other
            # subdirectories are machinery, not testcases
            rest = m.name.split('/queue/', 1)[1]
            if '/' in rest or m.size == 0:
                continue
            base = os.path.basename(m.name)
            if base.startswith('.') and base.endswith('.metadata'):
                metas[base[1:-len('.metadata')]] = json.loads(
                    tar.extractfile(m).read())
            elif not base.startswith('.'):
                data = tar.extractfile(m).read()
                with open(os.path.join(queue_dir, base), 'wb') as f:
                    f.write(data)
                entries[base] = {'mtime': m.mtime,
                                 'sha1': hashlib.sha1(data).digest()}
    for name, info in entries.items():
        info['origin'] = origin_of(metas.get(name, {}))
    return entries, queue_dir


def load_scan_provenance(scan_dir, bench):
    """The scan's value provenance for one benchmark, or None.

    values: (pattern, bucket_idx) -> origin row of value_pool.origin; the
    fuzzer's ReusingWrite names a bucket by its pattern (the written segment
    lengths) and an entry by bucket_idx, so this is the exact join.
    sites: cmpid -> (path, line, col, function) from cmpid_map.tsv.
    """
    import glob
    trials = sorted(glob.glob(os.path.join(scan_dir, bench, 'trial-*')))
    if not trials:
        return None
    sdir = trials[0]
    values = {}
    with open(os.path.join(sdir, 'value_pool.origin')) as f:
        for line in f:
            if line.startswith('#') or line.startswith('entry\t'):
                continue
            c = line.rstrip('\n').split('\t')
            if len(c) < 10:
                continue
            values[(c[1], int(c[2]))] = {
                'seed': c[3], 'kind': c[4], 'cmpid': c[5],
                'operand': c[8], 'offsets': c[9]}
    sites = {}
    with open(os.path.join(sdir, 'cmpid_map.tsv')) as f:
        for line in f:
            if line.startswith('#') or line.startswith('cmpid\t'):
                continue
            c = line.rstrip('\n').split('\t')
            if len(c) >= 7:
                sites[c[0]] = (c[3], c[4], c[5], c[6])
    return {'values': values, 'sites': sites}


def describe_provenance(write, prov):
    """Where the written value came from, and the source location of the
    comparison it was observed at."""
    pattern = ','.join(str(len(s)) for s in write.get('written', []))
    row = prov['values'].get((pattern, write.get('entry_idx', -1)))
    if row is None:
        return [f'- value 출처: (scan에서 못 찾음: pattern {pattern} '
                f'entry {write.get("entry_idx")})\n']
    lines = []
    if row['kind'] == 'input':
        lines.append(f"- value 출처: seed `{row['seed']}`의 바이트 "
                     f"{row['offsets']}에서 잘라낸 값\n")
    else:
        lines.append(f"- value 출처: 비교식의 상수(magic) 피연산자 — seed "
                     f"`{row['seed']}`의 바이트 {row['offsets']} 입력과 "
                     f'비교되던 상수\n')
    site = prov['sites'].get(row['cmpid'])
    if site:
        path, line_no, col, func = site
        loc = f'{path.removeprefix("/src/")}:{line_no}:{col}' if path \
            else f'(cmpid {row["cmpid"]}, 경로 없음)'
        lines.append(f'- 출처 branch: `{loc}` @ `{func}`\n')
    else:
        lines.append(f'- 출처 branch: (cmpid {row["cmpid"]}: cmpid_map에 '
                     '없음)\n')
    return lines


def seed_corpus_hashes(seeds_dir):
    """Content hashes of the benchmark's seed corpus: the arm-agnostic seed
    test (queue names are the fuzzer's own, contents are the seeds')."""
    hashes = set()
    for name in os.listdir(seeds_dir):
        path = os.path.join(seeds_dir, name)
        if os.path.isfile(path):
            with open(path, 'rb') as f:
                hashes.add(hashlib.sha1(f.read()).digest())
    return hashes


# --- coverage mechanics (gain_branches.py's, generalized) -------------------


def covered_branches(profdata, binary):
    """All covered branch outcomes: (function, record_idx, 'T'|'F') ->
    (file, line, col), one per llvm-cov branch region record."""
    out = subprocess.run(['llvm-cov', 'export', '-instr-profile', profdata,
                          binary], capture_output=True, check=True).stdout
    cov = {}
    for fn in json.loads(out)['data'][0]['functions']:
        names = fn['filenames']
        for i, b in enumerate(fn.get('branches', [])):
            loc = (names[b[6]], b[0], b[1])
            if b[4] > 0:
                cov[(fn['name'], i, 'T')] = loc
            if b[5] > 0:
                cov[(fn['name'], i, 'F')] = loc
    return cov


def run_inputs(binary, files, profraw, cwd):
    env = dict(os.environ, LLVM_PROFILE_FILE=profraw)
    subprocess.run([binary, *RUN_ARGS, *files], env=env, cwd=cwd,
                   timeout=60 + 30 * len(files),
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return os.path.exists(profraw)


def merge(out, *profs):
    subprocess.run(['llvm-profdata', 'merge', '-o', out, *profs], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def baseline_batch_job(job):
    """One seed batch of one benchmark's baseline: the batches of every
    benchmark go through one pool together, since coverage is a union and
    the profraws can merge in any order."""
    bench, binary, files, praw = job
    ok = run_inputs(binary, files, praw, os.path.dirname(praw))
    return (bench, praw if ok else None)


def baseline_merge_job(job):
    """Merge one benchmark's batch profraws into its baseline profile."""
    bench, parts, pd = job
    merge(pd + '.tmp', *parts)
    os.rename(pd + '.tmp', pd)
    return bench


def build_baselines(benches, binaries, exp, cache, workers):
    """Baselines for every benchmark in |benches| that has none cached,
    batch-parallel across all of them at once."""
    batch_jobs = []
    for bench in benches:
        pd = os.path.join(cache, f'baseline-{bench}.profdata')
        if os.path.exists(pd):
            continue
        tmpd = os.path.join(cache, f'tmp-{bench}')
        os.makedirs(tmpd, exist_ok=True)
        seeds_dir = os.path.join(exp, 'custom_seed_corpora', bench)
        seeds = sorted(
            os.path.join(seeds_dir, n) for n in os.listdir(seeds_dir)
            if os.path.getsize(os.path.join(seeds_dir, n)) <= SEED_SIZE_LIMIT)
        for i in range(0, len(seeds), BATCH):
            batch_jobs.append((bench, binaries[bench], seeds[i:i + BATCH],
                               os.path.join(tmpd, f'b{i}.profraw')))
    if not batch_jobs:
        return
    print(f'[baseline] {len(batch_jobs)} batch(es) over '
          f'{len({j[0] for j in batch_jobs})} benchmark(s)', flush=True)
    parts = {}
    with multiprocessing.Pool(workers) as pool:
        for bench, praw in pool.imap_unordered(baseline_batch_job,
                                               batch_jobs):
            if praw:
                parts.setdefault(bench, []).append(praw)
    merge_jobs = [(b, ps, os.path.join(cache, f'baseline-{b}.profdata'))
                  for b, ps in parts.items()]
    with multiprocessing.Pool(min(workers, max(1, len(merge_jobs)))) as pool:
        for bench in pool.imap_unordered(baseline_merge_job, merge_jobs):
            print(f'[baseline] {bench} done', flush=True)
    for bench in parts:
        shutil.rmtree(os.path.join(cache, f'tmp-{bench}'),
                      ignore_errors=True)


# --- per-trial work ---------------------------------------------------------


def describe_reusing(write):
    ranges = write.get('ranges', [])
    written = write.get('written', [])
    original = write.get('original', [])

    def hexs(segs):
        return ', '.join(
            '`' + bytes(s).hex() + ('…`' if len(s) > 16 else '`')
            for s in (seg[:16] for seg in segs)) or '(없음)'

    span = ', '.join(f'[{a}, {b})' for a, b in ranges[:8])
    if len(ranges) > 8:
        span += f', … (+{len(ranges) - 8})'
    return (f"seed `{write.get('seed', '?')}`의 range set #"
            f"{write.get('set_idx', '?')} (pool entry #"
            f"{write.get('entry_idx', '?')}), 위치 {span}; "
            f'원본 {hexs(original)} → 기록 {hexs(written)}')


def trial_job(job):
    try:
        return trial_job_inner(job)
    except Exception as e:  # pylint: disable=broad-except
        fuzzer, bench, trial = job[0], job[1], job[2]
        return (fuzzer, bench, trial,
                f'\n### {bench} / {fuzzer} / trial-{trial}\n\nERROR: {e!r}\n')


def trial_job_inner(job):
    fuzzer, bench, trial, trial_dir, binary, baseline_pd, seed_hashes, \
        prov, scratch = job
    tmp = tempfile.mkdtemp(prefix=f'{bench}-{fuzzer}-{trial}-', dir=scratch)
    md = [f'\n## {bench} / {fuzzer} / trial-{trial}\n']
    try:
        entries, queue_dir = read_trial_corpus(trial_dir, tmp)
        # A seed is a seed by content, whatever the arm renamed it to; the
        # Origin stage, where an arm records one, only corroborates.
        seeds = {n for n, e in entries.items() if e['sha1'] in seed_hashes
                 or (e['origin'] or {}).get('stage') == 'seed'}
        finds = sorted((n for n in entries if n not in seeds),
                       key=lambda n: entries[n]['mtime'])
        if not finds:
            md.append('- corpus: seed {}개 + find 0개\n'.format(len(seeds)))
            return (fuzzer, bench, trial, ''.join(md))

        t0 = min(e['mtime'] for e in entries.values())
        cum = os.path.join(tmp, 'cum.profdata')
        shutil.copy(baseline_pd, cum)

        # Replay with batch + bisect (coverage_gain2.py's method): a batch of
        # finds runs in one invocation and takes ONE llvm-cov export; a batch
        # whose merge opens nothing proves every find in it opens nothing
        # (coverage is a monotone union), a batch that opens something is
        # halved -- the earlier half replayed first, so "first to cover"
        # stays exact -- until the opening finds are isolated. A batch whose
        # gain its halves do not reproduce (in-process state carried between
        # inputs in one invocation produced it) is absorbed whole and its
        # branches reported as unattributable to a single find.
        state = {'prev': covered_branches(cum, binary), 'n': 0}
        results = {}       # name -> [(key, loc)] | 'RUN_FAILED'
        unattributed = []  # [(key, loc)]

        def replay(names):
            state['n'] += 1
            praw = os.path.join(tmp, f'b{state["n"]}.profraw')
            paths = [os.path.join(queue_dir, n) for n in names]
            if not run_inputs(binary, paths, praw, tmp):
                if len(names) == 1:
                    results[names[0]] = 'RUN_FAILED'
                    return
                mid = len(names) // 2
                replay(names[:mid])
                replay(names[mid:])
                return
            test = os.path.join(tmp, 'test.profdata')
            merge(test, cum, praw)
            cur = covered_branches(test, binary)
            new = {k: cur[k] for k in cur if k not in state['prev']}
            if not new:
                os.replace(test, cum)
                for n in names:
                    results[n] = []
                return
            if len(names) == 1:
                os.replace(test, cum)
                state['prev'] = cur
                results[names[0]] = sorted(new.items())
                return
            mid = len(names) // 2
            replay(names[:mid])
            replay(names[mid:])
            missing = {k: v for k, v in new.items()
                       if k not in state['prev']}
            if missing:
                merge(test, cum, praw)
                os.replace(test, cum)
                state['prev'] = covered_branches(cum, binary)
                unattributed.extend(sorted(missing.items()))

        for i in range(0, len(finds), FIND_BATCH):
            replay(finds[i:i + FIND_BATCH])

        body = []
        opened = 0
        for i, name in enumerate(finds, 1):
            origin = entries[name]['origin']
            dt = entries[name]['mtime'] - t0
            lines = []

            if origin is None:
                lines.append('- origin: (기록 없음 — upstream 빌드 arm)\n')
            else:
                parent = origin.get('parent')
                parent_kind = ('seed' if parent in seeds else
                               'find' if parent in entries else '?')
                lines.append(f'- parent: `{parent}` ({parent_kind})\n')
                label = origin.get('stage', '?')
                muts = origin.get('mutations') or []
                if muts:
                    label += ' [' + ', '.join(muts) + ']'
                lines.append(f'- stage: {label}\n')
                if origin.get('reusing'):
                    lines.append(f'- reusing write: '
                                 f'{describe_reusing(origin["reusing"])}\n')
                    if prov:
                        lines.extend(
                            describe_provenance(origin['reusing'], prov))

            res = results.get(name, [])
            mark = ''
            if res == 'RUN_FAILED':
                lines.append('- new branches: (실행 실패/크래시, 프로파일 없음)\n')
            else:
                if res:
                    opened += 1
                    mark = f' ★ [+{len(res)} branches]'
                lines.append(f'- new llvm-cov branches: {len(res)}\n')
                for k, loc in res:
                    f, line, col = loc
                    lines.append(f'  - `{f.removeprefix("/src/")}:{line}:'
                                 f'{col}:{k[2]}` @ `{k[0]}`\n')

            body.append(f'\n### find {i}/{len(finds)}: `{name}` '
                        f'(+{dt // 3600:.0f}h{dt % 3600 // 60:02.0f}m)'
                        f'{mark}\n')
            body.extend(lines)

        md.append(f'- corpus: seed {len(seeds)}개 + find {len(finds)}개, '
                  f'그중 llvm-cov 새 branch를 연 find(★) {opened}개\n')
        if unattributed:
            md.append(f'- 배치로만 재현된 branch {len(unattributed)}개 '
                      '(한 호출 안의 프로세스 상태 결합 — 단일 find에 귀속 '
                      '불가):\n')
            for k, loc in unattributed:
                f, line, col = loc
                md.append(f'  - {f.removeprefix("/src/")}:{line}:{col}:'
                          f'{k[2]} @ {k[0]}\n')
        md.extend(body)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return (fuzzer, bench, trial, ''.join(md))


# --- the per-pair branch summary, built from the report text itself ---------
# (so it can also be grafted onto an already-written report: --resummarize)

SUMMARY_MARK = '— trial 종합'


def parse_trial_sections(md_text):
    """-> {(bench, fuzzer): {branch: {trial: find_name}}}, benches in file
    order. A branch is the '  - `loc` @ `func`' line under a find."""
    agg = {}
    bench = fuzzer = trial = find = None
    for line in md_text.splitlines():
        if line.startswith('## ') and ' / trial-' in line:
            head = line[3:].split(' / ')
            bench, fuzzer, trial = head[0], head[1], head[2].strip()
            find = None
        elif line.startswith('## ') or line.startswith('# '):
            find = None if SUMMARY_MARK in line else find
            if SUMMARY_MARK not in line:
                trial = None
        elif line.startswith('### find ') and trial:
            find = line.split('`')[1] if '`' in line else '?'
        elif line.startswith('  - `') and ' @ `' in line and trial and find:
            loc = line.split('`')[1]
            func = line.split(' @ `')[1].rstrip('`')
            branch = f'{loc} @ {func}'
            agg.setdefault((bench, fuzzer), {}) \
               .setdefault(branch, {}).setdefault(trial, find)
    return agg


def summary_section(bench, fuzzer, branches):
    out = [f'\n## {bench} / {fuzzer} {SUMMARY_MARK}: 모든 trial이 새로 연 '
           f'branch {len(branches)}개\n\n'
           '각 branch 아래에, trial별로 그 branch를 처음 연 입력.\n']
    for branch in sorted(branches):
        out.append(f'- `{branch}`\n')
        for trial in sorted(branches[branch],
                            key=lambda t: int(t.split('-')[1])):
            out.append(f'  - {trial}: `{branches[branch][trial]}`\n')
    return ''.join(out)


def insert_summaries(md_text):
    """Returns md_text with one summary section per (bench, fuzzer) inserted
    right under each benchmark heading; existing summary sections dropped."""
    agg = parse_trial_sections(md_text)
    out = []
    skipping = False
    cur_bench = None
    for line in md_text.splitlines(keepends=True):
        if line.startswith('## ') and SUMMARY_MARK in line:
            skipping = True
            continue
        if skipping and (line.startswith('## ') or line.startswith('# ')
                         or line.startswith('---')):
            skipping = False
        if skipping:
            continue
        out.append(line)
        if line.startswith('# ') and not line.startswith('# Coverage'):
            cur_bench = line[2:].strip()
            for (bench, fuzzer) in sorted(agg):
                if bench == cur_bench:
                    out.append(summary_section(bench, fuzzer,
                                               agg[(bench, fuzzer)]))
    return ''.join(out)


# --- main -------------------------------------------------------------------


def main():
    args = parse_args()
    if args.resummarize:
        text = open(args.resummarize).read()
        with open(args.resummarize, 'w') as f:
            f.write(insert_summaries(text))
        print(f'resummarized {args.resummarize}', flush=True)
        return
    exp = args.workdir.rstrip('/')
    want_f = set(filter(None, args.fuzzers.split(',')))
    want_b = set(filter(None, args.benchmarks.split(',')))
    want_t = set(filter(None, args.trials.split(',')))

    os.makedirs(args.scratch, exist_ok=True)
    cache = os.path.join(args.scratch, 'baselines')
    os.makedirs(cache, exist_ok=True)

    # per-benchmark coverage binary, extracted once
    binaries = {}
    seed_hash_sets = {}
    provenance = {}
    jobs = []
    pairs = sorted(os.listdir(os.path.join(exp, 'experiment-folders')))
    for pair in pairs:
        bench = next((b for b in TARGETS if pair.startswith(b + '-')), None)
        if bench is None:
            continue
        fuzzer = pair[len(bench) + 1:]
        if (want_f and fuzzer not in want_f) or (want_b and bench not in want_b):
            continue
        if bench not in binaries:
            bdir = os.path.join(args.scratch, 'cov', bench)
            os.makedirs(bdir, exist_ok=True)
            with tarfile.open(os.path.join(
                    exp, 'coverage-binaries',
                    f'coverage-build-{bench}.tar.gz')) as tar:
                tar.extractall(bdir)
            binaries[bench] = os.path.join(bdir, TARGETS[bench])
            seeds_dir = os.path.join(exp, 'custom_seed_corpora', bench)
            seed_hash_sets[bench] = seed_corpus_hashes(seeds_dir)
            provenance[bench] = (load_scan_provenance(args.scan_dir, bench)
                                 if args.scan_dir else None)
        pair_dir = os.path.join(exp, 'experiment-folders', pair)
        for t in sorted(os.listdir(pair_dir)):
            if not t.startswith('trial-'):
                continue
            tid = t[len('trial-'):]
            if want_t and tid not in want_t:
                continue
            jobs.append((fuzzer, bench, tid, os.path.join(pair_dir, t),
                         binaries[bench],
                         os.path.join(cache, f'baseline-{bench}.profdata'),
                         seed_hash_sets[bench], provenance[bench],
                         args.scratch))

    # every missing baseline, batch-parallel across all benchmarks at once;
    # verify afterwards so a benchmark whose seeds all failed to profile
    # fails loudly instead of erroring in every trial
    build_baselines(sorted(binaries), binaries, exp, cache, args.workers)
    for bench in sorted(binaries):
        pd = os.path.join(cache, f'baseline-{bench}.profdata')
        if not os.path.exists(pd):
            raise RuntimeError(f'{bench}: baseline missing after the build')

    os.makedirs(args.out_dir, exist_ok=True)
    expected = {}
    for j in jobs:
        expected[j[1]] = expected.get(j[1], 0) + 1
    print(f'{len(jobs)} trial(s) over {len(expected)} benchmark(s)',
          flush=True)

    def write_bench(bench, rows):
        """One <benchmark>.md, its summaries included, as soon as the
        benchmark's last trial lands."""
        rows.sort(key=lambda r: (r[0], int(r[2])))
        text = (f'Coverage-increasing finds: {os.path.basename(exp)}. '
                '각 trial의 seed가 아닌 corpus 입력(find) 전부를 발견 '
                '순서대로 나열한다. seed 여부는 seed corpus와의 내용 해시 '
                '대조로 arm 무관하게 판별한다. 각 find에는 llvm-cov 기준으로 '
                '그 입력이 처음 연 branch outcome들과 Origin 기록(parent, '
                'stage, reusing write 상세; upstream 빌드 arm은 기록 없음)이 '
                '붙는다. 새 branch를 연 find는 제목에 ★와 개수가 표시된다 — '
                'fuzzer의 edge 지표(hitcount 버킷 포함)나 storfuzz의 data '
                'feedback으로만 채택된 find는 branch 0으로 남는 것이 '
                '정상이다.\n'
                f'\n# {bench}\n')
        text += ''.join(r[3] for r in rows)
        path = os.path.join(args.out_dir, f'{bench}.md')
        with open(path + '.tmp', 'w') as f:
            f.write(insert_summaries(text))
        os.rename(path + '.tmp', path)
        print(f'[written] {path}', flush=True)

    by_bench = {}
    with multiprocessing.Pool(args.workers) as pool:
        for i, r in enumerate(pool.imap_unordered(trial_job, jobs), 1):
            print(f'{i}/{len(jobs)} {r[1]} {r[0]} trial-{r[2]}', flush=True)
            rows = by_bench.setdefault(r[1], [])
            rows.append(r)
            if len(rows) == expected[r[1]]:
                write_bench(r[1], rows)
    print(f'done: {args.out_dir}', flush=True)


if __name__ == '__main__':
    main()
