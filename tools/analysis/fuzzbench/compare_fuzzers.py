#!/usr/bin/env python3
"""Two fuzzers of one benchmark, compared on the branches only one of them
opened, from a finds_report folder.

Reads <finds_dir>/<benchmark>.md (finds_report.py's output), takes the two
fuzzers' branch summaries, and writes the branches exclusive to each side:
count and list, each branch with the input that first opened it per trial,
each input with its parent (and, for a reusing find, where the write landed,
what bytes it wrote, and where that value came from).

usage: compare_fuzzers.py FINDS_DIR BENCHMARK FUZZER_A FUZZER_B [-o OUT_MD]
Default output: FINDS_DIR/compare/BENCHMARK__FUZZER_A_vs_FUZZER_B.md
"""
import argparse
import os
import re


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument('finds_dir')
    p.add_argument('benchmark')
    p.add_argument('fuzzer_a')
    p.add_argument('fuzzer_b')
    p.add_argument('-o', '--out')
    return p.parse_args()


def parse_report(path):
    """-> {fuzzer: {'branches': {branch: {trial: input}},
                    'finds': {(trial, input): [detail lines]}}}"""
    fuzzers = {}
    fuzzer = trial = find = None
    cur_branch = None
    for line in open(path):
        if line.startswith('## '):
            fuzzer = line[3:].strip()
            fuzzers[fuzzer] = {'branches': {}, 'finds': {}}
            trial = find = cur_branch = None
        elif fuzzer is None:
            continue
        elif line.startswith('### trial-'):
            trial = line.split('—')[0].replace('### trial-', '').strip()
            find = None
        elif line.startswith('#### find '):
            m = re.match(r'#### find \d+/\d+: `([^`]+)`', line)
            find = (trial, m.group(1)) if m else None
            if find:
                fuzzers[fuzzer]['finds'][find] = []
        elif find and line.startswith('- ') and 'new llvm-cov branches' \
                not in line:
            fuzzers[fuzzer]['finds'][find].append(line.strip())
        elif trial is None and line.startswith('- `'):
            # summary block: '- `branch`'
            cur_branch = line.strip()[3:-1]
            fuzzers[fuzzer]['branches'].setdefault(cur_branch, {})
        elif trial is None and cur_branch and \
                line.startswith('  - trial-'):
            m = re.match(r'  - trial-(\d+): `([^`]+)`', line)
            if m:
                fuzzers[fuzzer]['branches'][cur_branch][m.group(1)] = \
                    m.group(2)
    return fuzzers


def describe_input(fz, trial, name):
    """One input's provenance lines, indented for the branch listing."""
    info = fz['finds'].get((trial, name))
    if not info:
        return ['    - (find 상세 없음)\n']
    keep = [l for l in info
            if l.startswith(('- parent:', '- origin:', '- stage:',
                             '- reusing write:', '- value 출처:',
                             '- 출처 branch:'))]
    return [f'  {l}\n' for l in keep]


def exclusive_section(title, branches, fz):
    out = [f'\n## {title}: {len(branches)}개\n']
    for br in sorted(branches):
        out.append(f'\n### `{br}`\n')
        for trial in sorted(fz['branches'][br], key=int):
            name = fz['branches'][br][trial]
            out.append(f'- trial-{trial}: `{name}`\n')
            out.extend(describe_input(fz, trial, name))
    return out


def main():
    args = parse_args()
    path = os.path.join(args.finds_dir, f'{args.benchmark}.md')
    fuzzers = parse_report(path)
    for f in (args.fuzzer_a, args.fuzzer_b):
        if f not in fuzzers:
            raise SystemExit(f'{f}: {path}에 없는 fuzzer입니다. '
                             f'있는 것: {sorted(fuzzers)}')
    fa, fb = fuzzers[args.fuzzer_a], fuzzers[args.fuzzer_b]
    sa, sb = set(fa['branches']), set(fb['branches'])
    only_a, only_b, both = sa - sb, sb - sa, sa & sb

    out = [f'# {args.benchmark}: {args.fuzzer_a} vs {args.fuzzer_b}\n\n'
           f'finds_report({path}) 기준, 두 fuzzer가 trial들에서 새로 연 '
           'llvm-cov branch의 배타 비교. 각 branch 아래에 trial별로 그 '
           'branch를 처음 연 입력과 그 입력의 parent — reusing find면 어느 '
           'seed의 어느 위치에 어떤 값을 썼고 그 값이 어디서 왔는지 — 를 '
           '적는다.\n\n'
           f'- `{args.fuzzer_a}`가 연 branch: {len(sa)}개\n'
           f'- `{args.fuzzer_b}`가 연 branch: {len(sb)}개\n'
           f'- 공통: {len(both)}개, {args.fuzzer_a} 단독: {len(only_a)}개, '
           f'{args.fuzzer_b} 단독: {len(only_b)}개\n']
    out += exclusive_section(f'`{args.fuzzer_a}`만 찾은 branch', only_a, fa)
    out += exclusive_section(f'`{args.fuzzer_b}`만 찾은 branch', only_b, fb)
    if both:
        out.append(f'\n## 공통 branch: {len(both)}개\n')
        for br in sorted(both):
            out.append(f'- `{br}`\n')

    out_path = args.out or os.path.join(
        args.finds_dir, 'compare',
        f'{args.benchmark}__{args.fuzzer_a}_vs_{args.fuzzer_b}.md')
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, 'w') as f:
        f.write(''.join(out))
    print(f'wrote {out_path}')


if __name__ == '__main__':
    main()
