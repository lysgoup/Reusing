#!/bin/bash
##
# run_finds_report.sh WORKDIR CPUSET [WORKERS] [SCAN_DIR] [extra args]
#
# Runs finds_report.py inside gcr.io/fuzzbench/dispatcher-image (for
# llvm-cov/llvm-profdata), the workdir mounted rw, pinned to CPUSET.
# SCAN_DIR (a taint_scan root with <benchmark>/trial-*) adds, to each reusing
# find, the written value's source seed/offsets and the comparison's source
# location. Output: WORKDIR/finds_report/<benchmark>.md, each written the
# moment its benchmark's last trial finishes.
#
#   run_finds_report.sh /home/yunseo/experiments/scheduling-test 50-81 32 \
#     /home/yunseo/experiments/fuzzbench_scan-5c3e6da-vanilla/taint_scan
#   run_finds_report.sh ... 50-57 8 - --benchmarks zlib_zlib_uncompress_fuzzer
##
set -euo pipefail
WORKDIR=$(realpath "${1:?usage: run_finds_report.sh WORKDIR CPUSET [WORKERS] [SCAN_DIR] [args...]}")
CPUSET=${2:?CPUSET required, e.g. 50-81}
WORKERS=${3:-8}
SCAN_DIR=${4:--}
shift; shift; [ $# -gt 0 ] && shift; [ $# -gt 0 ] && shift

TOOLS=$(dirname "$(realpath "$0")")
SCAN_OPTS=()
MOUNTS=()
if [ "$SCAN_DIR" != "-" ]; then
  SCAN_DIR=$(realpath "$SCAN_DIR")
  SCAN_OPTS=(--scan-dir "$SCAN_DIR")
  MOUNTS=(-v "$SCAN_DIR":"$SCAN_DIR":ro)
fi

# the report lands owned by the invoking user, not the container's root
docker run --rm --name finds_report_$(basename $WORKDIR) --cpuset-cpus=$CPUSET \
  -v "$WORKDIR":"$WORKDIR" "${MOUNTS[@]}" -v "$TOOLS":/tools:ro --entrypoint bash \
  gcr.io/fuzzbench/dispatcher-image -c "
    python3 /tools/finds_report.py '$WORKDIR' '$WORKDIR/finds_report' \
      /tmp/finds-report-scratch $WORKERS $(printf '%q ' "${SCAN_OPTS[@]}" "$@")
    rc=\$?
    chown -R $(id -u):$(id -g) '$WORKDIR/finds_report' 2>/dev/null
    exit \$rc"
