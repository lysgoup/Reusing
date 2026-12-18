#!/bin/bash
##
# scan_all.sh — start the 5c3e6da taint scans over the
# saturated_with_libafl_vanilla corpus from the ALREADY BUILT
# gcr.io/fuzzbench/runners/reusing_scanner/<benchmark> images.
# No make, no docker build: build_all.sh built the images with the legacy
# builder, so a make here would see a cold BuildKit cache and rebuild
# everything unpinned.
#
# Usage:
#   scan_all.sh [first_cpu]
#     first_cpu  scans are one core each, assigned sequentially from this
#                core (default 0): 17 benchmarks -> first_cpu..first_cpu+16
#
# Each scan runs detached via scan_one.sh (seed prep -> taint_scan ->
# taint_scan/<benchmark>/trial-1). Progress: logs/<benchmark>.log; running
# scans show up in `docker ps` as scan_vanilla_<benchmark>. A benchmark whose
# image is missing is reported and skipped.
##
set -uo pipefail

FIRST_CPU=${1:-0}
FB=/home/yunseo/Reusing/Reusing-StorFuzz-fuzzbench
E=/home/yunseo/experiments/fuzzbench_scan-5c3e6da-vanilla
mkdir -p $E/logs

cpu=$FIRST_CPU
for b in $(ls /home/yunseo/seed/fuzzbench/libafl_vanilla_saturation/merged_corpus | grep -v '^scan-'); do
  if ! docker image inspect gcr.io/fuzzbench/runners/reusing_scanner/$b >/dev/null 2>&1; then
    echo "[$(date '+%F %T')] NO IMAGE for $b -- skipped (build it first)"
    continue
  fi
  ft=$(grep '^fuzz_target' $FB/benchmarks/$b/benchmark.yaml | awk '{print $2}')
  if [ -z "$ft" ]; then
    echo "[$(date '+%F %T')] NO fuzz_target in benchmark.yaml for $b -- skipped"
    continue
  fi
  setsid nohup bash /home/yunseo/Reusing/tools/scan/fuzzbench/scan_one.sh $b $ft $cpu \
    </dev/null >/dev/null 2>&1 &
  echo "[$(date '+%F %T')] scan started: $b (cpu $cpu)"
  cpu=$((cpu + 1))
done
echo "[$(date '+%F %T')] all scans launched; watch logs/<benchmark>.log and docker ps"
