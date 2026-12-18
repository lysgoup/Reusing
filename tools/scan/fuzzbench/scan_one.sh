#!/bin/bash
# scan_one.sh BENCHMARK FUZZ_TARGET CPU -- one reusing_scanner scan (scanner
# 5c3e6da: writes value_pool.origin and cmpid_map.tsv) over the
# saturated_with_libafl_vanilla corpus, laid out the way
# fuzzers/libafl_reusing reads it:
#   $FS/$EXP/taint_scan/$B/trial-1
# Seeds are prepped fresh per benchmark (sha1-named, >1MiB dropped), exactly
# as runner._clean_seed_corpus would leave them.
B=$1 FT=$2 CPU=$3
FS=/home/yunseo/experiments EXP=fuzzbench_scan-5c3e6da-vanilla
CORPUS=/home/yunseo/seed/fuzzbench/libafl_vanilla_saturation/merged_corpus/$B
SEEDS=$FS/$EXP/seeds/$B OUT=$FS/$EXP/taint_scan/$B/trial-1 LOG=$FS/$EXP/logs/$B.log
mkdir -p $OUT $FS/$EXP/logs
python3 -I /home/yunseo/Reusing/tools/scan/fuzzbench/prep_seeds.py $CORPUS $SEEDS > $LOG 2>&1
echo "[$(date '+%F %T')] scan start on cpu $CPU" >> $LOG
docker run --rm --name scan_vanilla_$B --cpuset-cpus=$CPU --cpus=1 --shm-size=2g \
  -e RUST_LOG=info -v $SEEDS:/seeds:ro -v $OUT:/scan --entrypoint bash \
  gcr.io/fuzzbench/runners/reusing_scanner/$B -c "
    cd /out
    for f in cmpid_fast.txt cmpid_track.txt reusing_scanner_abilist.txt; do [ -f \$f ] && cp \$f /scan/; done
    ./taint_scan -i /seeds -o /scan -t ./$FT.taint -- ./$FT.fast @@
    rc=\$?; chown -R $(id -u):$(id -g) /scan; exit \$rc" >> $LOG 2>&1
echo "[$(date '+%F %T')] scan exit $? ; $(ls $OUT | grep -c dtaint) dtaint, $(du -sh $OUT | cut -f1)" >> $LOG
