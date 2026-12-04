#!/bin/bash
##
# merge_saturated_corpus.sh — merge several corpus directories into one
# deduplicated corpus.
#
# Usage:
#   merge_saturated_corpus.sh <src_dir> [<src_dir> ...] <output_dir>
#
# The LAST argument is the output directory (created if missing); every
# argument before it is a source corpus directory (typically the 5 trial
# corpora of one benchmark). Sources are scanned recursively, so any folder
# layout works (flat trial corpus, queue/ subdirs, ...). Hidden files and
# hidden directories (names starting with '.') are skipped — LibAFL metadata
# such as .state/ or .<name>.metadata never belongs in a seed corpus — and so
# are empty files (useless as seeds; also filters sentinels like
# queue/signal/dryrun_finish).
#
# Deduplication and naming use the same formula as the LibAFL corpora here:
# a file's name is the SHA-256 hex digest of its content. Two inputs with the
# same content therefore collide on the same name and are stored once. Files
# already present in the output directory count as existing entries, so the
# script can be re-run or used incrementally without creating duplicates.
##

set -euo pipefail

if [ "$#" -lt 2 ]; then
    echo "Usage: $0 <src_dir> [<src_dir> ...] <output_dir>" >&2
    echo "  (last argument is the output directory; use absolute paths)" >&2
    exit 1
fi

OUT_DIR="${!#}"
SRC_DIRS=("${@:1:$#-1}")

for src in "${SRC_DIRS[@]}"; do
    if [ ! -d "$src" ]; then
        echo "[ERROR] source directory not found: $src" >&2
        exit 1
    fi
done

mkdir -p "$OUT_DIR"
OUT_DIR=$(realpath "$OUT_DIR")

for src in "${SRC_DIRS[@]}"; do
    if [ "$(realpath "$src")" = "$OUT_DIR" ]; then
        echo "[ERROR] output directory is also a source: $src" >&2
        exit 1
    fi
done

existing_before=$(find "$OUT_DIR" -maxdepth 1 -type f | wc -l)
echo "[INFO] output dir        : $OUT_DIR ($existing_before files already present)"

total_scanned=0
total_copied=0

for src in "${SRC_DIRS[@]}"; do
    src=$(realpath "$src")
    scanned=0
    copied=0

    # sha256sum output: "<64-hex>  <path>"; parse by offset so paths with
    # spaces survive. -r keeps xargs from running sha256sum with no args.
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        hash="${line:0:64}"
        path="${line:66}"
        scanned=$((scanned + 1))
        dest="$OUT_DIR/$hash"
        if [ ! -e "$dest" ]; then
            cp -- "$path" "$dest"
            copied=$((copied + 1))
        fi
    done < <(find "$src" \( -name '.*' ! -name '.' \) -prune -o -type f -size +0c -print0 \
             | xargs -0 -r sha256sum)

    echo "[INFO] $src : scanned=$scanned copied=$copied dup_skipped=$((scanned - copied))"
    total_scanned=$((total_scanned + scanned))
    total_copied=$((total_copied + copied))
done

final_count=$(find "$OUT_DIR" -maxdepth 1 -type f | wc -l)
echo "[INFO] -------------------------------------------"
echo "[INFO] sources scanned   : ${#SRC_DIRS[@]} dirs, $total_scanned files"
echo "[INFO] copied (unique)   : $total_copied"
echo "[INFO] duplicates skipped: $((total_scanned - total_copied))"
echo "[INFO] output corpus size: $final_count files"
