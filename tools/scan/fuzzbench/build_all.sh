#!/bin/bash
##
# build_all.sh — build the reusing_scanner runner images (build ONLY, no
# scans) for every benchmark in the saturated_with_libafl_vanilla corpus,
# with every build step pinned to a caller-chosen CPU set.
#
# Usage:
#   build_all.sh <cpuset> [parallel]
#     cpuset    docker --cpuset-cpus value, e.g. "0-31" or "101-140,200"
#     parallel  concurrent image builds (default 4); all of them share the
#               one cpuset, they are not split across it
#
# How the pinning works: Docker 29's default BuildKit builder has no
# --cpuset-cpus and runs build steps under dockerd where they cannot be
# constrained without root. The legacy builder still works on 29.6.1 and
# honors --cpuset-cpus (verified: `nproc` inside a RUN step sees only the
# given cores). The generated FuzzBench Makefile hardcodes its `docker build`
# lines, so this script forces DOCKER_BUILDKIT=0 on the make command line
# (overriding the Makefile's `export DOCKER_BUILDKIT := 1`) and injects
# --cpuset-cpus into every `docker build` via a docker shim on PATH.
# Legacy-builder caveats are harmless here: BUILDKIT_INLINE_CACHE becomes an
# unused build-arg warning, and none of the Dockerfiles in this chain use
# BuildKit-only syntax (no `RUN --mount`, no `# syntax=`).
##
set -uo pipefail

CPUSET=${1:?usage: build_all.sh <cpuset, e.g. 101-140> [parallel]}
PAR=${2:-4}

REAL_DOCKER=$(command -v docker)
SHIM_DIR=$(mktemp -d)
trap 'rm -rf "$SHIM_DIR"' EXIT
# The shim also strips --cache-from: the legacy builder cannot load a
# containerd-store image as a cache source ("failed to restore cached
# image ... failed to read diff archive: InvalidArgument") and hard-fails
# once the named image exists locally. Legacy implicit layer cache still
# applies, so repeat builds stay fast.
cat > "$SHIM_DIR/docker" <<EOF
#!/bin/bash
if [ "\$1" = build ]; then
    shift
    args=()
    while [ \$# -gt 0 ]; do
        case "\$1" in
            --cache-from) shift 2 ;;
            --cache-from=*) shift ;;
            *) args+=("\$1"); shift ;;
        esac
    done
    exec "$REAL_DOCKER" build --cpuset-cpus=$CPUSET "\${args[@]}"
fi
exec "$REAL_DOCKER" "\$@"
EOF
chmod +x "$SHIM_DIR/docker"
export PATH="$SHIM_DIR:$PATH"

cd /home/yunseo/Reusing/Reusing-StorFuzz-fuzzbench && source .venv/bin/activate
E=/home/yunseo/experiments/fuzzbench_scan-5c3e6da-vanilla
L=$E/logs; mkdir -p "$L"
export E L

echo "[$(date '+%F %T')] builds pinned to cpuset $CPUSET, $PAR at a time"

job() {
  b=$1
  if make DOCKER_BUILDKIT=0 build-reusing_scanner-$b > $L/build_$b.log 2>&1; then
    echo "[$(date '+%F %T')] built $b"
  else
    echo "[$(date '+%F %T')] BUILD FAILED $b (see logs/build_$b.log)"
  fi
}
export -f job

ls /home/yunseo/seed/fuzzbench/libafl_vanilla_saturation/merged_corpus | grep -v '^scan-' \
  | xargs -P "$PAR" -n 1 bash -c 'job "$0"'

echo "[$(date '+%F %T')] ALL BUILDS DONE (images only; no scans started)"
echo "built images:"
"$REAL_DOCKER" images --format '{{.Repository}}' | grep '^gcr.io/fuzzbench/runners/reusing_scanner/' | sort
