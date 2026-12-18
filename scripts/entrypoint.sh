#!/bin/sh
set -eu

if [ -z "${FUZZ:-}" ]; then
  echo "FUZZ environment variable must be set" >&2
  exit 1
fi

FUZZ_DATADIR="${FUZZ_DATADIR:-${FUZZ_DATAROOT}/${FUZZ}}"
mkdir -p "${FUZZ_DATADIR}/crash" "${FUZZ_DATADIR}/corpus"

# LIBFUZZ_DETECT_LEAKS drives both libFuzzer's -detect_leaks and ASan's
# atexit leak check, and defaults to off whenever -fork is on. The two are
# separate knobs: -detect_leaks=0 only disables libFuzzer's per-input leak
# attribution, so ASan would still run LSan at exit. Fork children exit every
# time slice, so a one-time library init allocation gets reported on every
# child exit; the parent counts each as a crash and saves an empty
# crash-da39a3ee... artifact (SHA1 of no input) that replays as a no-op.
# Without -fork the process never exits, so the check never fires. Hunt leaks
# in a dedicated LIBFUZZ_FORK=0 run; an explicit ASAN_OPTIONS still wins.
LIBFUZZ_FORK_VALUE="${LIBFUZZ_FORK:-$(awk 'NR==1 { n=int($1/$2); if (n < 1) exit 1; print n }' /sys/fs/cgroup/cpu.max 2>/dev/null || nproc)}"
if [ "${LIBFUZZ_FORK_VALUE}" = "0" ]; then LEAK_DEFAULT=1; else LEAK_DEFAULT=0; fi
LIBFUZZ_DETECT_LEAKS_VALUE="${LIBFUZZ_DETECT_LEAKS:-${LEAK_DEFAULT}}"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=${LIBFUZZ_DETECT_LEAKS_VALUE}}"

# LIBFUZZ_* envs become libFuzzer flags, with the defaults below; see
# https://llvm.org/docs/LibFuzzer.html#options
# Arguments after the image name come last, so they add flags or override the
# defaults (the last value wins) without displacing the corpus: libFuzzer
# writes new inputs and merge results to the first directory it is given.
exec /app/bitcoinfuzz \
  -artifact_prefix="${FUZZ_DATADIR}/crash/" \
  -merge_control_file="${FUZZ_DATADIR}/merge" \
  ${LIBFUZZ_SEED:+-seed=${LIBFUZZ_SEED}} \
  -runs="${LIBFUZZ_RUNS:--1}" \
  -max_len="${LIBFUZZ_MAX_LEN:-10000}" \
  -len_control="${LIBFUZZ_LEN_CONTROL:-100}" \
  -timeout="${LIBFUZZ_TIMEOUT:-300}" \
  -rss_limit_mb="${LIBFUZZ_RSS_LIMIT_MB:-1024}" \
  -malloc_limit_mb="${LIBFUZZ_MALLOC_LIMIT_MB:-0}" \
  -max_total_time="${LIBFUZZ_MAX_TOTAL_TIME:-0}" \
  -merge="${LIBFUZZ_MERGE:-0}" \
  ${LIBFUZZ_DICT:+-dict=${LIBFUZZ_DICT}} \
  ${LIBFUZZ_MINIMIZE_CRASH:+-minimize_crash=${LIBFUZZ_MINIMIZE_CRASH}} \
  -reload="${LIBFUZZ_RELOAD:-1}" \
  -jobs="${LIBFUZZ_JOBS:-0}" \
  -fork="${LIBFUZZ_FORK_VALUE}" \
  ${LIBFUZZ_WORKERS:+-workers=${LIBFUZZ_WORKERS}} \
  -reduce_inputs="${LIBFUZZ_REDUCE_INPUTS:-1}" \
  -print_pcs="${LIBFUZZ_PRINT_PCS:-0}" \
  -print_final_stats="${LIBFUZZ_PRINT_FINAL_STATS:-1}" \
  -detect_leaks="${LIBFUZZ_DETECT_LEAKS_VALUE}" \
  -only_ascii="${LIBFUZZ_ONLY_ASCII:-0}" \
  "${FUZZ_DATADIR}/corpus" \
  "$@"
