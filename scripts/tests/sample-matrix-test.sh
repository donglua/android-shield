#!/usr/bin/env bash
# sample-matrix-test.sh — self-test for scripts/sample-matrix.sh.
#
# Uses a fake shield-cli and placeholder .apk files in a
# temporary directory: no real APK, signing identity, or built
# CLI is needed. Covers usage/setup errors, empty and non-APK
# sample directories, per-sample protect/verify failures and
# their exit codes, argument forwarding, and the summary table
# plus summary.json format.
#
# Usage: bash scripts/tests/sample-matrix-test.sh
# Exit status is 0 when every check passes, 1 otherwise.
set -u

script_dir=$(cd "$(dirname "$0")/.." && pwd)
matrix="$script_dir/sample-matrix.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

checks=0
failures=0

report_fail() {
    failures=$((failures + 1))
    echo "FAIL: $1" >&2
}

check_status() {  # <desc> <expected> <actual>
    checks=$((checks + 1))
    if [ "$2" -ne "$3" ]; then
        report_fail "$1: expected exit $2, got $3"
    fi
}

check_contains() {  # <desc> <file> <fixed-string>
    checks=$((checks + 1))
    if ! grep -qF -- "$3" "$2"; then
        report_fail "$1: $2 does not contain: $3"
    fi
}

check_not_contains() {  # <desc> <file> <fixed-string>
    checks=$((checks + 1))
    if grep -qF -- "$3" "$2"; then
        report_fail "$1: $2 unexpectedly contains: $3"
    fi
}

check_exists() {  # <desc> <path>
    checks=$((checks + 1))
    if [ ! -e "$2" ]; then
        report_fail "$1: missing $2"
    fi
}

check_json() {  # <desc> <file> <python expression over d>
    checks=$((checks + 1))
    if ! python3 - "$2" "$3" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert eval(sys.argv[2]), sys.argv[2]
PYEOF
    then
        report_fail "$1: summary check failed: $3"
    fi
}

case_out=
case_err=
case_status=0
run_case() {  # <name> <args...>
    local name=$1
    shift
    case_out="$tmp/$name.out"
    case_err="$tmp/$name.err"
    bash "$matrix" "$@" >"$case_out" 2>"$case_err"
    case_status=$?
}

# Fake shield-cli. Behavior is keyed by sample basename:
#   *bad-protect*    protect fails
#   *bad-verify*     verify fails
#   *garbage-report* protect succeeds with a malformed report
#   *beta*           full-coverage report
#   anything else    partial-coverage report
# Every invocation is appended to $FAKE_CLI_LOG when set.
fake_cli="$tmp/fake-cli.sh"
cat >"$fake_cli" <<'FAKEEOF'
#!/usr/bin/env bash
set -u
if [ -n "${FAKE_CLI_LOG:-}" ]; then
    printf '%s\n' "$*" >>"$FAKE_CLI_LOG"
fi
cmd=$1
shift
input= output= report=
while [ $# -gt 0 ]; do
    case "$1" in
        --input) input=$2; shift 2 ;;
        --output) output=$2; shift 2 ;;
        --report) report=$2; shift 2 ;;
        *) shift ;;
    esac
done
if [ "$cmd" = protect ]; then
    case "$input" in
        *bad-protect*) echo "fake protect failure" >&2; exit 3 ;;
    esac
    printf 'protected' >"$output"
    case "$input" in
        *garbage-report*)
            printf 'not json' >"$report" ;;
        *beta*)
            cat >"$report" <<'JSON'
{"coverage": {"total_methods": 50, "selected_methods": 50, "protected_methods": 50, "skipped_methods": 0, "not_selected_methods": 0, "androidx_excluded_methods": 0, "compose_excluded_methods": 0, "flutter_excluded_methods": 0, "auto_excluded_methods": 0, "framework_methods": 0, "own_methods": 50, "own_virtualized_methods": 50, "own_extracted_methods": 0, "own_plaintext_methods": 0, "skip_reasons": []}}
JSON
            ;;
        *)
            cat >"$report" <<'JSON'
{"coverage": {"total_methods": 100, "selected_methods": 80, "protected_methods": 60, "skipped_methods": 20, "not_selected_methods": 20, "androidx_excluded_methods": 7, "compose_excluded_methods": 5, "flutter_excluded_methods": 3, "auto_excluded_methods": 15, "framework_methods": 20, "own_methods": 80, "own_virtualized_methods": 60, "own_extracted_methods": 5, "own_plaintext_methods": 15, "skip_reasons": [{"reason": "native", "count": 12}, {"reason": "tiny", "count": 8}]}}
JSON
            ;;
    esac
    exit 0
fi
case "$input" in
    *bad-verify*) echo "fake verify failure" >&2; exit 4 ;;
esac
exit 0
FAKEEOF
chmod +x "$fake_cli"

make_sample() {  # <path>
    mkdir -p "$(dirname "$1")"
    printf 'placeholder' >"$1"
}

# --- usage and setup errors -------------------------------------

run_case help --help
check_status "help" 0 "$case_status"
check_contains "help" "$case_out" "Usage:"
check_contains "help" "$case_out" "--scope <core|app|all>"

run_case no-args
check_status "no args" 0 "$case_status"
check_contains "no args" "$case_out" "no sample directory given"

run_case missing-dir "$tmp/no-such-dir"
check_status "missing sample dir" 2 "$case_status"
check_contains "missing sample dir" "$case_err" \
    "error: sample directory not found:"

run_case unknown-option --bogus "$tmp"
check_status "unknown option" 2 "$case_status"
check_contains "unknown option" "$case_err" "error: unknown option --bogus"

mkdir -p "$tmp/empty-a" "$tmp/empty-b"
run_case multiple-dirs "$tmp/empty-a" "$tmp/empty-b"
check_status "multiple sample dirs" 2 "$case_status"
check_contains "multiple sample dirs" "$case_err" \
    "error: multiple sample directories"

# An option missing its value is a usage error (exit 2), not a
# shell error.
run_case cli-missing-value --cli
check_status "--cli without value" 2 "$case_status"
check_contains "--cli without value" "$case_err" \
    "error: option --cli requires a value"
run_case scope-missing-value "$tmp/empty-a" --scope
check_status "--scope without value" 2 "$case_status"
check_contains "--scope without value" "$case_err" \
    "error: option --scope requires a value"
run_case out-missing-value --out
check_status "--out without value" 2 "$case_status"
check_contains "--out without value" "$case_err" \
    "error: option --out requires a value"

# --- empty and non-APK directories -------------------------------

run_case empty-dir --out "$tmp/empty-out" "$tmp/empty-a"
check_status "empty dir" 0 "$case_status"
check_contains "empty dir" "$case_out" "empty result"
check_json "empty dir summary" "$tmp/empty-out/summary.json" \
    "d == {'samples': [], 'totals': None}"

mkdir -p "$tmp/non-apk/sub" "$tmp/non-apk/dir.apk"
printf 'x' >"$tmp/non-apk/readme.txt"
printf 'x' >"$tmp/non-apk/archive.zip"
printf 'x' >"$tmp/non-apk/sub/notes.md"
printf 'x' >"$tmp/non-apk/dir.apk/inner.txt"
run_case non-apk --out "$tmp/non-apk-out" "$tmp/non-apk"
check_status "non-APK files only" 0 "$case_status"
check_contains "non-APK files only" "$case_out" "empty result"
check_json "non-APK summary" "$tmp/non-apk-out/summary.json" \
    "d == {'samples': [], 'totals': None}"

# Default output directory is ./sample-matrix-out.
mkdir -p "$tmp/default-out-cwd"
(cd "$tmp/default-out-cwd" && bash "$matrix" "$tmp/empty-a" \
    >default.out 2>default.err)
check_status "default out dir" 0 "$?"
check_exists "default out dir" \
    "$tmp/default-out-cwd/sample-matrix-out/summary.json"

# --- CLI and signing setup errors --------------------------------

make_sample "$tmp/one/alpha.apk"
run_case cli-not-found --cli "$tmp/no-such-cli" --keystore "$tmp/ks" \
    --out "$tmp/cli-missing-out" "$tmp/one"
check_status "CLI not found" 2 "$case_status"
check_contains "CLI not found" "$case_err" \
    "error: shield-cli binary not found"

run_case no-signing --cli "$fake_cli" --out "$tmp/no-signing-out" "$tmp/one"
check_status "no signing identity" 2 "$case_status"
check_contains "no signing identity" "$case_err" \
    "error: no signing identity"

# --- successful matrix: table, summary.json, output names --------
# Nested sample, uppercase extension, space in the name, and a
# trailing slash on the sample directory.

make_sample "$tmp/samples/alpha.apk"
make_sample "$tmp/samples/sub/beta.APK"
make_sample "$tmp/samples/my app.apk"
run_case success --cli "$fake_cli" --keystore "$tmp/ks" \
    --out "$tmp/success-out" "$tmp/samples/"
check_status "success matrix" 0 "$case_status"
check_contains "success header" "$case_out" "virtualized"
check_contains "success header" "$case_out" "top skip reasons"
separator=$(printf -- '-%.0s' $(seq 1 130))
check_contains "success separator" "$case_out" "$separator"
check_contains "alpha row" "$case_out" "60/100 (60.0%)"
check_contains "beta row" "$case_out" "50/50 (100.0%)"
check_contains "success total" "$case_out" \
    "TOTAL 3 samples: framework excluded 40, own virtualized 170/210 (81.0% of own), own plaintext 30 (14.3% of own), own extracted 10; virtualized 170/250 (68.0% of total, 81.0% of 210 selected), skipped 40, not selected 40 (androidx excluded 14, compose excluded 10, flutter excluded 6, auto excluded 30)"
check_contains "success skip reasons" "$case_out" \
    "skip reasons (all samples): native=24, tiny=16"
check_contains "success summary path" "$case_out" \
    "summary written to $tmp/success-out/summary.json"
check_not_contains "relative sample names" "$case_out" "$tmp/samples"
check_exists "alpha output" "$tmp/success-out/alpha-protected.apk"
check_exists "nested output" "$tmp/success-out/sub__beta-protected.apk"
check_exists "spaced output" "$tmp/success-out/my app-protected.apk"
check_exists "alpha report" "$tmp/success-out/alpha.report.json"
check_json "success summary samples" "$tmp/success-out/summary.json" \
    "[s['sample'] for s in d['samples']] == ['alpha.apk', 'my app.apk', 'sub/beta.APK']"
check_json "success summary statuses" "$tmp/success-out/summary.json" \
    "all(s['protect'] == 'ok' and s['verify'] == 'ok' for s in d['samples'])"
check_json "success summary totals" "$tmp/success-out/summary.json" \
    "d['totals'] == {'total_methods': 250, 'selected_methods': 210, 'protected_methods': 170, 'skipped_methods': 40, 'not_selected_methods': 40, 'androidx_excluded_methods': 14, 'compose_excluded_methods': 10, 'flutter_excluded_methods': 6, 'auto_excluded_methods': 30, 'framework_methods': 40, 'own_methods': 210, 'own_virtualized_methods': 170, 'own_extracted_methods': 10, 'own_plaintext_methods': 30}"
check_json "success summary percents" "$tmp/success-out/summary.json" \
    "d['protected_percent_of_total'] == 68.0 and d['protected_percent_of_selected'] == 80.95 and d['own_virtualized_percent_of_own'] == 80.95 and d['own_plaintext_percent_of_own'] == 14.29"
check_json "success summary skip reasons" "$tmp/success-out/summary.json" \
    "d['skip_reasons'] == [{'reason': 'native', 'count': 24}, {'reason': 'tiny', 'count': 16}]"

# Same basename in different subdirectories must not collide.
make_sample "$tmp/dupes/a/same.apk"
make_sample "$tmp/dupes/b/same.apk"
run_case dupes --cli "$fake_cli" --cert "$tmp/cert.pem" --key "$tmp/key.pem" \
    --out "$tmp/dupes-out" "$tmp/dupes"
check_status "duplicate basenames" 0 "$case_status"
check_exists "dupe a output" "$tmp/dupes-out/a__same-protected.apk"
check_exists "dupe b output" "$tmp/dupes-out/b__same-protected.apk"
check_json "dupe summary samples" "$tmp/dupes-out/summary.json" \
    "[s['sample'] for s in d['samples']] == ['a/same.apk', 'b/same.apk']"

# --- per-sample failures ------------------------------------------

make_sample "$tmp/mixed/alpha.apk"
make_sample "$tmp/mixed/bad-protect.apk"
run_case protect-fail --cli "$fake_cli" --keystore "$tmp/ks" \
    --out "$tmp/protect-fail-out" "$tmp/mixed"
check_status "protect failure" 1 "$case_status"
check_contains "protect failure" "$case_err" \
    "protect FAILED: bad-protect.apk"
check_contains "protect failure log tail" "$case_err" \
    "fake protect failure"
check_contains "protect failure count" "$case_err" \
    "sample-matrix: 1 failing step(s) across 2 sample(s)"
check_contains "protect failure total" "$case_out" \
    "TOTAL 2 samples: framework excluded 20, own virtualized 60/80 (75.0% of own), own plaintext 15 (18.8% of own), own extracted 5; virtualized 60/100"
check_json "protect failure row" "$tmp/protect-fail-out/summary.json" \
    "[(s['sample'], s['protect'], s['verify'], s['coverage']) for s in d['samples'] if s['sample'] == 'bad-protect.apk'] == [('bad-protect.apk', 'fail', 'skip', None)]"
check_json "protect failure totals exclude failed" \
    "$tmp/protect-fail-out/summary.json" \
    "d['totals']['total_methods'] == 100 and d['totals']['protected_methods'] == 60"

make_sample "$tmp/verify/bad-verify.apk"
run_case verify-fail --cli "$fake_cli" --keystore "$tmp/ks" \
    --out "$tmp/verify-fail-out" "$tmp/verify"
check_status "verify failure" 1 "$case_status"
check_contains "verify failure" "$case_err" "verify FAILED: bad-verify.apk"
check_contains "verify failure log tail" "$case_err" "fake verify failure"
check_contains "verify failure count" "$case_err" \
    "sample-matrix: 1 failing step(s) across 1 sample(s)"
check_json "verify failure row" "$tmp/verify-fail-out/summary.json" \
    "d['samples'][0]['protect'] == 'ok' and d['samples'][0]['verify'] == 'fail'"
check_json "verify failure totals still counted" \
    "$tmp/verify-fail-out/summary.json" \
    "d['totals']['protected_methods'] == 60"

# A malformed report degrades to empty coverage, not a crash.
make_sample "$tmp/garbage/garbage-report.apk"
run_case garbage --cli "$fake_cli" --keystore "$tmp/ks" \
    --out "$tmp/garbage-out" "$tmp/garbage"
check_status "malformed report" 0 "$case_status"
check_contains "malformed report total" "$case_out" \
    "TOTAL 1 samples: framework excluded 0, own virtualized 0/0 (0.0% of own), own plaintext 0 (0.0% of own), own extracted 0; virtualized 0/0 (0.0% of total, 0.0% of 0 selected)"
check_json "malformed report coverage" "$tmp/garbage-out/summary.json" \
    "d['samples'][0]['coverage'] == {} and d['totals']['total_methods'] == 0"

# --- argument forwarding and CLI resolution -----------------------
# Signing identity supplied only after -- still counts, and
# protect options plus extra args reach the CLI verbatim.

export FAKE_CLI_LOG="$tmp/cli-args.log"
: >"$FAKE_CLI_LOG"
run_case forwarding --cli "$fake_cli" --scope all \
    --include 'keep.*' --exclude 'drop.*' --config "$tmp/cfg.yaml" \
    --out "$tmp/forwarding-out" "$tmp/one" \
    -- --extra-flag extra-value --keystore "$tmp/ks"
check_status "argument forwarding" 0 "$case_status"
check_contains "forward protect" "$FAKE_CLI_LOG" \
    "protect --input $tmp/one/alpha.apk"
check_contains "forward no-interactive" "$FAKE_CLI_LOG" "--no-interactive"
check_contains "forward scope" "$FAKE_CLI_LOG" "--scope all"
check_contains "forward include" "$FAKE_CLI_LOG" "--include keep.*"
check_contains "forward exclude" "$FAKE_CLI_LOG" "--exclude drop.*"
check_contains "forward config" "$FAKE_CLI_LOG" "--config $tmp/cfg.yaml"
check_contains "forward extra args" "$FAKE_CLI_LOG" \
    "--extra-flag extra-value --keystore $tmp/ks"
check_contains "forward verify" "$FAKE_CLI_LOG" \
    "verify --input $tmp/forwarding-out/alpha-protected.apk"
unset FAKE_CLI_LOG

SHIELD_CLI="$fake_cli" run_case env-cli --keystore "$tmp/ks" \
    --out "$tmp/env-cli-out" "$tmp/one"
check_status "SHIELD_CLI resolution" 0 "$case_status"
check_exists "SHIELD_CLI output" "$tmp/env-cli-out/alpha-protected.apk"

echo "sample-matrix-test: $checks checks, $failures failure(s)"
if [ "$failures" -gt 0 ]; then
    exit 1
fi
