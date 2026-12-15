#!/usr/bin/env bash
# sample-matrix.sh — run protect + verify over a directory of APK
# samples and summarize virtualization coverage per sample.
#
# Usage:
#   scripts/sample-matrix.sh [options] <sample-dir> [-- <extra protect args>]
#
# Options:
#   --cli <path>            shield-cli binary (default: $SHIELD_CLI,
#                           else target/debug/shield-cli, else PATH)
#   --out <dir>             output directory (default: ./sample-matrix-out)
#   --config <yaml>         shield config passed to protect
#   --scope <core|app|all>  protection scope passed to protect
#   --include <glob>        include rule, repeatable
#   --exclude <glob>        exclude rule, repeatable
#   --keystore <path>       signing keystore (JKS/PKCS#12)
#   --ks-pass <source>      keystore password source (env:VAR|file:PATH)
#   --ks-key-alias <alias>  key alias
#   --key-pass <source>     key password source
#   --cert <pem> --key <pem>  PEM signing identity instead of keystore
#   --bridge-dex <path>     precompiled vmp-bridge.dex
#   --native-lib-dir <dir>  prebuilt libshield.so directory
#   -h, --help              this help
#
# Every *.apk under <sample-dir> (recursive) is protected into
# <out>/<name>-protected.apk with <out>/<name>.report.json, then
# verified. A per-sample table plus aggregate coverage (virtualized
# share, skip-reason Top, Compose exclusions) is printed and also
# written to <out>/summary.json. Exit status is 0 when every sample
# protects and verifies, 1 when any sample fails, 2 on usage or
# setup errors. An empty sample directory prints usage and an empty
# result and exits 0.
#
# Reading the coverage numbers: see docs/compatibility.md
# ("覆盖率报告怎么读") and docs/vmp-audit.md.
set -u

usage() {
    sed -n '2,33p' "$0" | sed 's/^# \{0,1\}//'
}

cli=${SHIELD_CLI:-}
out_dir=./sample-matrix-out
sample_dir=
protect_args=()
extra_args=()

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --cli|--out|--config|--scope|--include|--exclude|--keystore|--ks-pass|\
        --ks-key-alias|--key-pass|--cert|--key|--bridge-dex|--native-lib-dir|\
        --r8-mapping|--mode)
            if [ $# -lt 2 ]; then
                echo "error: option $1 requires a value" >&2
                usage >&2
                exit 2
            fi
            case "$1" in
                --cli) cli=$2 ;;
                --out) out_dir=$2 ;;
                *) protect_args+=("$1" "$2") ;;
            esac
            shift 2 ;;
        --) shift; extra_args=("$@"); break ;;
        -*) echo "error: unknown option $1" >&2; usage >&2; exit 2 ;;
        *)
            if [ -n "$sample_dir" ]; then
                echo "error: multiple sample directories" >&2; exit 2
            fi
            sample_dir=$1; shift ;;
    esac
done

if [ -z "$sample_dir" ]; then
    usage
    echo
    echo "no sample directory given; nothing to do."
    exit 0
fi
if [ ! -d "$sample_dir" ]; then
    echo "error: sample directory not found: $sample_dir" >&2
    exit 2
fi
# Strip trailing slashes so the relative-path computation below
# behaves the same with or without them (root "/" is kept).
while [ "${#sample_dir}" -gt 1 ]; do
    case "$sample_dir" in
        */) sample_dir=${sample_dir%/} ;;
        *) break ;;
    esac
done

# Collect samples (recursive, sorted for deterministic output).
samples=()
while IFS= read -r -d '' path; do
    samples+=("$path")
done < <(find "$sample_dir" -type f -iname '*.apk' -print0 | sort -z)

if [ "${#samples[@]}" -eq 0 ]; then
    usage
    echo
    echo "no .apk samples under $sample_dir; empty result."
    mkdir -p "$out_dir"
    python3 - "$out_dir/summary.json" <<'PYEOF'
import json, sys
json.dump({"samples": [], "totals": None}, open(sys.argv[1], "w"), indent=2)
PYEOF
    exit 0
fi

# Resolve the CLI binary.
if [ -z "$cli" ]; then
    script_dir=$(cd "$(dirname "$0")" && pwd)
    for candidate in \
        "$script_dir/../target/debug/shield-cli" \
        "$script_dir/../target/release/shield-cli" \
        shield-cli; do
        if [ -x "$candidate" ] || command -v "$candidate" >/dev/null 2>&1; then
            cli=$candidate
            break
        fi
    done
fi
if [ -z "$cli" ] || { [ ! -x "$cli" ] && ! command -v "$cli" >/dev/null 2>&1; }; then
    echo "error: shield-cli binary not found; build it with" >&2
    echo "  cargo build -p shield-cli" >&2
    echo "or pass --cli <path> / set SHIELD_CLI." >&2
    exit 2
fi

# protect needs a signing identity; fail fast with a clear message
# instead of failing every sample the same way.
has_signing=0
for arg in ${protect_args[@]+"${protect_args[@]}"} ${extra_args[@]+"${extra_args[@]}"}; do
    case "$arg" in
        --keystore|--cert) has_signing=1 ;;
    esac
done
if [ "$has_signing" -eq 0 ]; then
    echo "error: no signing identity: pass --keystore/--ks-pass or --cert/--key" >&2
    echo "(protect re-signs every sample; passwords use env:VAR or file:PATH sources)" >&2
    exit 2
fi

mkdir -p "$out_dir"
results_file="$out_dir/.results.tsv"
: > "$results_file"

failures=0
for sample in "${samples[@]}"; do
    rel=${sample#"$sample_dir"/}
    rel=${rel#/}  # sample_dir="/" leaves a leading slash
    name=$(printf '%s' "$rel" | sed 's#/#__#g; s#\.[Aa][Pp][Kk]$##')
    protected="$out_dir/$name-protected.apk"
    report="$out_dir/$name.report.json"
    protect_log="$out_dir/$name.protect.log"
    verify_log="$out_dir/$name.verify.log"

    if "$cli" protect --input "$sample" --output "$protected" \
            --report "$report" --mapping-out "$out_dir/$name.mapping.txt" \
            --no-interactive ${protect_args[@]+"${protect_args[@]}"} ${extra_args[@]+"${extra_args[@]}"} \
            >"$protect_log" 2>&1; then
        protect_status=ok
    else
        protect_status=fail
        failures=$((failures + 1))
        echo "protect FAILED: $rel (see $protect_log)" >&2
        tail -n 5 "$protect_log" >&2
    fi

    verify_status=skip
    if [ "$protect_status" = ok ]; then
        if "$cli" verify --input "$protected" >"$verify_log" 2>&1; then
            verify_status=ok
        else
            verify_status=fail
            failures=$((failures + 1))
            echo "verify FAILED: $rel (see $verify_log)" >&2
            tail -n 5 "$verify_log" >&2
        fi
    fi

    printf '%s\t%s\t%s\t%s\n' "$rel" "$protect_status" "$verify_status" "$report" >> "$results_file"
done

# Summarize coverage from each report.json.
python3 - "$results_file" "$out_dir/summary.json" <<'PYEOF'
import collections, json, os, sys

results_path, summary_path = sys.argv[1], sys.argv[2]
rows = []
totals = collections.Counter()
reason_totals = collections.Counter()
for line in open(results_path):
    rel, protect, verify, report = line.rstrip("\n").split("\t")
    row = {"sample": rel, "protect": protect, "verify": verify, "coverage": None}
    if protect == "ok" and os.path.exists(report):
        try:
            cov = json.load(open(report)).get("coverage", {})
        except (OSError, ValueError):
            cov = {}
        row["coverage"] = cov
        for key in ("total_methods", "selected_methods", "protected_methods",
                    "skipped_methods", "not_selected_methods",
                    "androidx_excluded_methods",
                    "compose_excluded_methods", "flutter_excluded_methods",
                    "auto_excluded_methods", "framework_methods",
                    "own_methods", "own_virtualized_methods",
                    "own_extracted_methods", "own_plaintext_methods"):
            totals[key] += cov.get(key, 0)
        for entry in cov.get("skip_reasons", []):
            reason_totals[entry.get("reason", "?")] += entry.get("count", 0)
    rows.append(row)

def pct(part, whole):
    return 100.0 * part / whole if whole else 0.0

print()
print(f"{'sample':<40} {'protect':<8} {'verify':<7} {'virtualized':<16} {'skipped':<8} {'androidx-excl':<13} {'compose-excl':<12} {'flutter-excl':<12} {'auto-excl':<10} top skip reasons")
print("-" * 143)
for row in rows:
    cov = row["coverage"] or {}
    virt = "-"
    if cov:
        virt = f"{cov.get('protected_methods', 0)}/{cov.get('total_methods', 0)} ({pct(cov.get('protected_methods', 0), cov.get('total_methods', 0)):.1f}%)"
    reasons = ", ".join(
        f"{e.get('reason')}={e.get('count')}"
        for e in (cov.get("skip_reasons") or [])[:3]
    ) or "-"
    print(f"{row['sample']:<40} {row['protect']:<8} {row['verify']:<7} {virt:<16} "
          f"{cov.get('skipped_methods', '-'):<8} {cov.get('androidx_excluded_methods', '-'):<13} {cov.get('compose_excluded_methods', '-'):<12} {cov.get('flutter_excluded_methods', '-'):<12} {cov.get('auto_excluded_methods', '-'):<10} {reasons}")
print("-" * 143)
print(f"TOTAL {len(rows)} samples: framework excluded {totals['framework_methods']}, "
      f"own virtualized {totals['own_virtualized_methods']}/{totals['own_methods']} "
      f"({pct(totals['own_virtualized_methods'], totals['own_methods']):.1f}% of own), "
      f"own plaintext {totals['own_plaintext_methods']} "
      f"({pct(totals['own_plaintext_methods'], totals['own_methods']):.1f}% of own), "
      f"own extracted {totals['own_extracted_methods']}; virtualized {totals['protected_methods']}/{totals['total_methods']} "
      f"({pct(totals['protected_methods'], totals['total_methods']):.1f}% of total, "
      f"{pct(totals['protected_methods'], totals['selected_methods']):.1f}% of {totals['selected_methods']} selected), "
      f"skipped {totals['skipped_methods']}, not selected {totals['not_selected_methods']} "
      f"(androidx excluded {totals['androidx_excluded_methods']}, compose excluded {totals['compose_excluded_methods']}, flutter excluded {totals['flutter_excluded_methods']}, auto excluded {totals['auto_excluded_methods']})")
if reason_totals:
    print("skip reasons (all samples): " + ", ".join(
        f"{reason}={count}" for reason, count in reason_totals.most_common(5)))

summary = {
    "samples": rows,
    "totals": dict(totals),
    "protected_percent_of_total": round(pct(totals["protected_methods"], totals["total_methods"]), 2),
    "protected_percent_of_selected": round(pct(totals["protected_methods"], totals["selected_methods"]), 2),
    "own_virtualized_percent_of_own": round(pct(totals["own_virtualized_methods"], totals["own_methods"]), 2),
    "own_plaintext_percent_of_own": round(pct(totals["own_plaintext_methods"], totals["own_methods"]), 2),
    "skip_reasons": [{"reason": r, "count": c} for r, c in reason_totals.most_common()],
}
json.dump(summary, open(summary_path, "w"), indent=2)
print(f"summary written to {summary_path}")
PYEOF
summary_status=$?
rm -f "$results_file"

if [ "$failures" -gt 0 ]; then
    echo "sample-matrix: $failures failing step(s) across ${#samples[@]} sample(s)" >&2
    exit 1
fi
exit "$summary_status"
