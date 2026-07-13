#!/bin/bash
# Reboot-aware experiment runner for openSUSE Leap 16.
#
# Switching the active MAC on Leap 16 requires editing GRUB and rebooting, so
# the full experiment spans THREE boots — one per MAC. This script detects the
# MAC active in the current boot and runs that phase only, loading the correct
# ALLOW/DENY policy automatically.
#
# WORKFLOW:
#   1. sudo bash scripts/switch_mac.sh selinux  && sudo reboot
#   2. (after reboot)  sudo bash scripts/run_experiment.sh
#   3. sudo bash scripts/switch_mac.sh apparmor && sudo reboot
#   4. (after reboot)  sudo bash scripts/run_experiment.sh
#   5. sudo bash scripts/switch_mac.sh baseline && sudo reboot
#   6. (after reboot)  sudo bash scripts/run_experiment.sh
#   7. python3 scripts/analyze_results.py --indir results/combined/
#
# Usage: sudo bash scripts/run_experiment.sh [--iters-cont N] [--iters-delay N]

set -e

if [[ $EUID -ne 0 ]]; then
    echo "error: must run as root (sudo bash $0)"; exit 1
fi

ITERS_CONT=10000
ITERS_DELAY=100
BINARY="./mac_benchmark"
BINARY_INSTALLED="/usr/local/bin/mac_benchmark"
BASE="results"

while [[ $# -gt 0 ]]; do
    case $1 in
        --iters-cont)  ITERS_CONT="$2";  shift 2 ;;
        --iters-delay) ITERS_DELAY="$2"; shift 2 ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

log() { echo "[$(date '+%H:%M:%S')] $*"; }

# Build + install binary if needed
[[ -f "$BINARY" ]] || { log "Binary not found — running make..."; make; }
cp "$BINARY" "$BINARY_INSTALLED"
chmod 755 "$BINARY_INSTALLED"

# ---------------------------------------------------------------------
# Detect which MAC is active in this boot
# ---------------------------------------------------------------------
detect_active_mac() {
    if command -v getenforce &>/dev/null; then
        [[ "$(getenforce 2>/dev/null)" == "Enforcing" ]] && { echo "selinux"; return; }
    fi
    if command -v aa-status &>/dev/null && aa-status --enabled 2>/dev/null; then
        echo "apparmor"; return
    fi
    echo "baseline"
}

ACTIVE_MAC=$(detect_active_mac)
log "Active MAC this boot: $ACTIVE_MAC"
log "Active LSMs: $(cat /sys/kernel/security/lsm 2>/dev/null)"
log "Kernel: $(uname -r)"
log "Iterations: continuous=$ITERS_CONT delayed=$ITERS_DELAY"

OUTDIR="$BASE/$ACTIVE_MAC"
mkdir -p "$OUTDIR" "$BASE/combined"

# Helper: run the four (mode x policy) combinations for the active MAC.
# $1 = a command prefix to launch the binary (e.g. "" or "runcon -t mac_benchmark_t")
run_all_combos() {
    local launch="$1"
    $launch "$BINARY_INSTALLED" --iters "$ITERS_CONT"  --mode continuous --policy allow --outdir "$OUTDIR"
    $launch "$BINARY_INSTALLED" --iters "$ITERS_DELAY" --mode delayed    --policy allow --outdir "$OUTDIR"
    $launch "$BINARY_INSTALLED" --iters "$ITERS_CONT"  --mode continuous --policy deny  --outdir "$OUTDIR"
    $launch "$BINARY_INSTALLED" --iters "$ITERS_DELAY" --mode delayed    --policy deny  --outdir "$OUTDIR"
}

case "$ACTIVE_MAC" in

    baseline)
        log "=== Baseline phase (no MAC) ==="
        # No policy; allow and deny are identical here. We still run both so
        # the data layout matches the MAC phases. Outcome validation for the
        # DENY runs will (correctly) report ~0% expected, flagging that there
        # is no MAC to enforce denial — which is the truth for baseline.
        "$BINARY_INSTALLED" --iters "$ITERS_CONT"  --mode continuous --policy allow --outdir "$OUTDIR"
        "$BINARY_INSTALLED" --iters "$ITERS_DELAY" --mode delayed    --policy allow --outdir "$OUTDIR"
        ;;

    apparmor)
        log "=== AppArmor phase ==="

        log "--- Load ALLOW profile ---"
        cp policies/apparmor/mac_benchmark.allow /etc/apparmor.d/mac_benchmark_allow
        apparmor_parser -r /etc/apparmor.d/mac_benchmark_allow
        aa-enforce /etc/apparmor.d/mac_benchmark_allow
        "$BINARY_INSTALLED" --iters "$ITERS_CONT"  --mode continuous --policy allow --outdir "$OUTDIR"
        "$BINARY_INSTALLED" --iters "$ITERS_DELAY" --mode delayed    --policy allow --outdir "$OUTDIR"
        apparmor_parser -R /etc/apparmor.d/mac_benchmark_allow
        rm -f /etc/apparmor.d/mac_benchmark_allow

        log "--- Load DENY profile ---"
        cp policies/apparmor/mac_benchmark.deny /etc/apparmor.d/mac_benchmark_deny
        apparmor_parser -r /etc/apparmor.d/mac_benchmark_deny
        aa-enforce /etc/apparmor.d/mac_benchmark_deny
        "$BINARY_INSTALLED" --iters "$ITERS_CONT"  --mode continuous --policy deny --outdir "$OUTDIR"
        "$BINARY_INSTALLED" --iters "$ITERS_DELAY" --mode delayed    --policy deny --outdir "$OUTDIR"
        apparmor_parser -R /etc/apparmor.d/mac_benchmark_deny
        rm -f /etc/apparmor.d/mac_benchmark_deny
        ;;

    selinux)
        log "=== SELinux phase ==="

        # Build + install the policy module if not present
        if ! semodule -l 2>/dev/null | grep -q "^mac_benchmark"; then
            log "Building + installing SELinux policy module..."
            ( cd policies/selinux && make && sudo semodule -i mac_benchmark.pp )
        fi
        # Label the binary so the domain transition can occur
        restorecon -v "$BINARY_INSTALLED" || \
            semanage fcontext -a -t mac_benchmark_exec_t "$BINARY_INSTALLED" 2>/dev/null && \
            restorecon -v "$BINARY_INSTALLED" || true

        # Run inside the confined domain explicitly via runcon. This guarantees
        # the process is in mac_benchmark_t regardless of the caller's domain.
        LAUNCH="runcon -t mac_benchmark_t -r system_r"
        # Fall back to no prefix if runcon/role is unavailable
        if ! $LAUNCH true 2>/dev/null; then
            log "runcon with system_r failed; trying unconfined_r"
            LAUNCH="runcon -t mac_benchmark_t"
            if ! $LAUNCH true 2>/dev/null; then
                log "WARNING: runcon failed; running without explicit domain."
                log "         The binary's file label should still trigger transition."
                LAUNCH=""
            fi
        fi

        log "--- ALLOW mode (boolean off) ---"
        setsebool mac_benchmark_deny_mode off 2>/dev/null || log "setsebool failed (policy installed?)"
        $LAUNCH "$BINARY_INSTALLED" --iters "$ITERS_CONT"  --mode continuous --policy allow --outdir "$OUTDIR"
        $LAUNCH "$BINARY_INSTALLED" --iters "$ITERS_DELAY" --mode delayed    --policy allow --outdir "$OUTDIR"

        log "--- DENY mode (boolean on) ---"
        setsebool mac_benchmark_deny_mode on 2>/dev/null || log "setsebool failed"
        $LAUNCH "$BINARY_INSTALLED" --iters "$ITERS_CONT"  --mode continuous --policy deny --outdir "$OUTDIR"
        $LAUNCH "$BINARY_INSTALLED" --iters "$ITERS_DELAY" --mode delayed    --policy deny --outdir "$OUTDIR"

        # Reset boolean to a safe default
        setsebool mac_benchmark_deny_mode off 2>/dev/null || true
        ;;
esac

# ---------------------------------------------------------------------
# Merge results collected so far into combined/
# ---------------------------------------------------------------------
log "=== Merging results collected so far ==="
for d in baseline apparmor selinux; do
    [[ -d "$BASE/$d" ]] && cp "$BASE/$d/"*.csv "$BASE/combined/" 2>/dev/null || true
done

{
    header_written=0
    for d in baseline apparmor selinux; do
        if [[ -f "$BASE/$d/summary.csv" ]]; then
            if [[ $header_written -eq 0 ]]; then
                head -1 "$BASE/$d/summary.csv"; header_written=1
            fi
            tail -n +2 "$BASE/$d/summary.csv"
        fi
    done
} > "$BASE/combined/summary.csv" 2>/dev/null || true

log "=== Phase '$ACTIVE_MAC' complete ==="
log ""
log "Progress:"
for d in baseline apparmor selinux; do
    if [[ -d "$BASE/$d" ]] && ls "$BASE/$d"/*.csv &>/dev/null; then
        log "  [DONE] $d"
    else
        log "  [TODO] $d"
    fi
done
log ""
log "If phases remain: sudo bash scripts/switch_mac.sh <next-mac> && sudo reboot"
log "When all done:    python3 scripts/analyze_results.py --indir $BASE/combined/"
