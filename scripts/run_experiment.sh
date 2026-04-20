#!/bin/bash
# Full three-phase experiment: baseline -> AppArmor -> SELinux
# Results are written to results/baseline/, results/apparmor/, results/selinux/
# and merged into results/combined/ for analysis.
#
# Usage: sudo bash scripts/run_experiment.sh

set -e

if [[ $EUID -ne 0 ]]; then
    echo "error: must run as root (sudo bash $0)"; exit 1
fi

BINARY="./mac_benchmark"
ITERS_CONT=10000
ITERS_DELAY=100          # 10s/iter — keep low
BASE="results"

mkdir -p "$BASE"/{baseline,apparmor,selinux,combined}

log() { echo "[$(date '+%H:%M:%S')] $*"; }

[[ -f "$BINARY" ]] || { log "Binary not found — running make..."; make; }

# -------------------------------------------------------------------
# Phase 1: Baseline
# -------------------------------------------------------------------
log "=== Phase 1: Baseline ==="

ORIG_MAC="none"
if aa-status &>/dev/null 2>&1; then
    ORIG_MAC="apparmor"
    aa-complain /etc/apparmor.d/* 2>/dev/null || true
    log "AppArmor set to complain mode"
elif sestatus 2>/dev/null | grep -q "enforcing"; then
    ORIG_MAC="selinux"
    setenforce 0
    log "SELinux set to permissive"
fi

$BINARY --iters $ITERS_CONT  --mode continuous --outdir "$BASE/baseline"
$BINARY --iters $ITERS_DELAY --mode delayed    --outdir "$BASE/baseline"
log "Phase 1 done"

# -------------------------------------------------------------------
# Phase 2: AppArmor enforcing
# -------------------------------------------------------------------
log "=== Phase 2: AppArmor ==="
if command -v aa-enforce &>/dev/null; then
    aa-enforce /etc/apparmor.d/* 2>/dev/null || true
    log "AppArmor status: $(aa-status 2>/dev/null | grep 'enforce mode' || echo 'unknown')"
    $BINARY --iters $ITERS_CONT  --mode continuous --outdir "$BASE/apparmor"
    $BINARY --iters $ITERS_DELAY --mode delayed    --outdir "$BASE/apparmor"
    log "Phase 2 done"
else
    log "AppArmor not available — skipping Phase 2"
    log "Install: sudo apt install apparmor apparmor-utils"
fi

# -------------------------------------------------------------------
# Phase 3: SELinux enforcing
# -------------------------------------------------------------------
log "=== Phase 3: SELinux ==="
if command -v setenforce &>/dev/null && sestatus &>/dev/null 2>&1; then
    command -v aa-complain &>/dev/null && aa-complain /etc/apparmor.d/* 2>/dev/null || true
    setenforce 1
    log "SELinux status: $(sestatus | grep 'SELinux status')"
    $BINARY --iters $ITERS_CONT  --mode continuous --outdir "$BASE/selinux"
    $BINARY --iters $ITERS_DELAY --mode delayed    --outdir "$BASE/selinux"
    setenforce 0
    log "Phase 3 done"
else
    log "SELinux not available — skipping Phase 3"
    log "Install: sudo apt install selinux-basics selinux-policy-default && sudo selinux-activate"
fi

# -------------------------------------------------------------------
# Merge + restore
# -------------------------------------------------------------------
log "=== Merging results ==="
cp "$BASE"/baseline/*.csv "$BASE/combined/" 2>/dev/null || true
cp "$BASE"/apparmor/*.csv "$BASE/combined/" 2>/dev/null || true
cp "$BASE"/selinux/*.csv  "$BASE/combined/" 2>/dev/null || true

if [[ "$ORIG_MAC" == "apparmor" ]]; then
    aa-enforce /etc/apparmor.d/* 2>/dev/null || true
elif [[ "$ORIG_MAC" == "selinux" ]]; then
    setenforce 1
fi

log "=== Experiment complete ==="
log "Results: $BASE/{baseline,apparmor,selinux,combined}/"
log "Next step: python3 scripts/analyze_results.py --indir $BASE/combined/"