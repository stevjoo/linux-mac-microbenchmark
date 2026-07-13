#!/bin/bash
# Pre-flight check: verifies the VM is configured for clean benchmarking.
# Run this before each benchmark session. Read-only — changes nothing except
# optionally applying recommended runtime tweaks when run with --fix.
#
# Usage:
#   bash scripts/preflight_check.sh          # report only
#   sudo bash scripts/preflight_check.sh --fix   # apply safe runtime fixes

FIX=0
[[ "$1" == "--fix" ]] && FIX=1

PASS=0; WARN=0
ok()   { echo "  [ OK ] $*"; PASS=$((PASS+1)); }
warn() { echo "  [WARN] $*"; WARN=$((WARN+1)); }

echo "=== Environment ==="
echo "  Distro : $(grep -E '^PRETTY_NAME=' /etc/os-release | cut -d'"' -f2)"
echo "  Kernel : $(uname -r)"
echo "  vCPUs  : $(nproc)"
echo "  RAM    : $(free -h | awk '/^Mem:/{print $2}')"
echo "  Active MAC LSMs: $(cat /sys/kernel/security/lsm 2>/dev/null)"

echo ""
echo "=== Checks ==="

# 1. CPU count — 1 is ideal for low jitter
if [[ "$(nproc)" -eq 1 ]]; then
    ok "Single vCPU (minimizes scheduler jitter)"
else
    warn "$(nproc) vCPUs detected. 1 vCPU is recommended for lowest jitter."
fi

# 2. CPU governor
GOV_FILE=/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor
if [[ -f "$GOV_FILE" ]]; then
    GOV=$(cat "$GOV_FILE")
    if [[ "$GOV" == "performance" ]]; then
        ok "CPU governor = performance"
    else
        warn "CPU governor = $GOV (recommend 'performance')"
        if [[ $FIX -eq 1 ]]; then
            for c in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
                echo performance > "$c" 2>/dev/null && echo "       -> set $c to performance"
            done
        fi
    fi
else
    ok "No cpufreq (typical in a VM; host controls frequency)"
fi

# 3. Swap
SWAP=$(free | awk '/^Swap:/{print $2}')
if [[ "$SWAP" -eq 0 ]]; then
    ok "Swap disabled (no paging noise)"
else
    warn "Swap is enabled. Recommend 'sudo swapoff -a' during benchmarking."
    [[ $FIX -eq 1 ]] && swapoff -a 2>/dev/null && echo "       -> swap disabled"
fi

# 4. Noisy services
for svc in packagekit cups bluetooth ModemManager snapd; do
    if systemctl is-active "$svc" &>/dev/null; then
        warn "Service '$svc' is running (can steal CPU)."
        [[ $FIX -eq 1 ]] && systemctl stop "$svc" 2>/dev/null && echo "       -> stopped $svc"
    fi
done
[[ $WARN -eq 0 ]] && ok "No known noisy services running"

# 5. Binary installed
if [[ -x /usr/local/bin/mac_benchmark ]]; then
    ok "Benchmark binary installed at /usr/local/bin/mac_benchmark"
else
    warn "Binary not installed. Run: make && sudo make install"
fi

# 6. Load average (should be near zero before starting)
LOAD=$(awk '{print $1}' /proc/loadavg)
echo "  [INFO] Current 1-min load average: $LOAD (lower is better before starting)"

echo ""
echo "=== Summary: $PASS OK, $WARN warnings ==="
if [[ $WARN -gt 0 && $FIX -eq 0 ]]; then
    echo "Re-run with: sudo bash scripts/preflight_check.sh --fix   to apply safe fixes."
fi

cat <<'EOF'

Reminder for VMware on Windows 11 host:
  - Close other Windows apps; pause Windows Defender real-time scan.
  - Pause Windows Update during the run.
  - On a laptop: plug in power, set Windows power mode to "Best performance".
  - In VMware VM settings: 1 core, "Virtualize Intel VT-x/EPT" on,
    "Synchronize guest time with host" OFF, 3D acceleration OFF.
EOF
