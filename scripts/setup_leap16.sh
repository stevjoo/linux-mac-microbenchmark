#!/bin/bash
# One-time setup for openSUSE Leap 16 to prepare the benchmark environment.
#
# On Leap 16, SELinux is the DEFAULT MAC (enforcing). AppArmor is optional and
# installed manually. This installs tooling for BOTH so you can switch between
# them via GRUB (scripts/switch_mac.sh) and benchmark each.
#
# Usage: sudo bash scripts/setup_leap16.sh

set -e

if [[ $EUID -ne 0 ]]; then
    echo "error: must run as root (sudo bash $0)"; exit 1
fi

echo "=== Distro detection ==="
DISTRO=$(grep -E '^ID=' /etc/os-release | cut -d'=' -f2 | tr -d '"')
VERSION=$(grep -E '^VERSION=' /etc/os-release | cut -d'=' -f2 | tr -d '"')
echo "Distro:  $DISTRO"
echo "Version: $VERSION"
echo "Kernel:  $(uname -r)"

case "$DISTRO" in
    opensuse-leap|opensuse-tumbleweed|opensuse-slowroll|sle*) ;;
    *) echo "WARNING: targets openSUSE Leap 16. You are on: $DISTRO";;
esac

echo ""
echo "=== Build tools ==="
zypper install -y gcc make git pkg-config

echo ""
echo "=== SELinux tooling (default MAC on Leap 16) ==="
zypper install -y --replacefiles \
    selinux-policy-devel \
    policycoreutils \
    policycoreutils-python-utils \
    setools-console || echo "Note: some SELinux packages may already be present"
# restorecond is optional; install if available
zypper install -y restorecond 2>/dev/null || true

echo ""
echo "=== AppArmor (optional MAC, manual on Leap 16) ==="
# Install the AppArmor pattern per the openSUSE wiki; fall back to individual pkgs
zypper install -y --type pattern apparmor 2>/dev/null || \
    zypper install -y apparmor-parser apparmor-utils apparmor-profiles

echo ""
echo "=== Python analysis dependencies ==="
zypper install -y python3 python3-pip
pip3 install --upgrade pandas matplotlib numpy

echo ""
echo "=== Stable-benchmark system tweaks ==="

if [[ -d /sys/devices/system/cpu/cpu0/cpufreq ]]; then
    echo "Setting CPU governor to performance"
    for c in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
        echo performance > "$c" 2>/dev/null || true
    done
else
    echo "cpufreq not present (normal in a VM) — host controls frequency"
fi

echo "Disabling swap"
swapoff -a 2>/dev/null || true

echo "Disabling noisy services"
for svc in packagekit cups bluetooth ModemManager; do
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
done

echo ""
echo "=== Current MAC status ==="
command -v getenforce &>/dev/null && echo "SELinux: $(getenforce 2>/dev/null)"
command -v aa-status  &>/dev/null && echo "AppArmor: $(aa-status --enabled 2>&1 && echo enabled || echo 'installed, inactive')"
echo "Active LSMs: $(cat /sys/kernel/security/lsm 2>/dev/null)"

cat <<'EOF'

=== Setup complete ===

1. Apply benchmark preflight system tweaks:
    sudo bash scripts/preflight_check.sh --fix

2. Build and install the benchmark:
    make
    sudo make install

3. Run the experiment across THREE boots (one MAC each):

    sudo bash scripts/switch_mac.sh selinux  && sudo reboot
    # after reboot:
    sudo bash scripts/run_experiment.sh

    sudo bash scripts/switch_mac.sh apparmor && sudo reboot
    sudo bash scripts/run_experiment.sh

    sudo bash scripts/switch_mac.sh baseline && sudo reboot
    sudo bash scripts/run_experiment.sh

Finally:
    python3 scripts/analyze_results.py --indir results/combined/

EOF
