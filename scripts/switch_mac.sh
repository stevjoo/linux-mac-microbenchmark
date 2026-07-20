#!/bin/bash
# Switch the active Linux Security Module on openSUSE Leap 16 by editing
# the GRUB kernel command line. A reboot is required after running this.
#
# Usage:
#   sudo bash scripts/switch_mac.sh selinux    # SELinux enforcing
#   sudo bash scripts/switch_mac.sh apparmor   # AppArmor
#   sudo bash scripts/switch_mac.sh baseline   # no MAC (capability only)
#
# After running, reboot and verify with: cat /proc/cmdline
#
# Based on the official openSUSE wiki procedure:
# https://en.opensuse.org/How_to_switch_from_SELinux_to_AppArmor_in_Leap_16

set -e

if [[ $EUID -ne 0 ]]; then
    echo "error: must run as root (sudo bash $0)"; exit 1
fi

TARGET="$1"
GRUB_FILE="/etc/default/grub"

if [[ -z "$TARGET" ]]; then
    echo "Usage: sudo bash $0 {selinux|apparmor|baseline}"
    exit 1
fi

# Determine the security= argument string for each target
case "$TARGET" in
    selinux)
        SEC_ARGS="security=selinux selinux=1 enforcing=1 apparmor=0"
        ;;
    apparmor)
        SEC_ARGS="security=apparmor apparmor=1 selinux=0"
        # Make sure AppArmor is installed before switching to it
        if ! command -v aa-status &>/dev/null; then
            echo "AppArmor not installed. Installing pattern..."
            zypper install -y --type pattern apparmor
        fi
        ;;
    baseline)
        SEC_ARGS="security=none selinux=0 apparmor=0"
        ;;
    *)
        echo "error: unknown target '$TARGET' (use selinux|apparmor|baseline)"
        exit 1
        ;;
esac

# Backup GRUB config (timestamped) before touching it
BACKUP="${GRUB_FILE}.bak.$(date +%Y%m%d_%H%M%S)"
cp "$GRUB_FILE" "$BACKUP"
echo "Backed up $GRUB_FILE -> $BACKUP"

# Read the current GRUB_CMDLINE_LINUX_DEFAULT line
CURRENT=$(grep '^GRUB_CMDLINE_LINUX_DEFAULT=' "$GRUB_FILE" | head -1)
if [[ -z "$CURRENT" ]]; then
    echo "error: GRUB_CMDLINE_LINUX_DEFAULT not found in $GRUB_FILE"
    exit 1
fi

# Extract the value between the quotes
VALUE=$(echo "$CURRENT" | sed -E 's/^GRUB_CMDLINE_LINUX_DEFAULT="(.*)"$/\1/')

# Strip any existing MAC-related parameters
CLEANED=$(echo "$VALUE" | sed -E \
    -e 's/security=[^ ]*//g' \
    -e 's/selinux=[^ ]*//g' \
    -e 's/enforcing=[^ ]*//g' \
    -e 's/apparmor=[^ ]*//g' \
    -e 's/  +/ /g' \
    -e 's/^ //' -e 's/ $//')

# Build the new value
if [[ -n "$SEC_ARGS" ]]; then
    NEW_VALUE="$CLEANED $SEC_ARGS"
else
    NEW_VALUE="$CLEANED"
fi
NEW_VALUE=$(echo "$NEW_VALUE" | sed -E 's/  +/ /g; s/^ //; s/ $//')

# Write the new line back
sed -i "s|^GRUB_CMDLINE_LINUX_DEFAULT=.*|GRUB_CMDLINE_LINUX_DEFAULT=\"$NEW_VALUE\"|" "$GRUB_FILE"

echo "Updated GRUB command line:"
echo "  $NEW_VALUE"

# Rebuild GRUB config
echo "Rebuilding GRUB config..."
grub2-mkconfig -o /boot/grub2/grub.cfg 2>/dev/null || true
if [ -d /boot/efi/EFI/opensuse ]; then
    grub2-mkconfig -o /boot/efi/EFI/opensuse/grub.cfg 2>/dev/null || true
fi
if command -v pbl &>/dev/null; then
    pbl --install 2>/dev/null || true
fi

echo ""
echo "=========================================================="
echo "  MAC target set to: $TARGET"
echo "  REBOOT NOW for the change to take effect:"
echo "      sudo reboot"
echo ""
echo "  After reboot, verify with:"
echo "      cat /proc/cmdline"
echo "      ./mac_benchmark --help   (shows detected MAC at top)"
echo "=========================================================="
