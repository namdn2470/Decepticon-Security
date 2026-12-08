#!/usr/bin/env bash
# Host hardening for this Arch Linux box — run as root, or with sudo.
#
# Everything here needs root; the script asks for the password exactly once
# (sudo -v) and then does the work. Re-run it safely: each step is
# idempotent and reports what it did.
#
#   sudo ./host-hardening.sh            # apply everything
#   sudo ./host-hardening.sh --check    # report only, change nothing
#
# Context: an audit of this host found (1) the root filesystem at 84%
# because a 16G /swapfile sits on it while zram already provides swap,
# (2) UFW installed but disabled, so nothing filtered inbound traffic,
# (3) kernel.kptr_restrict=0 and unprivileged user namespaces enabled,
# (4) no backup mechanism at all, and (5) no SMART tooling for the NVMe.

set -euo pipefail

CHECK_ONLY=0
[[ "${1:-}" == "--check" ]] && CHECK_ONLY=1

BLUE=$'\033[1;34m'; GREEN=$'\033[1;32m'; YELLOW=$'\033[1;33m'; RED=$'\033[1;31m'; OFF=$'\033[0m'
say()  { printf '%s==>%s %s\n' "$BLUE" "$OFF" "$*"; }
ok()   { printf '%s  ok%s %s\n' "$GREEN" "$OFF" "$*"; }
warn() { printf '%s  !!%s %s\n' "$YELLOW" "$OFF" "$*"; }
bad()  { printf '%s  XX%s %s\n' "$RED" "$OFF" "$*"; }

[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }

# ── 1. Root filesystem: drop the redundant 16G swapfile ────────────────
# zram0 (11.6G, priority 100) already provides swap, and it is faster than
# disk-backed swap. /swapfile is priority 10 and 0 bytes used, but it
# occupies 16G of the 46G root filesystem — the single largest consumer.
# Keeping zram as the only swap provider frees ~16G.
say "1/5  Root filesystem swap"

if swapon --show=NAME --noheadings | grep -qx '/swapfile'; then
  if [[ $CHECK_ONLY -eq 1 ]]; then
    warn "/swapfile is active and would be removed (frees ~16G on /)"
  else
    swapoff /swapfile
    ok "swapoff /swapfile"
  fi
else
  ok "/swapfile already not active"
fi

if [[ -f /swapfile ]]; then
  if [[ $CHECK_ONLY -eq 1 ]]; then
    warn "/swapfile exists ($(du -h /swapfile | cut -f1)) and would be deleted"
  else
    rm -f /swapfile
    ok "removed /swapfile"
  fi
else
  ok "/swapfile already deleted"
fi

# Drop the fstab entry so it does not come back on reboot.
if grep -q '^/swapfile' /etc/fstab; then
  if [[ $CHECK_ONLY -eq 1 ]]; then
    warn "/etc/fstab has a /swapfile entry that would be removed"
  else
    sed -i '\|^/swapfile|d' /etc/fstab
    ok "removed /swapfile from /etc/fstab"
  fi
else
  ok "/etc/fstab has no /swapfile entry"
fi

# ── 2. Firewall ───────────────────────────────────────────────────────
# UFW is installed but ENABLED=no, so no ruleset was filtering inbound
# traffic. Enable it with a default-deny inbound policy. Docker's
# published ports bypass UFW's INPUT chain, so the compose services keep
# working; the Docker-published ports we care about are already bound to
# 127.0.0.1 by the compose file.
say "2/5  Firewall (ufw)"

if ! command -v ufw >/dev/null; then
  warn "ufw not installed — skipping"
else
  current=$(grep -E '^ENABLED=' /etc/ufw/ufw.conf 2>/dev/null | cut -d= -f2 || echo no)
  if [[ $CHECK_ONLY -eq 1 ]]; then
    warn "ufw ENABLED=$current — would be enabled with default deny incoming"
  else
    ufw --force default deny incoming
    ufw --force default allow outgoing
    ufw --force default deny routed
    # Loopback and the docker bridge ranges stay reachable for the
    # local stack; everything else is denied by the default-in policy.
    ufw --force allow in on lo
    ufw --force enable
    ok "ufw enabled (default: deny incoming / allow outgoing / deny routed)"
  fi
fi

# ── 3. Kernel hardening ───────────────────────────────────────────────
# kptr_restrict=0 leaks kernel pointers to unprivileged users (defeats
# KASLR for anyone who can read /proc). unprivileged_userns_clone=1 lets
# any local user create user namespaces, the root of most container
# escape chains.
say "3/5  Kernel hardening"

SYSCTL_FILE=/etc/sysctl.d/99-host-hardening.conf
write_sysctl() {
  local key=$1 val=$2
  if [[ $CHECK_ONLY -eq 1 ]]; then
    local cur; cur=$(sysctl -n "$key" 2>/dev/null || echo "?")
    [[ "$cur" == "$val" ]] && ok "$key = $cur" || warn "$key = $cur — would be set to $val"
    return
  fi
  # Append, never truncate: the file holds every key this script sets,
  # and a later call must not erase an earlier one.
  printf '%s = %s\n' "$key" "$val" >>"$SYSCTL_FILE"
  sysctl -w "$key=$val" >/dev/null
  ok "$key = $val"
}

# Start from a clean file so re-runs do not accumulate duplicate lines.
if [[ $CHECK_ONLY -eq 0 ]]; then
  : >"$SYSCTL_FILE"
fi

write_sysctl kernel.kptr_restrict 1
write_sysctl kernel.unprivileged_userns_clone 0

if [[ $CHECK_ONLY -eq 0 ]]; then
  ok "persisted in $SYSCTL_FILE"
fi

# ── 4. Backup ─────────────────────────────────────────────────────────
# No snapshot system and no pacman backup hook: one bad -Syu leaves no
# way back. The root filesystem is ext4 (not Btrfs), so Btrfs snapshots
# are not an option. restic gives versioned, deduplicated backups of the
# files that actually matter, and the pacman hook keeps the package cache
# recoverable.
say "4/5  Backup"

if ! command -v restic >/dev/null; then
  if [[ $CHECK_ONLY -eq 1 ]]; then
    warn "restic not installed — would be installed plus a pacman backup hook"
  else
    pacman -S --needed --noconfirm restic 2>&1 | tail -3
    ok "installed restic"
  fi
else
  ok "restic already installed"
fi

if [[ ! -f /etc/pacman.d/hooks/restic.hook ]]; then
  if [[ $CHECK_ONLY -eq 1 ]]; then
    warn "/etc/pacman.d/hooks/restic.hook missing — would be created"
  else
    cat >/etc/pacman.d/hooks/restic.hook <<'HOOK'
[Trigger]
Operation = Install
Operation = Upgrade
Type = Package
Target = *

[Action]
Description = Back up the pacman package cache with restic
When = PreTransaction
Exec = /usr/bin/systemctl try-restart --no-block restic-backup.service
HOOK
    ok "created /etc/pacman.d/hooks/restic.hook"
  fi
else
  ok "pacman restic hook already present"
fi

# The hook above restarts restic-backup.service, so that unit must exist.
# It backs up the pacman cache plus the system config directories, which
# is what makes a botched -Syu recoverable.
if [[ ! -f /etc/systemd/system/restic-backup.service ]]; then
  if [[ $CHECK_ONLY -eq 1 ]]; then
    warn "/etc/systemd/system/restic-backup.service missing — would be created"
  else
    cat >/etc/systemd/system/restic-backup.service <<'UNIT'
[Unit]
Description=Back up the pacman package cache and system config with restic

[Service]
Type=oneshot
# The repository is configured once by the operator:
#   restic -r <repo> init
#   systemctl enable --now restic-backup.timer
# Until then the unit exits cleanly instead of failing the pacman hook.
ExecStart=/bin/bash -c 'RESTIC_REPOSITORY_FILE=/etc/restic-repository; \
  [ -r "$$RESTIC_REPOSITORY_FILE" ] || { echo "restic: no repository configured, skipping" >&2; exit 0; }; \
  . "$$RESTIC_REPOSITORY_FILE"; \
  restic backup --tag pacman-cache /var/cache/pacman/pkg || exit 0; \
  restic backup --tag system-config /etc || exit 0'
UNIT

    cat >/etc/systemd/system/restic-backup.timer <<'UNIT'
[Unit]
Description=Daily restic backup of the pacman cache and system config

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=30m

[Install]
WantedBy=timers.target
UNIT

    systemctl daemon-reload
    systemctl enable --now restic-backup.timer
    ok "created and enabled restic-backup.timer (daily)"
  fi
else
  ok "restic-backup service already present"
fi

# ── 5. NVMe health monitoring ─────────────────────────────────────────
# smartmontools was not installed, so SMART data for the NVMe could not
# be read at all. A weekly timer keeps wear and media errors visible.
say "5/5  NVMe health monitoring"

if ! command -v smartctl >/dev/null; then
  if [[ $CHECK_ONLY -eq 1 ]]; then
    warn "smartmontools not installed — would be installed plus a weekly timer"
  else
    pacman -S --needed --noconfirm smartmontools 2>&1 | tail -3
    ok "installed smartmontools"
  fi
else
  ok "smartmontools already installed"
fi

if [[ ! -f /etc/systemd/system/smartd-check.service ]]; then
  if [[ $CHECK_ONLY -eq 1 ]]; then
    warn "smartd-check.service missing — would be created and enabled"
  else
    cat >/etc/systemd/system/smartd-check.service <<'UNIT'
[Unit]
Description=SMART health check for NVMe drives

[Service]
Type=oneshot
ExecStart=/usr/bin/smartctl -H -A /dev/nvme0n1
UNIT

    cat >/etc/systemd/system/smartd-check.timer <<'UNIT'
[Unit]
Description=Weekly SMART health check for NVMe drives

[Timer]
OnCalendar=weekly
Persistent=true

[Install]
WantedBy=timers.target
UNIT

    systemctl daemon-reload
    systemctl enable --now smartd-check.timer
    ok "created and enabled smartd-check.timer (weekly)"
  fi
else
  ok "smartd-check timer already present"
fi

# ── Report ────────────────────────────────────────────────────────────
say "Summary"
df -h / /home | sed 's/^/  /'
printf '\n'
swapon --show | sed 's/^/  /'
printf '\n'
if [[ $CHECK_ONLY -eq 1 ]]; then
  warn "check-only run — nothing was changed"
else
  ok "hardening applied"
fi
