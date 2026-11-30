#!/usr/bin/env bash
# Installs or updates the 2Secret sync server on Debian or Ubuntu: in a
# Proxmox LXC container (create-lxc.sh makes one), a VM or any server. Run
# as root. See docs/PUBLIC-SERVER.md.
#
#   install.sh [options]
#
#   --tunnel-token TOKEN  Connect this machine to a Cloudflare Tunnel
#   --version vX.Y.Z      Install this version instead of the newest
#   --signups MODE        open (default), invite or closed
#   --invite-codes CODES  Comma separated invite codes (with --signups invite)
#   --storage-mb N        Storage per account in MB (default 20, 0 = no limit)
#   --signups-per-ip N    New accounts per address per day (default 5, 0 = no limit)
#   --max-accounts N      Accept no new accounts after N (default: no limit)
#   --ip-header NAME      Header with the client's address, set by the proxy
#                         (default CF-Connecting-IP with a Cloudflare Tunnel,
#                         else none: a client could set the header itself)
#   --listen ADDR         Address to listen on (default 127.0.0.1:8743). With
#                         cloudflared in another container: 0.0.0.0:8743
#   --trusted-proxy IPS   Proxies on other machines whose --ip-header is believed,
#                         comma separated, e.g. the cloudflared container's address
#   --no-web              Do not serve the web vault
#   --no-auto-update      Do not install new versions automatically
#   --update              Only update an installed server (the daily timer)
#   --download-only DIR   Download and verify a release into DIR, change nothing
#
# Sets up: the server as a systemd service (127.0.0.1:8743) with its data in
# /var/lib/2secret, its settings in /etc/2secret/server.env, a database backup
# every night in /var/backups/2secret (kept 14 days), signed automatic updates
# every night, security updates of the system every day (unattended-upgrades,
# no reboots), logs kept 14 days, and optionally cloudflared.
set -euo pipefail

REPO=joostiphone/2Secret
# Public keys that sign update.json (crates/core/src/update_keys.txt).
UPDATE_KEYS=(szLMLOdfhjWs5oMdLfeXR23tZEpjEjn1D+lJFRDBWFY=)
# ML-DSA-65 public keys whose signature (update.json.mldsa.sig) is required
# too (crates/core/src/update_keys_mldsa.txt). None: Ed25519 only.
UPDATE_KEYS_MLDSA=(DwJVBc+qMWb4mHuvl8oG9bHTL5wNEOW0NYPSkrMs2/grjHNNjEryTSb1Sc7GsZB7WanW7faHqH2XG4o489I98bMVh9o8DE8eeP9SaMNO78Csgt646nWl4dgQVZWewO1BEXXlL9NzD4VOLhpcC5vuBr4l3r0QoTYMRUzO5sG8kE5G0zxYuAzmD7LEy5xXr9Ivw4tfA+9zyXQMf9eT0vKc7Nb8Tv5GxmwHts+YSKrg6PKk0j/DBRK9BIlG+C5OCpsBepfKozMOejh+C13vXPvercgksj5fjc0A3fgjWpRhsPAKDHKryVgZV59cBHKdWokGhI0lLTuoKBI92ckvoaIvXnpg1gOHBCbP8W980nrc5IqLHVBs3ygiXCEhSTis+5ZNimbPEV2ydE7hkyYdBtGCvLSHv7iOzTqwp6rT771jVp6PFAL0CZlrDV0/b1F9a+48t09A4bDjot9g/b7kwpNVlbOFLQvsKNCw8jEsRm/kNJjMUs2ojS9OM48iJbeRESf++kGuRQ+fcG8CQ4g8ivEfiPuKMXMs0Zn/Msi7YCAmNNEOMoZNKZTqxYx3RS3jMEBRpUIh8azHHY1CybjMPOkwAGV4vSceHKt0g7a9BISteQcP6rdZC36bC0CDX9buHu3XbMRRMRnI3lCdRatCqOdyi3pVitM6N8IAdywDZRg4XP+MNfdiCO+dw33acO8NG3StEXMFe3KEQuuLTEEhHBEEcE9/L+AWJR5yPPkCEcozWS2/1pwG7YrT+JZsyjPdq7uutblqUE6p8NVAy3qYujd/hmHrf0HtWTLVfE6rn3/JTgtjLT4DnJjPVCYC7cglIWuijK14GbrrFbAsiO9jDS1e1atYiyaZTx76Lv6uNsa8Pgn/G8fRrMAs4tDpNc9ATqu3YabLKrtJuwAYik6oIcqSiA4fWZ915TDhzI+DqqwFMywWkFPUgU2S6WjtZIFUHaxqN1oKoJXwjvAkeIMX12HBjTEoTT7auEhfWjUdYXo7uRQDuYzVOeN3lsdluh/iqfayVwCLD+BinYB3BzmCjw8ZCuAHFpDamFzjSrQ+dXxpbjFuGT8Tx90ffJKkIKUN6y5/lQuSqDv7M/10EzyArMIBDRIIvPeUTX5U1ZOx2lmumxqR5xQI7mWuRbAEV5tDC3qD/jVGzQt2hurUDp/q6vG2TCxOtZu8SictE7JOEChJ9yX0lJzo1W31Gi8LEtUXVL5NfbB4WggPdh5WZTtpJ2kWUlmSU1yj7VC2u+iuZiWfoGlcnf4XVherj7iP9hMeJ9MZBE998Cl9sDOorIgXck7yOKJbQ2nPccVi0h7dfyEwSE4vA0UNZy2k8MyGW51cXLL2BsbFATudcBCfdsbIQwm/EOc2vqodyq8Yrfy3KyYn87EZgjoapLVXVJ+B/fMfdUzBsSBnrIPnR9HH6jlgwuRI2DMeekNjAdj/J3/e1ZDM8gfHGw1Bz46MOuxyiA7PcCKagogjEi7a6aXYQuUqftcuBXdZFgwwcGpGEsrIawuK05wuByOSkTT1MzYRa2uWQkO+rE/03IvRDMuLff+FkwYdmV/VvHsJWSWLEK7Ou+i2amSpgr8DQkV5DKPV65P5uY0ao797FqdyyvfqqYLkNAZAffGUZ3Yt93ykf1MXAGnXTzRXtnvYRCcgnR7Rx9YHEXIOg88g3OVwFwkeCiCJH2kNhUT1YnNkbCW53puhGfD6SojxSoOQSsU9jtFP7kIwCEC6mjqvMY2OdYBrh+8vPDPAyCOepg4zavu3WNT9dlc+jZlX8hiS69CN3eb2NlSHJojVTmq6lCu5u+xaA8TPDgZIeqUJ/thlfHT8j/VcpEH4vM+p3VPH1dCBBZ9WUARUL49/amLZ44+foZXOviKPLPKvt/ZEtHHDRTYNToRAV2UZyzfaYEMertMLqmkGpGvv4luAGfzS+snwnO8jlhqeAawugiVmbECRwjVRZCpZMdTJjQoqKduZr0li0Em/fVCbxA2NrkRWSWJ2RyA9oNklXRXtW4DRTLec8fHXFv9R9asaTVN/hLETyHZxJ9fvNqfHmQJkatA4H9nfyoAT+z7wNKZbk/Du8k+mv/TFikLQqvZxt4q5+YLxE9sugcfYgwC1fFhjmikoRprGnRw3NbdfMcJH30gpYb2Q6Vbrr8CWNbX97OKFhgSbtkOnS9XYJCASR2MrILWLZGdcWlMRqonpFZ9oJDTKVrDEsdSrzoTz4XjW62hHVRelKlaj81IgRVxAC5IIaK86SgpBwqEE1FYdrPIQKi96Lx6+fSXDTgqC7lNy1G8rNwofDyLAFqFk9sJNXPCJxpfHZXf3gH8IBQHZhnTz4aKELY+PB63/ZFN2/GK+g0frbjD9vKzNX52E8zQS3fYl04rciB8GwalbA05hwxL+XztNnFuGvLk+mDSTpi0w7qt9utcx9Fah2AHMzOVLYX1mvHeSM+mCVwcyBA08L3vwLSnwyZrPsEiwS3VmvOFFozYaacb7S2tMJ8PAZykEWgySYoxRhCiBlyO2IAXJZtxf08+w/si47anFKlilS/6kDZ6vuRz+D7/h32XwQ5Ut834DJn3Ogz82W/YGbP8gNaLoZSjzvpSDsLaaR7mf8eCyvTA=)

BIN=/usr/local/bin/2secret-server
WEB=/usr/local/share/2secret/web
DATA=/var/lib/2secret
CONF=/etc/2secret/server.env
BACKUPS=/var/backups/2secret
SELF=/usr/local/sbin/2secret-install
APT_CONF=/etc/apt/apt.conf.d/52-2secret-security-updates

tunnel_token="" version=latest signups=open invite_codes="" storage_mb=20 signups_per_ip=5
max_accounts="" ip_header="" web=1 auto_update=1 mode=install download_dir=""
listen=127.0.0.1:8743 trusted_proxies=""

die() {
  echo "error: $*" >&2
  exit 1
}
say() { echo "==> $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --tunnel-token) tunnel_token="${2:?}" && shift ;;
    --version) version="${2:?}" && shift ;;
    --signups) signups="${2:?}" && shift ;;
    --invite-codes) invite_codes="${2:?}" && shift ;;
    --storage-mb) storage_mb="${2:?}" && shift ;;
    --signups-per-ip) signups_per_ip="${2:?}" && shift ;;
    --max-accounts) max_accounts="${2:?}" && shift ;;
    --ip-header) ip_header="${2:?}" && shift ;;
    --listen) listen="${2:?}" && shift ;;
    --trusted-proxy) trusted_proxies="${2:?}" && shift ;;
    --no-web) web=0 ;;
    --no-auto-update) auto_update=0 ;;
    --update) mode=update ;;
    --download-only) mode=download && download_dir="${2:?}" && shift ;;
    -h | --help) sed -n '2,/^set -e/p' "$0" | sed '$d; s/^# \{0,1\}//' && exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
  shift
done
case "$signups" in open | invite | closed) ;; *) die "--signups must be open, invite or closed" ;; esac
[ "$signups" != invite ] || [ -n "$invite_codes" ] || die "--signups invite needs --invite-codes"
for n in "$storage_mb" "$signups_per_ip" ${max_accounts:+"$max_accounts"}; do
  [[ "$n" =~ ^[0-9]+$ ]] || die "not a number: $n"
done
if [ -z "$ip_header" ]; then
  if [ -n "$tunnel_token" ] || systemctl is-enabled --quiet cloudflared 2> /dev/null; then
    ip_header=CF-Connecting-IP
  else
    ip_header=none
  fi
fi

download() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"; }

# update.json must be signed with one of UPDATE_KEYS (Ed25519) and, when
# UPDATE_KEYS_MLDSA lists keys, with one of those (ML-DSA-65) as well: the
# signature in $3. OpenSSL checks ML-DSA from version 3.5 (Debian 13); an
# older OpenSSL checks Ed25519 only, with a warning.
verify_signature() {
  local json="$1" sig="$2" mldsa_sig="${3:-}" tmp key valid=""
  tmp="$(mktemp -d)"
  if base64 -d < "$sig" > "$tmp/signature" 2> /dev/null; then
    for key in "${UPDATE_KEYS[@]}"; do
      # Raw 32-byte key → DER SubjectPublicKeyInfo.
      { printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; printf '%s' "$key" | base64 -d; } > "$tmp/key.der"
      if openssl pkeyutl -verify -pubin -keyform DER -inkey "$tmp/key.der" -rawin \
        -in "$json" -sigfile "$tmp/signature" > /dev/null 2>&1; then
        valid=1
        break
      fi
    done
  fi
  if [ -z "$valid" ]; then
    rm -rf "$tmp"
    die "update.json is not signed with 2Secret's key: not installing"
  fi
  if [ "${#UPDATE_KEYS_MLDSA[@]}" -gt 0 ]; then
    if ! openssl list -signature-algorithms 2> /dev/null | grep -qi 'ML-DSA-65'; then
      echo "warning: $(openssl version) cannot check ML-DSA signatures (OpenSSL 3.5 can, as in Debian 13): checked the Ed25519 signature only" >&2
    else
      valid=""
      if [ -n "$mldsa_sig" ] && [ -s "$mldsa_sig" ] && base64 -d < "$mldsa_sig" > "$tmp/mldsa" 2> /dev/null; then
        for key in "${UPDATE_KEYS_MLDSA[@]}"; do
          # Raw 1952-byte key → DER SubjectPublicKeyInfo (OID 2.16.840.1.101.3.4.3.18).
          { printf '\x30\x82\x07\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x03\x82\x07\xa1\x00'
            printf '%s' "$key" | base64 -d; } > "$tmp/mldsa.der"
          if openssl pkeyutl -verify -pubin -keyform DER -inkey "$tmp/mldsa.der" -rawin \
            -in "$json" -sigfile "$tmp/mldsa" > /dev/null 2>&1; then
            valid=1
            break
          fi
        done
      fi
      if [ -z "$valid" ]; then
        rm -rf "$tmp"
        die "update.json has no valid ML-DSA signature from 2Secret (update.json.mldsa.sig): not installing"
      fi
    fi
  fi
  rm -rf "$tmp"
}

# Download the server and web vault of a release into $1 and check them
# against the signed update.json. Sets $release_version.
fetch_release() {
  local dir="$1" base prefix target url sha size file
  if [ "$version" = latest ]; then
    base="https://github.com/$REPO/releases/latest/download"
  else
    base="https://github.com/$REPO/releases/download/v${version#v}"
  fi
  download "$base/update.json" "$dir/update.json"
  download "$base/update.json.sig" "$dir/update.json.sig"
  # Releases before the ML-DSA key have none; verify_signature decides.
  download "$base/update.json.mldsa.sig" "$dir/update.json.mldsa.sig" 2> /dev/null || rm -f "$dir/update.json.mldsa.sig"
  verify_signature "$dir/update.json" "$dir/update.json.sig" "$dir/update.json.mldsa.sig"
  release_version="$(jq -er .version "$dir/update.json")"
  [[ "$release_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "unexpected version $release_version"
  prefix="https://github.com/$REPO/releases/download/v$release_version/"
  for target in server-linux-x64 web; do
    [ "$target" = web ] && [ "$web" = 0 ] && continue
    # Only what the signature covers; releases up to 1.3 did not list the
    # server in update.json.
    jq -e --arg t "$target" '.files[$t]' "$dir/update.json" > /dev/null ||
      die "the signed update.json of $release_version has no $target: not installing (choose a newer --version)"
    url="$(jq -er --arg t "$target" '.files[$t].url' "$dir/update.json")"
    sha="$(jq -er --arg t "$target" '.files[$t].sha256' "$dir/update.json")"
    size="$(jq -er --arg t "$target" '.files[$t].size' "$dir/update.json")"
    [[ "$url" == "$prefix"* ]] || die "$target does not come from the v$release_version release"
    file="$dir/${url##*/}"
    download "$url" "$file"
    [ "$(stat -c %s "$file")" = "$size" ] || die "$file has the wrong size"
    echo "$sha  $file" | sha256sum -c --status || die "$file does not match its checksum"
    if [ "$target" = web ]; then web_archive="$file"; else server_archive="$file"; fi
  done
  say "2Secret $release_version downloaded and verified"
}

installed_version() {
  [ -x "$BIN" ] && "$BIN" --version 2> /dev/null | awk '{ print $2 }' || true
}

# Put the downloaded release in place (the service is restarted by the caller).
install_release() {
  local tmp="$1" dir script
  mkdir -p "$tmp/server"
  tar --no-same-owner -xzf "$server_archive" -C "$tmp/server"
  dir="$(find "$tmp/server" -name 2secret-server -type f -print -quit)"
  [ -n "$dir" ] || die "no 2secret-server in the archive"
  install -m 0755 "$dir" "$BIN.new" && mv -f "$BIN.new" "$BIN"
  # The nightly update runs $SELF, so a fixed install.sh only reaches this
  # server through a release that has it. A new file, not the old one
  # rewritten: bash goes on reading the running script from the old one.
  script="$(find "$tmp/server" -name install.sh -type f -print -quit)"
  if [ -n "$script" ]; then
    if bash -n "$script"; then
      install -m 0755 "$script" "$SELF.new" && mv -f "$SELF.new" "$SELF"
    else
      echo "warning: install.sh of the release does not parse; keeping $SELF" >&2
    fi
  fi
  if [ "$web" = 1 ] && [ -n "${web_archive:-}" ]; then
    rm -rf "$WEB.new" && mkdir -p "$WEB.new"
    # Owned by root, not by whoever built the archive.
    tar --no-same-owner --no-same-permissions -xzf "$web_archive" -C "$WEB.new"
    chown -R root:root "$WEB.new" && chmod -R u=rwX,go=rX "$WEB.new"
    rm -rf "$WEB.old" && { [ ! -d "$WEB" ] || mv "$WEB" "$WEB.old"; } && mv "$WEB.new" "$WEB" && rm -rf "$WEB.old"
  fi
}

backup_now() {
  [ -f "$DATA/2secret.db" ] && /usr/local/sbin/2secret-backup || true
}

# Security updates of Debian or Ubuntu every day (unattended-upgrades), and
# of cloudflared when it comes from Cloudflare's repository. No reboots.
# Returns non-zero when apt fails.
os_updates() {
  if [ "$(dpkg-query -W -f '${Status}' unattended-upgrades 2> /dev/null)" != "install ok installed" ]; then
    apt-get update -qq || return 1
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends unattended-upgrades > /dev/null || return 1
  fi
  # unattended-upgrades fills in ${distro_codename}.
  cat > "$APT_CONF" << 'EOF' || return 1
// Written by 2secret-install (deploy/proxmox/install.sh) at every install
// and update: security updates every day, without reboots.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Origins-Pattern {
  "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
  "origin=Ubuntu,archive=${distro_codename}-security";
};
EOF
  if grep -rqs 'pkg\.cloudflare\.com/cloudflared' /etc/apt/sources.list /etc/apt/sources.list.d; then
    # Origin and Label are those of pkg.cloudflare.com/cloudflared/dists/any/Release.
    # The package does not restart cloudflared: restart it once its program
    # has been replaced.
    cat >> "$APT_CONF" << 'EOF' || return 1
Unattended-Upgrade::Origins-Pattern { "origin=cloudflared,label=cloudflared"; };
DPkg::Post-Invoke { "pid=$(systemctl show -p MainPID --value cloudflared 2> /dev/null); if [ ${pid:-0} -gt 0 ] && readlink /proc/$pid/exe | grep -q deleted; then systemctl restart cloudflared; fi; true"; };
EOF
  fi
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

if [ "$mode" = download ]; then
  mkdir -p "$download_dir"
  fetch_release "$download_dir"
  exit 0
fi

[ "$(id -u)" = 0 ] || die "run as root"
[ -f /etc/debian_version ] || die "this script is for Debian and Ubuntu"

if [ "$mode" = update ]; then
  [ -x "$BIN" ] || die "2Secret is not installed; run without --update"
  [ -d "$WEB" ] || web=0
  # Also for servers installed before install.sh did this. Without apt the
  # update of 2Secret still goes on.
  os_updates || echo "warning: could not set up security updates of the system (apt); trying again next time" >&2
  fetch_release "$tmp"
  current="$(installed_version)"
  newest="$(printf '%s\n%s\n' "$current" "$release_version" | sort -V | tail -1)"
  if [ "$current" = "$release_version" ] || [ "$newest" != "$release_version" ]; then
    say "2Secret $current is up to date"
    exit 0
  fi
  say "Updating 2Secret $current → $release_version"
  backup_now
  install_release "$tmp"
  systemctl restart 2secret-server
  exit 0
fi

say "Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates curl jq openssl sqlite3 tar gzip > /dev/null

fetch_release "$tmp"
id 2secret > /dev/null 2>&1 || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin 2secret
install -d -m 0750 -o 2secret -g 2secret "$DATA"
install -d -m 0700 "$BACKUPS"
install -d -m 0750 -g 2secret /etc/2secret
[ ! -x "$BIN" ] || backup_now
install_release "$tmp"
# This script rather than the release's, until the next update. Run as $SELF
# it is there already (install refuses to copy a file onto itself).
[ "$0" -ef "$SELF" ] || { install -m 0755 "$0" "$SELF.new" && mv -f "$SELF.new" "$SELF"; }

say "Writing $CONF"
{
  echo "# Settings of the 2Secret server (2secret-server --help). After a change:"
  echo "#   systemctl restart 2secret-server"
  echo "TWOSECRET_BIND=$listen"
  echo "TWOSECRET_DATA_DIR=$DATA"
  [ "$web" = 1 ] && echo "TWOSECRET_WEB_DIR=$WEB"
  echo "TWOSECRET_SIGNUPS=$signups"
  [ -z "$invite_codes" ] || echo "TWOSECRET_INVITE_CODES=$invite_codes"
  [ "$storage_mb" = 0 ] || echo "TWOSECRET_ACCOUNT_STORAGE_MB=$storage_mb"
  [ "$signups_per_ip" = 0 ] || echo "TWOSECRET_SIGNUPS_PER_IP=$signups_per_ip"
  [ -z "$max_accounts" ] || echo "TWOSECRET_MAX_ACCOUNTS=$max_accounts"
  [ "$ip_header" = none ] || echo "TWOSECRET_CLIENT_IP_HEADER=$ip_header"
  [ -z "$trusted_proxies" ] || echo "TWOSECRET_TRUSTED_PROXIES=$trusted_proxies"
  echo "RUST_LOG=info,tower_http=warn"
} > "$CONF"
chown root:2secret "$CONF" && chmod 0640 "$CONF"

say "Keeping logs for 14 days"
# The server logs no addresses, but the journal is the machine's; keep it
# short, as the privacy statement says.
install -d -m 0755 /etc/systemd/journald.conf.d
printf '[Journal]\nMaxRetentionSec=14day\n' > /etc/systemd/journald.conf.d/2secret.conf
systemctl restart systemd-journald || true

say "Setting up services"
cat > /etc/systemd/system/2secret-server.service << EOF
[Unit]
Description=2Secret sync server
After=network-online.target
Wants=network-online.target

[Service]
User=2secret
EnvironmentFile=$CONF
ExecStart=$BIN
Restart=always
RestartSec=3
# The server listens on a port above 1024 and writes only to $DATA: it needs
# no capabilities, devices or kernel settings.
UMask=0077
NoNewPrivileges=true
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ReadWritePaths=$DATA
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF

cat > /usr/local/sbin/2secret-backup << 'EOF'
#!/bin/sh
# Back up the 2Secret database (safe while the server runs); keeps 14 days.
set -eu
dir=/var/backups/2secret
file="$dir/2secret-$(date +%Y-%m-%d-%H%M).db"
mkdir -p "$dir" && chmod 700 "$dir"
sqlite3 /var/lib/2secret/2secret.db ".backup '$file'"
gzip -f "$file"
find "$dir" -name '2secret-*.db.gz' -mtime +"${KEEP_DAYS:-14}" -delete
echo "backup: $file.gz"
EOF
chmod 0755 /usr/local/sbin/2secret-backup

cat > /etc/systemd/system/2secret-backup.service << 'EOF'
[Unit]
Description=Back up the 2Secret database

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/2secret-backup
EOF
cat > /etc/systemd/system/2secret-backup.timer << 'EOF'
[Unit]
Description=Back up the 2Secret database every night

[Timer]
OnCalendar=*-*-* 03:15
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
EOF

cat > /etc/systemd/system/2secret-update.service << EOF
[Unit]
Description=Install a new version of 2Secret (signed releases only)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$SELF --update
EOF
cat > /etc/systemd/system/2secret-update.timer << 'EOF'
[Unit]
Description=Look for a new version of 2Secret every night

[Timer]
OnCalendar=*-*-* 04:30
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now 2secret-backup.timer > /dev/null
if [ "$auto_update" = 1 ]; then
  systemctl enable --now 2secret-update.timer > /dev/null
else
  systemctl disable --now 2secret-update.timer > /dev/null 2>&1 || true
fi
systemctl enable 2secret-server > /dev/null
systemctl restart 2secret-server

if [ -n "$tunnel_token" ]; then
  say "Installing cloudflared"
  install -d -m 0755 /usr/share/keyrings
  download https://pkg.cloudflare.com/cloudflare-main.gpg /usr/share/keyrings/cloudflare-main.gpg
  echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" \
    > /etc/apt/sources.list.d/cloudflared.list
  apt-get update -qq
  apt-get install -y -qq cloudflared > /dev/null
  if [ -f /etc/systemd/system/cloudflared.service ]; then
    echo "note: cloudflared is already set up; to use another tunnel: cloudflared service uninstall, then run this again"
  else
    cloudflared service install "$tunnel_token"
  fi
fi

say "Turning on security updates of the system"
os_updates || echo "warning: could not set up security updates of the system (apt)" >&2

say "Checking the server"
# Where this machine reaches the server: 0.0.0.0 and [::] listen on every
# address, loopback included.
local_addr="$listen"
case "$listen" in 0.0.0.0:*) local_addr="127.0.0.1:${listen##*:}" ;; "[::]":*) local_addr="[::1]:${listen##*:}" ;; esac
for _ in $(seq 30); do
  if health="$(curl -fsS "http://$local_addr/api/v1/health" 2> /dev/null)"; then
    echo "$health"
    echo
    echo "2Secret $(installed_version) is running."
    echo "  Settings:  $CONF (then: systemctl restart 2secret-server)"
    echo "  Data:      $DATA"
    echo "  Backups:   $BACKUPS (every night, 14 days; copy them elsewhere too)"
    [ "$auto_update" = 1 ] && echo "  Updates:   every night, signed releases only (systemctl list-timers 2secret-*)"
    [ -f "$APT_CONF" ] && echo "  System:    security updates every day, no reboots ($APT_CONF)"
    echo "  Logs:      journalctl -u 2secret-server"
    exit 0
  fi
  sleep 1
done
journalctl -u 2secret-server -n 30 --no-pager || true
die "the server did not start"
