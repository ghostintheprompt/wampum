#!/usr/bin/env bash
# wampum-wifi-capture.sh — RoE-aware Wi-Fi capture for the Wampum workflow.
#
# Runs INSIDE the Kali (Linux) UTM guest, with the Alfa RTL8812AU passed through.
# It captures ONLY the BSSIDs you declare in a scope file — the rules of engagement —
# and writes each capture plus a SHA-256 manifest that Wampum (on macOS) ingests and
# pins into the case ledger as host evidence.
#
# It is fail-closed: no valid scope file, no declared targets, or no usable adapter ⇒
# it refuses to capture. It only ever locks onto the BSSIDs/channels you authorized;
# it does not sweep or capture networks you did not declare.
#
# AUTHORIZATION: capturing Wi-Fi you are not authorized to test is illegal. Only list
# BSSIDs covered by a written RoE (client engagement) or that you own (lab building).
#
# Usage:
#   sudo ./wampum-wifi-capture.sh --scope scope.json --out UNIQUE_DIR [--validate]
#
# scope.json:
# {
#   "engagement_id": "client-x-2026-11",
#   "operator": "MDRN Red Team Sec",
#   "authorization": "Written RoE on file; capture limited to the BSSIDs below.",
#   "adapter_vid_pid": "0bda:8812",
#   "duration_seconds": 300,
#   "targets": [
#     { "bssid": "AA:BB:CC:DD:EE:FF", "channel": 36, "essid": "ClientCorp" }
#   ]
# }
set -euo pipefail
umask 077

SCOPE=""
OUT=""
VALIDATE_ONLY=0
MON=""
BASE_IFACE=""
CAPTURE_PID=""
MANIFEST=""
declare -a CAPFILES=()

log()  { printf '[wampum-wifi] %s\n' "$*" >&2; }
die()  { printf '[wampum-wifi] ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
  local result=$?
  local cleanup_failed=0
  trap - EXIT INT TERM
  if [ -n "$CAPTURE_PID" ] && kill -0 "$CAPTURE_PID" 2>/dev/null; then
    kill -TERM "$CAPTURE_PID" 2>/dev/null || { log "Could not stop capture process $CAPTURE_PID."; cleanup_failed=1; }
    wait "$CAPTURE_PID" 2>/dev/null || true
  fi
  if [ -n "$MON" ] && ! airmon-ng stop "$MON" >/dev/null 2>&1; then
    log "Could not restore managed mode for $MON."
    cleanup_failed=1
  fi
  if ! systemctl start NetworkManager >/dev/null 2>&1 && ! service NetworkManager start >/dev/null 2>&1; then
    log "Could not restart NetworkManager."
    cleanup_failed=1
  fi
  if [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ] && [ -n "$OUT" ] && [ -d "$OUT" ]; then
    if ! chown "$SUDO_UID:$SUDO_GID" "$OUT"; then
      log "Could not make the capture directory readable by the invoking guest account."
      cleanup_failed=1
    fi
    if [ -n "$MANIFEST" ] && [ -f "$MANIFEST" ] && ! chown "$SUDO_UID:$SUDO_GID" "$MANIFEST"; then
      log "Could not make the manifest readable by the invoking guest account."
      cleanup_failed=1
    fi
    for f in "${CAPFILES[@]}"; do
      if ! chown "$SUDO_UID:$SUDO_GID" "$f"; then
        log "Could not make a capture file readable by the invoking guest account."
        cleanup_failed=1
      fi
    done
  fi
  if [ "$result" -eq 0 ] && [ "$cleanup_failed" -ne 0 ]; then result=1; fi
  if [ "$result" -eq 0 ] && [ -n "$OUT" ] && [ -d "$OUT" ]; then
    local marker="$OUT/.complete.tmp"
    if ! printf 'complete\n' > "$marker" || ! chmod 600 "$marker" ||
       { [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ] && ! chown "$SUDO_UID:$SUDO_GID" "$marker"; } ||
       ! mv -- "$marker" "$OUT/complete"; then
      log "Could not publish the protected completion marker."
      rm -f -- "$marker"
      result=1
    fi
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

while [ $# -gt 0 ]; do
  case "$1" in
    --scope) SCOPE="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --validate) VALIDATE_ONLY=1; shift ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[ "$(id -u)" = "0" ] || die "Run with sudo (monitor mode needs root)."
[ -n "$SCOPE" ] || die "Declare a scope file: --scope scope.json"
[ -f "$SCOPE" ] || die "Scope file not found: $SCOPE"
command -v jq >/dev/null 2>&1 || die "jq is required. Install: sudo apt install -y jq"
command -v airmon-ng >/dev/null 2>&1 || die "aircrack-ng is required. Install: sudo apt install -y aircrack-ng"
command -v timeout >/dev/null 2>&1 || die "timeout is required."

# --- Parse and validate scope (fail-closed) ---------------------------------
ENGAGEMENT="$(jq -r '.engagement_id // empty' "$SCOPE")"
OPERATOR="$(jq -r '.operator // "unspecified"' "$SCOPE")"
AUTHZ="$(jq -r '.authorization // empty' "$SCOPE")"
ADAPTER_ID="$(jq -r '.adapter_vid_pid // empty' "$SCOPE")"
DURATION="$(jq -r '.duration_seconds // 300' "$SCOPE")"
TARGET_COUNT="$(jq '.targets | length' "$SCOPE" 2>/dev/null || echo 0)"

[ -n "$ENGAGEMENT" ] || die "scope.engagement_id is required."
[ -n "$AUTHZ" ] || die "scope.authorization is required — record the RoE/ownership basis for this capture."
[ -n "$ADAPTER_ID" ] && [[ "$ADAPTER_ID" =~ ^[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}$ ]] || die "scope.adapter_vid_pid must be a USB VID:PID."
[ "$TARGET_COUNT" -ge 1 ] || die "Declare at least one target BSSID in scope.targets. Fail-closed: nothing is captured without a declared, authorized target."

# Validate every target has a well-formed BSSID and a channel before touching the radio.
BSSID_RE='^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$'
for i in $(seq 0 $((TARGET_COUNT - 1))); do
  B="$(jq -r ".targets[$i].bssid // empty" "$SCOPE")"
  C="$(jq -r ".targets[$i].channel // empty" "$SCOPE")"
  [[ "$B" =~ $BSSID_RE ]] || die "targets[$i].bssid is not a valid MAC: '$B'"
  [[ "$C" =~ ^[0-9]+$ ]] || die "targets[$i].channel must be a number: '$C'"
done
[[ "$DURATION" =~ ^[0-9]+$ ]] && [ "$DURATION" -ge 1 ] || die "duration_seconds must be a positive integer."

[ -n "$OUT" ] || die "Declare a unique output directory with --out."
case "$OUT" in
  /*) ;;
  *) die "Output directory must be an absolute path." ;;
esac
case "$OUT" in
  *"/../"*|*/..|*"/./"*|*/.) die "Output directory must not contain dot path components." ;;
esac
[ ! -e "$OUT" ] || die "Output path already exists; choose a unique run directory."
mkdir -m 700 -- "$OUT"

# --- Identify the declared USB wireless interface ---------------------------
detect_iface() {
  local dev path vendor product expected
  expected="${ADAPTER_ID,,}"
  for dev in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
    path="$(readlink -f -- "/sys/class/net/$dev/device" 2>/dev/null || true)"
    while [ -n "$path" ] && [ "$path" != "/" ]; do
      if [ -r "$path/idVendor" ] && [ -r "$path/idProduct" ]; then
        vendor="$(cat "$path/idVendor")"
        product="$(cat "$path/idProduct")"
        if [ "$vendor:$product" = "$expected" ]; then
          echo "$dev"; return 0
        fi
      fi
      path="${path%/*}"
    done
  done
  return 1
}
BASE_IFACE="$(detect_iface || true)"
[ -n "$BASE_IFACE" ] || die "No wireless interface maps to USB adapter $ADAPTER_ID. Confirm it is passed through and its driver is loaded."
log "Wireless interface: $BASE_IFACE"
log "Engagement: $ENGAGEMENT / operator: $OPERATOR / targets: $TARGET_COUNT / duration: ${DURATION}s each"

if [ "$VALIDATE_ONLY" = "1" ]; then
  log "Validate-only: scope OK, interface present. No monitor mode, no capture performed."
  exit 0
fi

# --- Monitor mode -----------------------------------------------------------
log "Stopping interfering services and enabling monitor mode (this drops Wi-Fi networking in the guest)."
airmon-ng check kill >/dev/null 2>&1 || true
airmon-ng start "$BASE_IFACE" >/dev/null 2>&1 || die "airmon-ng could not enable monitor mode on $BASE_IFACE."
# Resolve the monitor interface name (often <iface>mon, or the same name on newer drivers).
MON="$(iw dev 2>/dev/null | awk '/Interface/{print $2}' | grep -E 'mon' || true)"
[ -n "$MON" ] || MON="$BASE_IFACE"
log "Monitor interface: $MON"

# --- Capture each declared target -------------------------------------------
STARTED="$(date -u +%FT%TZ)"
INDEX=0
for i in $(seq 0 $((TARGET_COUNT - 1))); do
  B="$(jq -r ".targets[$i].bssid" "$SCOPE")"
  C="$(jq -r ".targets[$i].channel" "$SCOPE")"
  E="$(jq -r ".targets[$i].essid // \"\"" "$SCOPE")"
  INDEX=$((INDEX + 1))
  STEM="$OUT/cap-$(printf '%02d' "$INDEX")-${B//:/}"
  log "Capturing BSSID $B on channel $C (${E:-no-essid}) for ${DURATION}s → $STEM"
  # Locked to the one authorized BSSID and channel. timeout bounds the run.
  timeout "${DURATION}s" airodump-ng --bssid "$B" -c "$C" -w "$STEM" --output-format pcap,csv "$MON" >/dev/null 2>&1 &
  CAPTURE_PID=$!
  capture_status=0
  wait "$CAPTURE_PID" || capture_status=$?
  CAPTURE_PID=""
  [ "$capture_status" -eq 0 ] || [ "$capture_status" -eq 124 ] || die "Capture command failed for $B (exit $capture_status)."
  [ -s "$STEM"-01.cap ] || die "No non-empty pcap was produced for authorized BSSID $B."
  CAPFILES+=("$STEM"-01.cap)
  [ ! -s "$STEM"-01.csv ] || CAPFILES+=("$STEM"-01.csv)
done

# --- Manifest (hashed) ------------------------------------------------------
ENDED="$(date -u +%FT%TZ)"
MANIFEST="$OUT/manifest.json"
{
  printf '{\n'
  printf '  "tool": "wampum-wifi-capture",\n'
  printf '  "engagement_id": %s,\n' "$(jq -c '.engagement_id' "$SCOPE")"
  printf '  "operator": %s,\n' "$(jq -c '.operator // "unspecified"' "$SCOPE")"
  printf '  "authorization": %s,\n' "$(jq -c '.authorization' "$SCOPE")"
  printf '  "adapter_vid_pid": %s,\n' "$(jq -Rn --arg id "$ADAPTER_ID" '$id | ascii_downcase')"
  printf '  "interface": "%s",\n' "$MON"
  printf '  "started": "%s",\n' "$STARTED"
  printf '  "ended": "%s",\n' "$ENDED"
  printf '  "scope_sha256": "%s",\n' "$(sha256sum "$SCOPE" | awk '{print $1}')"
  printf '  "targets": %s,\n' "$(jq -c '.targets' "$SCOPE")"
  printf '  "files": [\n'
  n=${#CAPFILES[@]}
  for idx in "${!CAPFILES[@]}"; do
    f="${CAPFILES[$idx]}"
    h="$(sha256sum "$f" | awk '{print $1}')"
    sz="$(stat -c %s "$f" 2>/dev/null || wc -c < "$f")"
    sep=","
    [ "$idx" -eq $((n - 1)) ] && sep=""
    printf '    { "path": "%s", "sha256": "%s", "bytes": %s }%s\n' "$(basename "$f")" "$h" "$sz" "$sep"
  done
  printf '  ]\n'
  printf '}\n'
} > "$MANIFEST"
chmod 600 "$MANIFEST"

log "Done. Captured $TARGET_COUNT non-empty pcap file(s) and ${#CAPFILES[@]} total file(s)."
log "Manifest: $MANIFEST"
log "Wampum retrieves the manifest and capture files after the protected completion marker appears."
