#!/usr/bin/env bash
# check.sh — VULN-244959 attack surface facts (read-only, makes no changes)
# Run from Git Bash: bash check.sh

set -u

# --- resolve Windows user paths ---
USERNAME_WIN="${USERNAME:-$(whoami)}"
LOCALAPPDATA_WIN="${LOCALAPPDATA:-C:\\Users\\$USERNAME_WIN\\AppData\\Local}"
# convert C:\Users\... to /c/Users/... for bash
LOCALAPPDATA_BASH=$(cygpath -u "$LOCALAPPDATA_WIN" 2>/dev/null || echo "/c/Users/$USERNAME_WIN/AppData/Local")
APPDATA_BASH=$(cygpath -u "${APPDATA:-C:\\Users\\$USERNAME_WIN\\AppData\\Roaming}" 2>/dev/null || echo "/c/Users/$USERNAME_WIN/AppData/Roaming")

echo "=== VULN-244959 attack surface check ==="
echo

# --- 1. locate copilot-runtime.exe under VS Code install dirs ---
ROOTS=(
  "$LOCALAPPDATA_BASH/Programs/Microsoft VS Code Insiders"
  "$LOCALAPPDATA_BASH/Programs/Microsoft VS Code"
)

FOUND_ANY=0
for root in "${ROOTS[@]}"; do
  [ -d "$root" ] || continue
  while IFS= read -r -d '' bin; do
    FOUND_ANY=1
    echo "Binary: $bin"

    # size + mtime
    size=$(stat -c %s "$bin" 2>/dev/null || echo "?")
    mtime=$(stat -c %y "$bin" 2>/dev/null || echo "?")
    echo "  Size:       $size bytes"
    echo "  LastWrite:  $mtime"

    # write permission as current user (bash-native)
    if [ -w "$bin" ]; then
      echo "  Writable by $USERNAME_WIN: YES"
    else
      echo "  Writable by $USERNAME_WIN: no"
    fi

    # sha256 for the record
    sha=$(sha256sum "$bin" 2>/dev/null | awk '{print $1}')
    echo "  SHA-256:    $sha"

    # Authenticode signature via powershell.exe (Windows has this)
    winpath=$(cygpath -w "$bin" 2>/dev/null)
    if command -v powershell.exe >/dev/null 2>&1; then
      sig=$(powershell.exe -NoProfile -Command \
        "\$s=Get-AuthenticodeSignature -LiteralPath '$winpath'; Write-Output \$s.Status" 2>/dev/null | tr -d '\r')
      signer=$(powershell.exe -NoProfile -Command \
        "\$s=Get-AuthenticodeSignature -LiteralPath '$winpath'; Write-Output \$s.SignerCertificate.Subject" 2>/dev/null | tr -d '\r')
      echo "  Signature:  ${sig:-<unknown>}"
      [ -n "$signer" ] && echo "  Signer:     $signer"
      if [ "${sig:-}" != "Valid" ]; then
        echo "  !! NOT VALIDLY SIGNED"
      fi
    else
      echo "  Signature:  <powershell.exe not on PATH — skipped>"
    fi

    # sibling -orig.exe => already swapped?
    dir=$(dirname "$bin")
    if [ -f "$dir/copilot-runtime-orig.exe" ]; then
      echo "  !! copilot-runtime-orig.exe present — binary appears ALREADY SWAPPED"
    fi

    echo
  done < <(find "$root" -type f -name 'copilot-runtime.exe' -print0 2>/dev/null)
done

[ "$FOUND_ANY" -eq 0 ] && echo "No copilot-runtime.exe found under VS Code install dirs."

# --- 2. do the settings claimed in the addendum actually exist? ---
echo "=== Claimed settings check ==="
SETTINGS="$APPDATA_BASH/Code - Insiders/User/settings.json"
if [ -f "$SETTINGS" ]; then
  for key in \
    "chat.agentHost.copilot.runtimePath" \
    "chat.agentHost.sdkSandbox.enabledWindows" \
    "chat.agent.sandbox.enabledWindows"
  do
    if grep -qF "$key" "$SETTINGS"; then
      echo "  $key : present in settings.json"
    else
      echo "  $key : NOT in settings.json"
    fi
  done
else
  echo "  No settings.json at: $SETTINGS"
fi
echo

# --- 3. reality check on the "zero-permission extension" premise ---
echo "=== Premise check ==="
echo "  VS Code extensions run as $USERNAME_WIN with full filesystem access."
echo "  There is no 'permissions' field in package.json that VS Code enforces."
echo "  So an extension writing to \$LOCALAPPDATA is expected behavior, not a bypass."
