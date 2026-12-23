#!/usr/bin/env bash
# Puts WebKitGTK's helper processes into the Linux AppImage.
#
#   scripts/appimage-webkit.sh path/to/2-secret_<version>_amd64.AppImage
#
# dx bundles libwebkit2gtk with the app, but not the processes it starts for
# web content and the network (WebKitWebProcess, WebKitNetworkProcess, ...).
# WebKitGTK runs those from the directory it was built for,
# /usr/lib/x86_64-linux-gnu/webkit2gtk-4.1, so the AppImage used whatever was
# installed there: nothing on Fedora or Arch, and elsewhere a different
# WebKitGTK version than the bundled library, which WebKit does not support
# (they talk a private protocol that changes between versions). The web
# content, website icons included, was then handled by the computer's
# WebKitGTK, not by the one in the AppImage.
#
# This copies the helpers into the AppImage and points the bundled library at
# them, the way AppImages usually do it: "/usr" in that one path becomes
# "././", which is read from the AppImage's usr/ because AppRun starts the app
# there (the AppImage runtime keeps the directory it was started from in OWD).
# Then it packs the AppImage again with the linuxdeploy that dx used.
#
# Run it right after `dx bundle`, on the system that built the AppImage: the
# helpers must come from the same WebKitGTK as the bundled library, which the
# script checks. Needs patchelf.
set -euo pipefail

appimage="$(realpath "$1")"
linuxdeploy="${LINUXDEPLOY:-${DX_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/.dx}/tools/linuxdeploy-x86_64.AppImage}"
[ -x "$linuxdeploy" ] || { echo "linuxdeploy not found at $linuxdeploy (set LINUXDEPLOY)" >&2; exit 1; }
command -v patchelf >/dev/null || { echo "patchelf is needed" >&2; exit 1; }

# Where this system's WebKitGTK keeps its helpers, e.g.
# /usr/lib/x86_64-linux-gnu/webkit2gtk-4.1.
libdir="$(pkg-config --variable=libdir webkit2gtk-4.1)"
helpers="$libdir/webkit2gtk-4.1"
case "$helpers" in /usr/*) ;; *) echo "unexpected WebKitGTK directory $helpers" >&2; exit 1 ;; esac
patched="././${helpers#/usr}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
"$appimage" --appimage-extract >/dev/null
appdir="$work/squashfs-root"
lib="$appdir/usr/lib/libwebkit2gtk-4.1.so.0"

# The bundled library must be this system's, or the helpers would not match
# (linuxdeploy changed its RUNPATH, so compare the build IDs).
build_id() { readelf -n "$1" | sed -n 's/^ *Build ID: //p'; }
if [ -z "$(build_id "$lib")" ] || [ "$(build_id "$lib")" != "$(build_id "$libdir/libwebkit2gtk-4.1.so.0")" ]; then
  echo "the AppImage's libwebkit2gtk is not this system's; run this where it was built" >&2
  exit 1
fi

# The helpers, in usr/ as they are in /usr, finding the bundled libraries
# (in usr/lib) first ($ORIGIN is for the loader, not the shell).
dest="$appdir/usr/${helpers#/usr/}"
mkdir -p "$dest/injected-bundle"
# shellcheck disable=SC2016
for helper in WebKitWebProcess WebKitNetworkProcess WebKitGPUProcess; do
  [ -e "$helpers/$helper" ] || continue
  install -m 755 "$helpers/$helper" "$dest/"
  patchelf --set-rpath '$ORIGIN/../..' "$dest/$helper"
done
install -m 644 "$helpers/injected-bundle/libwebkit2gtkinjectedbundle.so" "$dest/injected-bundle/"
# shellcheck disable=SC2016
patchelf --set-rpath '$ORIGIN/../../..' "$dest/injected-bundle/libwebkit2gtkinjectedbundle.so"
[ "$(realpath "$dest/../..")" = "$appdir/usr/lib" ] || { echo "unexpected layout under $dest" >&2; exit 1; }

# The bundled library looks for them in usr/ instead of /usr (same length,
# so nothing else in the file moves).
before="$(grep -aoF "$helpers" "$lib" | wc -l)"
[ "$before" -ge 1 ] || { echo "$helpers not found in $lib" >&2; exit 1; }
OLD="$helpers" NEW="$patched" perl -0777 -pi -e 's/\Q$ENV{OLD}\E/$ENV{NEW}/g' "$lib"
if [ "$(grep -aoF "$helpers" "$lib" | wc -l)" -ne 0 ] || [ "$(grep -aoF "$patched" "$lib" | wc -l)" -ne "$before" ]; then
  echo "patching $lib failed" >&2
  exit 1
fi

# AppRun starts the app from usr/, where the patched path points, and keeps
# the directory it was started from in OWD (as the AppImage runtime does when
# it mounts the AppImage, but not when it extracts it).
target="$(readlink "$appdir/AppRun")"
rm "$appdir/AppRun"
cat > "$appdir/AppRun" <<EOF
#!/bin/sh
# WebKitGTK finds its helper processes from here (scripts/appimage-webkit.sh).
here="\$(dirname "\$(readlink -f "\$0")")"
export OWD="\${OWD:-\$PWD}"
cd "\$here/usr" || exit 1
exec "\$here/$target" "\$@"
EOF
chmod 755 "$appdir/AppRun"

# Pack it again in place of the original.
rm "$appimage"
# libgpg-error too, which linuxdeploy leaves to the system: the bundled
# libgcrypt needs a newer one than Ubuntu 24.04 has.
OUTPUT="$appimage" APPIMAGE_EXTRACT_AND_RUN=1 NO_STRIP=true "$linuxdeploy" --appdir "$appdir" \
  --library "$libdir/libgpg-error.so.0" --output appimage
[ -f "$appimage" ] || { echo "linuxdeploy did not write $appimage" >&2; exit 1; }
echo "$(basename "$appimage"): WebKitGTK helpers of $(pkg-config --modversion webkit2gtk-4.1) added"
