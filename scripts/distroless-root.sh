#!/bin/sh
# Assemble a distroless root filesystem from an Alpine build stage.
#
#   distroless-root.sh ROOTFS PATH...
#
# Copies each PATH (file, symlink or directory) into ROOTFS, then every shared library the
# copied ELF binaries link (resolved with ldd, followed to the real file), plus os-release, the
# CA bundle when present, and a passwd/group with root + nonroot (65532).
#
# The apk database written into ROOTFS keeps only the packages that own a copied file, so
# Trivy / Sysdig / Nessus report exact versions for what ships and nothing else. Files no
# package owns (e.g. the node binary, built from source by the official image) ship without an
# apk entry, exactly as in the upstream image.
#
# Runs under busybox sh in the official node:*-alpine image (house copy, same as idea-box and
# also builds the nginx image). The result has no shell, no apk and
# no busybox: those stay in the build stage.
set -eu

R=$1; shift
[ -n "$R" ] && [ "$R" != "/" ] || { echo "distroless-root: refusing ROOTFS '$R'" >&2; exit 1; }

mkdir -p "$R/etc/ssl/certs" "$R/lib/apk/db" "$R/tmp"
chmod 1777 "$R/tmp"

copied="$R.copied"   # every source path that lands in ROOTFS, for the apk owner lookup
: > "$copied"

# copy PATH into ROOTFS at the same location, keeping symlinks as symlinks
put() {
    mkdir -p "$R$(dirname "$1")"
    cp -a "$1" "$R$1"
    echo "$1" >> "$copied"
}

for p in "$@"; do
    if [ -d "$p" ] && [ ! -L "$p" ]; then
        mkdir -p "$R$p"
        cp -a "$p/." "$R$p/"
        find "$p" -type f >> "$copied"
    else
        put "$p"
    fi
done

# Shared libraries of every ELF copied so far. ldd prints "soname => /path (addr)" for each
# library and "/lib/ld-musl-<arch>.so.1 (addr)" for the loader.
libs=$(find "$R" -type f | while read -r f; do
    ldd "$f" 2>/dev/null | awk '$2 == "=>" && $3 ~ /^\// { print $3 } $1 ~ /^\// { print $1 }'
done | sort -u)

for lib in $libs; do
    real=$(readlink -f "$lib")
    mkdir -p "$R$(dirname "$lib")"
    cp -L "$lib" "$R$lib"                       # the soname path the loader asks for
    echo "$real" >> "$copied"
done
# musl's libc.musl-<arch>.so.1 is a symlink to the loader; some binaries ask for it by name
for l in /lib/libc.musl-*; do
    if [ -e "$l" ] && [ ! -e "$R$l" ]; then cp -a "$l" "$R$l"; fi
done

cp /etc/os-release /etc/alpine-release "$R/etc/"
if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
    cp /etc/ssl/certs/ca-certificates.crt "$R/etc/ssl/certs/"
    echo /etc/ssl/certs/ca-certificates.crt >> "$copied"
fi

printf 'root:x:0:0:root:/root:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin\n' > "$R/etc/passwd"
printf 'root:x:0:\nnonroot:x:65532:\n' > "$R/etc/group"

# Packages that own something we shipped ("<path> is owned by <name>-<ver>-r<n>").
pkgs=$(sort -u "$copied" | while read -r f; do
    apk info --who-owns "$(readlink -f "$f")" 2>/dev/null | sed -n 's/.* is owned by //p'
done | sed 's/-[0-9][^-]*-r[0-9]*$//' | sort -u | tr '\n' ' ')
rm -f "$copied"
# Fail the build rather than ship an image the scanners would see as package-less.
[ -f /lib/apk/db/installed ] || { echo "distroless-root: no /lib/apk/db/installed (apk-tools format changed?)" >&2; exit 1; }
case "$pkgs" in *musl*) ;; *) echo "distroless-root: apk owner lookup found no musl (got: '$pkgs')" >&2; exit 1 ;; esac

# Trimmed apk database: blank-line separated package blocks, keep those whose P: is in $pkgs.
awk -v keep=" $pkgs " '
    function flush() { if (blk != "" && ok) printf "%s\n", blk; blk = ""; ok = 0 }
    /^$/ { flush(); next }
    { blk = blk $0 "\n"; if (substr($0, 1, 2) == "P:" && index(keep, " " substr($0, 3) " ")) ok = 1 }
    END { flush() }
' /lib/apk/db/installed > "$R/lib/apk/db/installed"

echo "distroless-root: $(grep -c '^P:' "$R/lib/apk/db/installed") apk packages: $(grep '^[PV]:' "$R/lib/apk/db/installed" | cut -c3- | paste -sd' ' - | sed 's/ \([0-9]\)/-\1/g')"
echo "distroless-root: shared libraries: $(echo $libs)"
