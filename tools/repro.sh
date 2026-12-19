#!/usr/bin/env bash
# Is an image what the source makes of what goes into it, whoever makes it, wherever?
#
#   tools/repro.sh                  (half a minute; the suite's `repro`) The same site,
#       certificate and settings are made into an image twice: in two folders, under another
#       umask, in another time zone and language, the site's files copied in another order.
#       The two must be the same bytes; so must a site packed under another machine's MIME
#       table (its /etc/mime.types, mounted over this one's). Made a third time without the
#       key (make KEYLESS=1: from the certificate alone), the image must differ in the key's
#       32 bytes and in nothing else, and its OUT/made must say the same three hashes. The
#       systems (make systems) made twice must be the same bytes; the image `make` made
#       must be the system `make systems` ships and what tools/mkimage.py puts behind it,
#       byte for byte; three other sites, certificates and addresses must have that same
#       system; and the system made again from OUT/made alone must be the first's.
#   tools/repro.sh system MADE
#       The system of somebody else's image, made again here: MADE is that image's OUT/made
#       (what its owner publishes: no secret is in it). The source is this checkout (MADE
#       says which commit it was), the assembler has to be the one MADE names. Says whether
#       the bytes are the same; nothing of the site or the certificate is needed for it: the
#       system has none of it.
cd "$(dirname "$0")/.." || exit 1
bad=0
check() { if [[ $2 == ok ]]; then echo "ok   $1"; else echo "FAIL $1"; bad=1; fi; }
T=$(mktemp -d /tmp/k15-repro.XXXXXX)
trap 'rm -rf "$T"' EXIT
sha() { sha256sum < "$1" | cut -d' ' -f1; }
madesys() { sed -n 's/^  the system .*: //p' "$1"; }

# system MADE DIR: the system as MADE describes it, assembled in DIR; says its sha256
system() {
  local made=$1 d=$2 defs def
  mkdir -p "$d"
  python3 tools/gen.py --public "$d" || return 1
  defs=()
  for def in $(sed -n 's/^defines: //p' "$made"); do      # (somebody else's words: -DNAME or -DNAME=number, nothing else)
    [[ $def =~ ^-D[A-Za-z0-9_]+(=[0-9A-Fa-fx]+)?$ ]] || { echo "repro.sh: what is '$def' in $made?" >&2; return 1; }
    defs+=("$def")
  done
  nasm -f bin "${defs[@]}" -I"$d/" -Isrc/ -o "$d/system.bin" src/os.asm || return 1
  sha "$d/system.bin"
}

if [[ ${1:-} == system ]]; then
  [[ -f ${2:-} ]] || { sed -n '2,/^cd /{/^cd /!p}' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
  want=$(madesys "$2")
  got=$(system "$2" "$T/s") || exit 1
  asm=$(sed -n 's/^assembler: //p' "$2")
  [[ $asm == "$(nasm -v)" ]] || echo "(the assembler here is '$(nasm -v)'; that image's was '$asm')"
  if [[ $got == "$want" ]]; then echo "the same: the system $2 speaks of is what this source makes ($got)"; exit 0; fi
  echo "NOT the same: $2 says $want, this source makes $got"
  exit 1
fi

# The same twice, differently
mkdir -p "$T/one" "$T/a/much/longer/path/two" "$T/site" "$T/site2" "$T/cert"
python3 tools/mksite.py "$T/site" 0.1 >/dev/null || exit 1
( cd "$T/site" && find . -type f | sort -r | while read -r f; do mkdir -p "$T/site2/$(dirname "$f")"; cp "$f" "$T/site2/$f"; done )
SET="NAME=k15repro.test SAN=www.k15repro.test P80=redirect HSTS=300 IP6=fd00:15::15"
make -s B="$T/one" CERT="$T/cert" SITE="$T/site" $SET >/dev/null || { echo "FAIL the build"; exit 1; }
( umask 027; TZ=Pacific/Kiritimati LC_ALL=C LANG=tr_TR.UTF-8 make -s B="$T/a/much/longer/path/two" CERT="$T/cert" SITE="$T/site2" $SET >/dev/null ) || { echo "FAIL the build"; exit 1; }
check "the image is the same bytes, made twice (another folder, umask, time zone, language, order of files)" \
  "$(cmp -s "$T/one/os.bin" "$T/a/much/longer/path/two/os.bin" && cmp -s "$T/one/disk.img" "$T/a/much/longer/path/two/disk.img" && echo ok)"
# Another machine's MIME table (its /etc/mime.types, mounted here over ours) packs a site the same
mkdir -p "$T/mime/site" "$T/mime/here" "$T/mime/there"
echo "<p>types</p>" > "$T/mime/site/index.html"
echo "a type that only that table names" > "$T/mime/site/a.k15repro"
echo "a type that it names otherwise than Python" > "$T/mime/site/a.deb"
echo "application/x-k15-repro k15repro deb" > "$T/mime/mime.types"
table=$(python3 -I -c 'import mimetypes, os; print(next((f for f in mimetypes.knownfiles if os.path.isfile(f)), ""))')
python3 -B tools/pack.py "$T/mime/site" "$T/mime/here" >/dev/null || { echo "FAIL pack.py"; exit 1; }
if [[ -n $table ]] && unshare -Urm true 2>/dev/null; then
  unshare -Urm bash -c 'mount --bind "$1" "$2" && exec python3 -B tools/pack.py "$3" "$4"' - \
    "$T/mime/mime.types" "$table" "$T/mime/site" "$T/mime/there" >/dev/null
  check "another machine's MIME table (its $table) does not change how a site is packed" \
    "$(cmp -s "$T/mime/here/site.bin" "$T/mime/there/site.bin" && cmp -s "$T/mime/here/site.json" "$T/mime/there/site.json" && echo ok)"
else
  echo "skip another machine's MIME table (this one has none, or no user namespaces to mount one in)"
fi
# Without the key
mkdir -p "$T/pub" "$T/three"
cp "$T/cert/server.pem" "$T/pub/"
make -s B="$T/three" CERT="$T/pub" SITE="$T/site" KEYLESS=1 $SET >/dev/null || { echo "FAIL the build without the key"; exit 1; }
at=$(sed -n 's/^key: .* at //p' "$T/one/made")
diff=$(cmp -l "$T/one/os.bin" "$T/three/os.bin" | awk -v at="$at" '{ n++; if ($1 <= at || $1 > at + 32) out = 1 } END { print n + 0, out + 0 }')
check "made from the certificate alone, it differs in the key's 32 bytes and nowhere else" "$([[ ${diff% *} -ge 24 && ${diff% *} -le 32 && ${diff#* } == 0 ]] && echo ok)"
check "  and both say the same of themselves without the key (OUT/made: three hashes)" \
  "$([[ -n $(grep '^  the image' "$T/one/made") && $(grep '^  the' "$T/one/made") == $(grep '^  the' "$T/three/made") ]] && echo ok)"
check "  the one that has no key says so" "$(grep -q '^key: none' "$T/three/made" && ! grep -q '^key: none' "$T/one/made" && echo ok)"

# The systems: made twice, the same bytes; and what the images above are made of
make -s systems >/dev/null 2>&1 || { echo "FAIL make systems"; exit 1; }
cp systems/SHA256SUMS "$T/sums1"
rm -rf build-sys
( umask 027; TZ=Pacific/Kiritimati LC_ALL=C make -s systems >/dev/null 2>&1 ) || { echo "FAIL make systems"; exit 1; }
check "the systems are the same bytes, made twice (make systems: $(wc -l < "$T/sums1") files)" "$(cmp -s "$T/sums1" systems/SHA256SUMS && echo ok)"
v6=systems/x86-dhcp-v6.bin
check "the image make made is the shipped system ($v6) and what tools/mkimage.py puts behind it, byte for byte" \
  "$(cmp -s "$v6" "$T/one/sys/system.bin" && python3 tools/mkimage.py "$v6" "$T/one" "$T/again" -6 fd00:15::15 &&
     cmp -s "$T/again" "$T/one/os.bin" && python3 tools/mkimage.py verify "$v6" "$T/one/os.bin" >/dev/null && echo ok)"
check "  and the disk is boot.bin and efi.bin around it" \
  "$(python3 tools/mkdisk.py systems/boot.bin systems/efi.bin "$T/again" "$T/again.img" && cmp -s "$T/again.img" "$T/one/disk.img" && echo ok)"
python3 tools/verifytest.py "$v6" "$T/one/os.bin" > "$T/verifytest.out"
check "  and verify (and mkdisk) refuse it changed in any of $(grep -c refused "$T/verifytest.out") ways (tools/verifytest.py: port 80's answer, a response, an ETag, a path on the key; a chain not for it; ...)" \
  "$(tail -1 "$T/verifytest.out" | grep -q '^all ok' && echo ok)"
# Three other sites, certificates, names and addresses: the same system
mkdir -p "$T/s1" "$T/s2" "$T/s3"
echo "<p>one</p>" > "$T/s1/index.html"
python3 tools/mksite.py "$T/s2" >/dev/null || exit 1                  # (some 1.3 MB: the image ends beyond 2 MiB)
mkdir -p "$T/s3/a/b"; head -c 300000 /dev/urandom > "$T/s3/a/b/noise.bin"; echo "<p>three</p>" > "$T/s3/index.html"
make -s B="$T/i1" CERT="$T/c1" SITE="$T/s1" NAME=one.k15repro.test IP6=fd00:15::1 >/dev/null &&
  make -s B="$T/i2" CERT="$T/c2" SITE="$T/s2" NAME=10.9.8.7 IP6=2001:db8::7 P80=redirect >/dev/null &&
  make -s B="$T/i3" CERT="$T/c3" SITE="$T/s3" NAME=three.k15repro.test SAN=www.three.k15repro.test IP6=fd00::3 COMPRESS=0 >/dev/null ||
  { echo "FAIL the builds of three other sites"; exit 1; }
sums=$(for i in one i1 i2 i3; do madesys "$T/$i/made"; done | sort -u)
check "three other sites, certificates and addresses have the same system: $sums" \
  "$([[ $sums == "$(sha "$v6")" && $(cmp -s "$T/i1/os.bin" "$T/i2/os.bin" || echo differ) == differ ]] && echo ok)"
check "  and an image that ends beyond 2 MiB says so (LOW), and the others do not" \
  "$(grep -q ' LOW=2097152$' "$T/i2/made" && grep -q ' LOW=0$' "$T/i1/made" && grep -q ' LOW=0$' "$T/i3/made" && echo ok)"
check "  and tools/mkimage.py makes none of a system for other addresses (a DHCP system and an address; no IPv6 address)" \
  "$(! python3 tools/mkimage.py systems/x86-dhcp.bin "$T/i1" "$T/x" -4 10.0.2.15 2>/dev/null && ! python3 tools/mkimage.py "$v6" "$T/i1" "$T/x" 2>/dev/null &&
     ! python3 tools/mkimage.py verify systems/x86-fixed-v6.bin "$T/i1/os.bin" 2>/dev/null && echo ok)"
# The variant that writes the machine's numbers over the end of port 80's answer (MON=1)
make -s B="$T/m" CERT="$T/cert" SITE="$T/site" NAME=k15repro.test MON=1 >/dev/null || { echo "FAIL the build with MON=1"; exit 1; }
python3 tools/verifytest.py "$T/m/sys/system.bin" "$T/m/os.bin" > "$T/verifymon.out"
check "a system made with MON=1 says so (x86-dhcp-mon: none to ship as x86-dhcp), and its image is refused without the line for the numbers (verifytest.py: $(grep -c refused "$T/verifymon.out") ways; mkimage.py with a site packed without MON)" \
  "$(tail -1 "$T/verifymon.out" | grep -q '^all ok' && [[ $(grep -c 'refused: port 80.s answer \(without\|shorter\)' "$T/verifymon.out") == 2 ]] &&
     grep -q '^system: x86-dhcp-mon,' "$T/m/made" && ! python3 tools/mkimage.py shipped x86-dhcp "$T/m/sys/system.bin" 2>/dev/null &&
     ! python3 tools/mkimage.py "$T/m/sys/system.bin" "$T/i1" "$T/x" 2>/dev/null && echo ok)"
# The system from what OUT/made says
got=$(system "$T/one/made" "$T/four")
check "the system, made again from OUT/made alone, is the same bytes" "$([[ -n $got && $got == $(madesys "$T/one/made") ]] && echo ok)"
sed -i 's/^defines: /defines: -DKEYLIFE=23 /' "$T/one/made"      # (an option that leaves the code as long: with
got=$(system "$T/one/made" "$T/five")                             # another length the DELTA there is refused)
check "  and is not, made with another option" "$([[ -n $got && $got != $(madesys "$T/one/made") ]] && echo ok)"
[[ $bad == 0 ]] && echo "all ok" || echo "FAILED"
exit $bad
