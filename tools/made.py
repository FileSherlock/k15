#!/usr/bin/env python3
"""made.py OUT AS [WHAT AS WAS TOLD]: how the image in OUT was made, and what it is without its key.

Writes OUT/made (what `make` runs after tools/mkimage.py has made the image, here and in
k15-arm): the commit of the source make ran in, the assembler (AS: nasm, or k15-arm's GNU
as) and what else had a hand in it, the system (its variant, what the assembler was told,
its hash: the same as that of the system `make systems` ships for the variant, if nothing
else was said), what the descriptor says (no secret), the certificate chain's hash, how the
site was packed (from the environment, as tools/pack.py had it), and three hashes of the
image with the 32 bytes of its private key set to zero: of its system, of the site, of the
whole.

An image holds its key, so nobody else can be given it; but everything else in it is
made of things anybody can have (the source, the certificate chain the server shows, the
site), and without the key it is the same bytes for whoever makes it: `make KEYLESS=1`
makes that image from the certificate alone, and tools/repro.sh compares. The system
depends on nothing of the site, the certificate or the address: it can be made again from
the source and the defines below alone (tools/repro.sh system OUT/made).
"""
import hashlib
import os
import shutil
import subprocess
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mkimage  # noqa: E402

out, assembler = sys.argv[1:3]
defines = " ".join(sys.argv[3:]).split()
if assembler == "nasm":
    files, version = ("os.bin", "sys/system.bin", "gen.inc"), "-v"
else:                                            # (k15-arm's: of ASFLAGS, the defines alone)
    files, version = ("kernel8.img", "system.bin", "k15/gen.inc"), "--version"
    defines = [w for i, d in enumerate(defines) if d == "--defsym" for w in defines[i:i + 2]]
image, system, gen = (open(f"{out}/{f}", "rb").read() for f in files)
image = bytearray(image)
site = open(f"{out}/site.bin", "rb").read()
sid, d = mkimage.verify(system, bytes(image))
at = len(system) + mkimage.D_KEY                 # where the key is: behind the descriptor
keyless = not any(image[at:at + 32])
image[at:at + 32] = bytes(32)
assert image[len(image) - len(site):] == site, "the image does not end with the site"


def said(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout.strip().split("\n")[0]
    except OSError:
        return "?"


def brotli():
    """The encoder tools/pack.py takes (brotli_encoder there: the same three, in its order)."""
    try:
        import brotli
        return "the Python module " + getattr(brotli, "__version__", "?")
    except ImportError:
        pass
    import ctypes
    import ctypes.util
    lib = ctypes.util.find_library("brotlienc")
    if lib and ctypes.util.find_library("brotlidec"):
        v = ctypes.CDLL(lib).BrotliEncoderVersion()
        return f"libbrotlienc {v >> 24}.{(v >> 12) & 0xFFF}.{v & 0xFFF}"
    if shutil.which("brotli"):
        return "the command, " + (said("brotli", "--version") or "?")
    return "none"


commit = said("git", "rev-parse", "HEAD") or "?"
if said("git", "status", "--porcelain", "--untracked-files=no"):
    commit += " and changes that are not committed"
with open(f"{out}/made", "w") as f:
    f.write(f"""commit: {commit}
assembler: {said(assembler, version)}
system: {mkimage.variant(sid)}, {len(system)} bytes, sha256 {hashlib.sha256(system).hexdigest()}
defines: {" ".join(defines)}
descriptor: {" ".join(f"{n}={mkimage.show(n, d[n])}" for n in sid["m"].NAMES)}
chain: {hashlib.sha256(gen).hexdigest()}
site: NAME={open(f"{out}/name").read().strip()} P80={os.environ.get("P80", "page")} HSTS={os.environ.get("HSTS", "")} CACHE={os.environ.get("CACHE", "600")} COMPRESS={os.environ.get("COMPRESS", "1")} HEADERS={os.environ.get("HEADERS", "")}{" MON=1" if os.environ.get("MON") == "1" else ""}
packed with: Python {sys.version.split()[0]}, zlib {zlib.ZLIB_RUNTIME_VERSION}, brotli: {brotli()}
key: {"none (an image for comparing: it cannot sign)" if keyless else "its 32 bytes"} at {at}
without its key, sha256 of
  the system ({len(system)} bytes): {hashlib.sha256(system).hexdigest()}
  the site ({len(site)} bytes): {hashlib.sha256(site).hexdigest()}
  the image ({len(image)} bytes): {hashlib.sha256(image).hexdigest()}
""")
