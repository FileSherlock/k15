#!/usr/bin/env python3
"""mkimage.py SYSTEM GEN IMAGE [-4 IPV4] [-6 IPV6]: an image of a system and a site.
mkimage.py verify SYSTEM IMAGE: that IMAGE is SYSTEM and what this would put behind it.

SYSTEM is a k15 system (make system: $(B)/sys/system.bin; make systems: one for each
variant, in systems/), the same bytes for every site, certificate, key and address. GEN is
where tools/gen.py and tools/pack.py wrote (gen.inc, regs.inc, site.inc, site.bin: make's
$(B)). IMAGE is SYSTEM, and behind its last byte (DESC, which src/os.asm calls `codend`)
the image's own part, all of it read only, in pages that are never executed:

    DESC +   0  the descriptor (80 bytes, little-endian; src/os.asm: D_...)
           +80  KEY: our key d, times R mod n (gen.py's regs.inc: EDC's third 32 bytes)
          +112  EECERT: EncryptedExtensions + Certificate as they are sent (gen.inc)
                then the site (site.bin: tools/pack.py), at once

So an image is the concatenation of SYSTEM, the descriptor, the key, EECERT and site.bin;
nothing of SYSTEM changes. The disk around it is tools/mkdisk.py's (boot.bin and efi.bin,
which `make systems` ships beside the systems, are the same for every system).

SYSTEM's last 16 bytes (SYSID, src/os.asm) say which system it is: the descriptor's version,
the variant (an IPv4 address of its own, or DHCP; an IPv6 address, or none), pack.py's ETag
place, where the system is loaded, and how far beyond 2 MiB an image of it may end. The
image is made only of what they promise: an address for a system that wants one, and none
for one that does not; a chain, a site and a port 80 answer that fit. What the code would
have to divide or test for at run time is worked out here, once (OBMAX_DIV_P80, P80_ROOM,
HS_SHIFT, LOW, BSSOFF, ROLAST). This file is the reference for k15-studio's port, which
makes the same bytes.

`verify` (check(); make() runs it on what it made, and tools/mkdisk.py takes no image that
fails it) follows every number of the image's that the system reads through, and refuses an
image unless each leads inside the part it is meant to: port 80's answer, every response
(and its head), every path's record, the responses a request can get (the forms a response's
flags name, and the 304s behind them, whose ETag is read at ETAG_AT) inside the site; the
path table with an empty place (the walk ends there); the table of responses, as many as the
largest of A_404, A_405, A_400 says, inside the site. And the rest as make() makes it: EECERT
as gen.py makes it (EncryptedExtensions, a Certificate message of certificates), the first
certificate for the key (unless the key is zeros: KEYLESS=1, an image to compare with that
cannot sign), HS_SHIFT for the chain, the site right behind it to the image's end, memory
(LOW, BSSOFF, ROLAST) where the image ends, and the addresses the variant takes. So no
descriptor, table or chain can make the system send, compare or read anything but the site
and the chain (the key, say). tools/verifytest.py tries 24 ways.

The image holds the private key: it is written for its owner's eyes only (0600).
"""
import ipaddress
import os
import re
import struct
import sys

MAGIC, DVER = b"k15x", 1
SYSID = struct.Struct("<4sBBBBII")      # magic, version, VFLAGS, ETAG_AT, ETAG_LEN, load address, LOWMAX
F_OURIP, F_OURIP6, F_TSO, F_TEST, F_DEBUG = 1, 2, 32, 64, 128

# The descriptor, version 1 (src/os.asm: D_...; k15-arm's, with LOW in its spare bytes).
# Fields in order; "x": zeros.
FIELDS = [("ROLAST", "I"), ("BSSOFF", "I"), ("OURIP", "I"), ("EECERT_LEN", "I"), ("IP6", "16s"),
          ("SITE_OFF", "I"), ("SITE_LEN", "I"), ("PT_MASK", "I"), ("AT_OFF", "I"), ("P80_OFF", "I"),
          ("P80_LEN", "I"), ("OBMAX_DIV_P80", "I"), ("P80_ROOM", "I"), ("A_404", "H"), ("A_405", "H"),
          ("A_400", "H"), ("IP6S", "H"), ("HS_SHIFT", "B"), ("", "3x"), ("LOW", "I")]
DESC = struct.Struct("<" + "".join(f for _, f in FIELDS))
NAMES = [n for n, _ in FIELDS if n]
D_KEY, D_EECERT = 80, 112
assert DESC.size == D_KEY

# What the system counts on (src/os.asm refuses to assemble with other values: see OBMAX).
CHMAX = 4080                            # a ClientHello's bytes at most (os.asm: CHMAX)
TRANSCRIPT = 0x10000                    # the handshake's transcript (TR): the chain, a ClientHello
REST = CHMAX + 1040                     #   and what else a handshake puts there (4,883 bytes at most)
OBMAX = 0x40000                         # the answer to a packet is built in so many bytes (OB)
LOWMAX = 768 << 20                      # an image ends below 2 MiB + LOWMAX (IMGW's room)
ETAG_AT, ETAG_LEN = 33, 18              # where pack.py puts a 304's ETag
MB2 = 0x200000
EE = bytes([8, 0, 0, 2, 0, 0])          # EncryptedExtensions, empty: what EECERT begins with (gen.py)
NRESP = 0x7FFF                          # responses at most (bit 15 of C_AS: only the head; pack.py's limit)
N256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551   # P-256's n
R = 1 << 256                            # the key is stored as d R mod n (tools/ec.py: Montgomery form)


def die(msg):
    sys.exit("mkimage.py: " + msg)


def sysid(system):
    """What SYSTEM's last 16 bytes say: a dict, or exit."""
    if not 0x1000 <= len(system) <= 0x10000:
        die("that is no k15 system (its length)")
    magic, ver, flags, etag_at, etag_len, load, lowmax = SYSID.unpack_from(system, len(system) - SYSID.size)
    if magic != MAGIC:
        die("that is no k15 system (no SYSID at its end)")
    if ver != DVER:
        die("the system's descriptor is version %d, this tool's %d: a mkimage.py of the same commit" % (ver, DVER))
    if (etag_at, etag_len, lowmax) != (ETAG_AT, ETAG_LEN, LOWMAX) or not 0x100000 <= load < 0x101000:
        die("the system is not one this tool knows (its ETag place, its room, or where it is loaded)")
    return dict(flags=flags, load=load)


def variant(flags):
    """A system's name as `make systems` gives it (and what else it was made with)."""
    name = "x86-%s%s" % ("fixed" if flags & F_OURIP else "dhcp", "-v6" if flags & F_OURIP6 else "")
    more = [n for n, yes in (("NOTSO", not flags & F_TSO), ("test options", flags & F_TEST), ("DEBUG", flags & F_DEBUG)) if yes]
    return name + "".join(", " + m for m in more)


def nasm_db(text, name):
    """The bytes of `NAME: db 1,2,...` in what gen.py writes."""
    m = re.search(r"^%s: db ([\d,]+)$" % name, text, re.M)
    if not m:
        die("no %s in what gen.py wrote" % name)
    return bytes(map(int, m.group(1).split(",")))


def site_inc(text):
    """pack.py's site.inc: `%assign SITE_LEN n`, `NAME equ n`."""
    v = {m.group(1) or m.group(3): int(m.group(2) or m.group(4))
         for m in re.finditer(r"^(?:%assign (\w+) (\d+)|(\w+) equ (\d+))$", text, re.M)}
    for n in ("SITE_LEN", "PT_MASK", "AT_OFF", "A_404", "A_405", "A_400", "P80_OFF", "P80_LEN", "ETAG_AT", "ETAG_LEN"):
        if n not in v:
            die("no %s in pack.py's site.inc" % n)
    return v


def ip6sum(b):
    """16 bits that are to TCP's sum over IPv6 what the address b and 26 << 8 are (k15-arm's
    seg.s reads them; this system sums what is in the frame)."""
    s = 26 << 8
    for i in range(0, 16, 2):
        s += int.from_bytes(b[i:i + 2], "little")
    s = (s & 0xffff) + (s >> 16)
    return (s & 0xffff) + (s >> 16)


def hs_shift(chain):
    """A handshake buffer: the power of two from 4 KiB up that holds the chain and 512 bytes
    more behind its 16 of header (os.asm: HS_FL), up to 64 KiB."""
    s = 12
    while chain + 512 > (1 << s) - 16:
        s += 1
    return s


def memory(load, end):
    """Where an image of `end` bytes, loaded at `load`, puts what is ours (src/os.asm,
    `start`): LOW, what it takes beyond 2 MiB in whole pages of 2 MiB (our memory lies so
    much higher in RAM than the page tables show it), and BSSOFF, where that memory begins."""
    low = (load + end + MB2 - 1) // MB2 * MB2 - MB2
    return low, MB2 + low


def make(system, gen, ip=None, ip6=None):
    """The image: SYSTEM's bytes, and behind them what GEN's files say. Exits if they do
    not fit the system, or the system does not take the addresses given."""
    sid = sysid(system)
    flags = sid["flags"]
    if bool(flags & F_OURIP) != bool(ip):
        die("this system (%s) %s" % (variant(flags), "has an IPv4 address of its own: give one (-4, make IP=)" if flags & F_OURIP
                                     else "asks a DHCP server for its address: no -4 (or the -fixed system)"))
    if bool(flags & F_OURIP6) != bool(ip6):
        die("this system (%s) %s" % (variant(flags), "answers on IPv6: give its address (-6, make IP6=)" if flags & F_OURIP6
                                     else "has no IPv6: no -6 (or the -v6 system)"))
    ourip, our6 = 0, bytes(16)
    if ip:
        try:
            ourip = int.from_bytes(ipaddress.IPv4Address(ip).packed, "little")
        except ValueError:
            die("%s is not an IPv4 address" % ip)
    if ip6:
        try:
            a = ipaddress.IPv6Address(ip6)
        except ValueError:
            die("%s is not an IPv6 address" % ip6)
        if a.scope_id or a.ipv4_mapped:
            die("%s: an IPv6 address of its own, without a zone" % ip6)
        our6 = a.packed

    read = lambda n, mode="r": open(os.path.join(gen, n), mode).read()
    eecert = nasm_db(read("gen.inc"), "EECERT")
    edc = nasm_db(read("regs.inc"), "EDC")
    if len(edc) != 128:
        die("gen.py's EDC is not what this tool knows (128 bytes: the base point, our key, 2 d)")
    key = edc[64:96]
    s = site_inc(read("site.inc"))
    site = read("site.bin", "rb")
    if s["SITE_LEN"] != len(site):
        die("site.bin is not what site.inc says (pack.py, run again)")
    if (s["ETAG_AT"], s["ETAG_LEN"]) != (ETAG_AT, ETAG_LEN):
        die("pack.py puts the ETag at %d, %d bytes; the system looks for it at %d, %d bytes: another k15"
            % (s["ETAG_AT"], s["ETAG_LEN"], ETAG_AT, ETAG_LEN))
    if s["AT_OFF"] != (s["PT_MASK"] + 1) * 8 or s["PT_MASK"] & (s["PT_MASK"] + 1):
        die("site.inc's path table is not pack.py's")
    if not 1 <= s["P80_LEN"] < OBMAX:
        die("what port 80 says is %d bytes: 1 up to %d (P80=redirect, or a smaller page)" % (s["P80_LEN"], OBMAX - 1))

    chain = len(eecert)
    if chain + REST > TRANSCRIPT:
        die("the certificate chain is %d bytes: no more than %d" % (chain, TRANSCRIPT - REST))

    at = len(system)                                    # DESC
    end = at + D_EECERT + chain + len(site)
    low, bssoff = memory(sid["load"], end)
    if low > LOWMAX:
        die("the image is %d MiB: no more than %d" % (end >> 20, (LOWMAX + MB2 - sid["load"]) >> 20))

    d = dict(ROLAST=end - 1 - at, BSSOFF=bssoff, OURIP=ourip, EECERT_LEN=chain, IP6=our6,
             SITE_OFF=D_EECERT + chain, SITE_LEN=len(site), PT_MASK=s["PT_MASK"], AT_OFF=s["AT_OFF"],
             P80_OFF=s["P80_OFF"], P80_LEN=s["P80_LEN"], OBMAX_DIV_P80=OBMAX // s["P80_LEN"],
             P80_ROOM=max(0, 4096 - s["P80_LEN"]), A_404=s["A_404"], A_405=s["A_405"], A_400=s["A_400"],
             IP6S=ip6sum(our6) if ip6 else 0, HS_SHIFT=hs_shift(chain), LOW=low)
    img = system + DESC.pack(*(d[n] for n in NAMES)) + key + eecert + site
    assert len(img) == end
    bad = check(sid, at, img)                           # (what verify would say of it: nothing)
    if bad:
        die("the image would not pass `verify`: " + "; ".join(bad))
    return img


def descriptor(img, at):
    """The descriptor of an image whose system ends at `at` (DESC): a dict (verify, mkdisk)."""
    return dict(zip(NAMES, DESC.unpack_from(img, at)))


def chain_key(img, ee, chain, key):
    """What is wrong with EECERT (chain bytes at ee) for the key (32 bytes, d R mod n): a
    list. It must be what gen.py makes: EncryptedExtensions, then a Certificate message whose
    every entry is a certificate (DER) without extensions, the first of them for this key (a
    key of zeros, an image made KEYLESS=1 to compare with, cannot sign: it passes)."""
    blob = img[ee:ee + chain]
    if blob[:6] != EE or blob[6:7] != b"\x0b" or int.from_bytes(blob[7:10], "big") != chain - 10 \
            or blob[10:11] != b"\0" or int.from_bytes(blob[11:14], "big") != chain - 14:
        return ["EECERT is not EncryptedExtensions and a Certificate message of EECERT_LEN bytes"]
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    certs, p = [], 14
    while p < chain:
        n = int.from_bytes(blob[p:p + 3], "big")
        if p + 3 + n + 2 > chain or blob[p + 3 + n:p + 5 + n] != b"\0\0":
            return ["EECERT's certificate list is not entries of a certificate and no extensions"]
        try:
            certs.append(x509.load_der_x509_certificate(blob[p + 3:p + 3 + n]))
        except ValueError:
            return ["EECERT holds something that is no certificate (entry %d)" % len(certs)]
        p += 5 + n
    if not certs:
        return ["EECERT has no certificate"]
    k = int.from_bytes(key, "little")
    if k:
        d = k * pow(R, -1, N256) % N256
        pub = certs[0].public_key()
        if k >= N256 or not d or not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp256r1" \
                or ec.derive_private_key(d, ec.SECP256R1()).public_key().public_numbers() != pub.public_numbers():
            return ["the key is not the one of EECERT's first certificate"]
    return []


def check(sid, at, img):
    """What is wrong with the image's own part (img from `at`, DESC, on) for the system sid
    says: a list, empty if it is what make() makes of some chain, key, site and addresses.
    Everything the code reads through a number of the image's is followed (src/os.asm:
    D_...): it must lie inside the part it is meant to (the chain, the site), so that no
    number makes the system send, compare or read anything else (the key, say)."""
    if len(img) < at + D_EECERT:
        return ["it ends before its descriptor and key do"]
    d, bad, flags, total = descriptor(img, at), [], sid["flags"], len(img)
    u32 = lambda o: int.from_bytes(img[o:o + 4], "little")
    u16 = lambda o: int.from_bytes(img[o:o + 2], "little")
    if any(img[at + 73:at + 76]):
        bad.append("the descriptor's zeros are not zeros")
    # what memory looks like: where the image ends (`start`)
    if d["ROLAST"] != total - 1 - at or (d["LOW"], d["BSSOFF"]) != memory(sid["load"], total):
        bad.append("ROLAST, LOW, BSSOFF: not where the image ends")
    elif d["LOW"] > LOWMAX:
        bad.append("the image ends %d MiB beyond 2 MiB: no more than %d" % (d["LOW"] >> 20, LOWMAX >> 20))
    # the addresses: those the variant has, and no others
    if bool(d["OURIP"]) != bool(flags & F_OURIP):
        bad.append("OURIP: %s" % ("none, for a system that has one of its own" if flags & F_OURIP else "one, for a system that asks by DHCP"))
    if any(d["IP6"]) != bool(flags & F_OURIP6):
        bad.append("IP6: %s" % ("none, for a system with IPv6" if flags & F_OURIP6 else "one, for a system without IPv6"))
    if d["IP6S"] != (ip6sum(d["IP6"]) if any(d["IP6"]) else 0):
        bad.append("IP6S is not the sum of IP6")
    # the chain: as gen.py makes it, for this key, short enough for the transcript, its buffer
    chain, ee = d["EECERT_LEN"], at + D_EECERT
    if not 14 <= chain <= TRANSCRIPT - REST or ee + chain > total:
        return bad + ["EECERT_LEN %d: 14 up to %d, inside the image" % (chain, TRANSCRIPT - REST)]
    bad += chain_key(img, ee, chain, img[at + D_KEY:at + D_EECERT])
    if d["HS_SHIFT"] != hs_shift(chain):
        bad.append("HS_SHIFT %d, for a chain that takes %d" % (d["HS_SHIFT"], hs_shift(chain)))
    # the site: right behind the chain, to the image's end
    n, site = d["SITE_LEN"], ee + chain
    if d["SITE_OFF"] != D_EECERT + chain or site + n != total:
        return bad + ["SITE_OFF, SITE_LEN: not the site right behind the chain, to the image's end"]
    # port 80's answer (`respond`): inside the site, and the numbers that go by its length
    p80 = d["P80_LEN"]
    if not 1 <= p80 < OBMAX or d["P80_OFF"] + p80 > n:
        bad.append("P80_OFF, P80_LEN: 1 up to %d bytes inside the site" % (OBMAX - 1))
    elif (d["OBMAX_DIV_P80"], d["P80_ROOM"]) != (OBMAX // p80, max(0, 4096 - p80)):
        bad.append("OBMAX_DIV_P80, P80_ROOM: not what P80_LEN makes")
    # the tables (pack.py): the path table, then the responses, 16 bytes each, the last of
    # them the 400 (so many as A_40x say: 0 up to the largest); each response inside the site
    mask, at_off, nresp = d["PT_MASK"], d["AT_OFF"], max(d["A_404"], d["A_405"], d["A_400"]) + 1
    if mask & (mask + 1) or at_off != (mask + 1) * 8 or nresp > NRESP or at_off + 16 * nresp > n:
        return bad + ["PT_MASK, AT_OFF, A_40x: not a path table and a table of up to %d responses inside the site" % NRESP]
    resp = [struct.unpack_from("<IIII", img, site + at_off + 16 * i) for i in range(nresp)]
    for i, (off, length, head, _) in enumerate(resp):
        if off + length > n or head > length:
            return bad + ["response %d is not inside the site (its head inside it)" % i]
    # the path table (`record`): the walk ends at an empty place; a path's record is inside the
    # site, and so is every response its request can get (`pick`: the forms its flags name,
    # two and four on, and with flag 8 behind each the 304, whose ETag is read where pack.py
    # puts it)
    empty = False
    for slot in range(mask + 1):
        off = u32(site + 8 * slot + 4)
        if not off:
            empty = True
            continue
        if off + 4 > n or off + 4 + u16(site + off + 2) > n:
            return bad + ["path table place %d: its record is not inside the site" % slot]
        r = u16(site + off)
        fl = resp[r][3] if r < nresp else 0
        forms = [r] + ([r + 2] if fl & 6 else []) + ([r + 4] if fl & 4 else [])
        if any(f + (1 if fl & 8 else 0) >= nresp for f in forms):
            return bad + ["path table place %d: response %d (or a form of it) is not in the table" % (slot, r)]
        if fl & 8 and any(resp[f + 1][1] < ETAG_AT + ETAG_LEN for f in forms):
            return bad + ["path table place %d: a 304 of response %d is too short for its ETag" % (slot, r)]
    if not empty:
        bad.append("the path table has no empty place: a path that is not there would be looked for for ever")
    return bad


def locate(img):
    """Where the system of an image ends (DESC), found from the image alone: the SYSID in front
    of an image's own part that passes `check` (tools/mkdisk.py). None if there is none."""
    p = img.find(MAGIC, 0x1000 - SYSID.size)
    while 0 <= p <= 0x10000:
        at = p + SYSID.size
        magic, ver, flags, _, _, load, _ = SYSID.unpack_from(img, p)
        if ver == DVER and not check(dict(flags=flags, load=load), at, img):
            return at
        p = img.find(MAGIC, p + 1)
    return None


def verify(system, img):
    """That img is system, with nothing changed, and behind it what make() puts there (check);
    the descriptor. Exits with what is wrong."""
    sid = sysid(system)
    at = len(system)
    if img[:at] != system:
        die("the image's first %d bytes are not the system's" % at)
    bad = check(sid, at, img)
    if bad:
        die("the image is the system, but behind it: " + "; ".join(bad))
    return sid, descriptor(img, at)


def main(argv):
    if argv[:1] == ["verify"] and len(argv) == 3:
        system, img = (open(p, "rb").read() for p in argv[1:])
        sid, d = verify(system, img)
        print("%s: the system %s (%d bytes, loaded at %#x), then:" % (argv[2], variant(sid["flags"]), len(system), sid["load"]))
        for n in NAMES:
            v = d[n]
            print("  %-14s %s" % (n, str(ipaddress.IPv6Address(v)) if n == "IP6" else
                                  str(ipaddress.IPv4Address(v.to_bytes(4, "little"))) if n == "OURIP" else v))
        return
    args, opts = [], {}
    i = 0
    while i < len(argv):
        if argv[i] in ("-4", "-6") and i + 1 < len(argv):
            opts[argv[i]] = argv[i + 1]
            i += 2
        else:
            args.append(argv[i])
            i += 1
    if len(args) != 3:
        sys.exit(__doc__.split("\n\n")[0])
    system, gen, out = args
    img = make(open(system, "rb").read(), gen, opts.get("-4") or None, opts.get("-6") or None)
    tmp = out + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(img)
    os.replace(tmp, out)


if __name__ == "__main__":
    main(sys.argv[1:])
