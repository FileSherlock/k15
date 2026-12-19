# k15: a folder of static files as an HTTPS operating system

An x86-64 operating system in assembly (`src/os.asm`, which includes the other files of
`src/`, one subsystem each) that serves a static site over TLS 1.3, with the site in the
same image. `./k15 pack FOLDER`
makes the image, `./k15 run` boots it in QEMU, `./k15 publish FOLDER HOST` puts a site
on a machine in one step (`./k15 deploy HOST`: an image packed here).
An image is a prebuilt system (`make systems`: four of them, the same bytes for every
site) with the descriptor, the key, the certificate chain and the site behind it
(`tools/mkimage.py`, which k15-studio ports). `../k15-arm` is the same on AArch64, and
uses these tools as they are: `gen.py`, `ec.py`, `pack.py`, `mkimage.py` (its classes `X86`
and `Arm` hold all that differs), `made.py`, `verifytest.py`. After touching one of them:
`make PLAT=hz` there too (seconds).
Public at https://github.com/FileSherlock/k15.

This file is rules and the present state, and it is kept short: no history, no
measurement series, no description of how a routine works. Those are in `docs/`, read
when needed:

- `docs/commands.md`: every command, script and make variable
- `docs/internals.md`: layout, memory, our address, IPv6, processors, TCP, the tables,
  curves, records, and the shortcuts that remain. Read the part you are about to change.
- `docs/server.md`: the server, how an image gets onto a machine, hosts, the certificate
- `docs/pitfalls.md`: what went wrong before and what was tried and rejected
- `bench/README.md`: the comparison with nginx and Caddy, method and numbers
- `tools/ec.py` (its docstring): the curve code's other half

## Decided with the user
- This checkout (/home/jaguarm/code/k15) is the branch `main`: the project is developed
  here, and stays minimalistic. What is added is added in the smallest form that does
  its job, and nothing beside it.
- **Security can never be lowered, only raised.** Everything behind TLS is in scope:
  anything a packet can make it do. Port 80 says one public thing to everyone.
- Bytes: the measure is connections per byte of image. A feature has to pay for its
  bytes, it is built to cost few, and what it costs is said ("Where it stands",
  `docs/commands.md`).
- Scope: the best product in its niche, "a clunky, limited but fast and secure OS".
  A new image for every change of content or certificate is the point, not a defect.
- TLS 1.3 only, one cipher: AES-128-GCM, which every TLS 1.3 client has (no
  ChaCha20-Poly1305: what it cost in bytes bought nothing).
- Not to be built: session tickets, SACK, post-quantum key exchange, TLS 1.2 (so SSL
  Labs stays at A, not A+), ACME or a clock inside the image, a ClientHello in two
  records.
- The certificate chain stays at four certificates until the user says otherwise.
- Ask before removing any of the TLS shortcuts listed in `docs/internals.md`.
- Commit and push without asking: what has passed the tests below for its kind of change
  goes onto `main` and is pushed. Nothing goes from here to another branch without the
  user's word.
- `hcloud` may be used to create, reset and delete servers (a load generator costs by
  the hour: delete it, then `hcloud server list`), in the project for trials only:
  every command with `HCLOUD_CONTEXT=k15-dev`.
- Tests run on 1 and 2 processors.
- **Nothing of a site, certificate, key or address is assembled into the system.** What
  differs between images is read at run time from the descriptor behind the system
  (`[DESC + D_...]`; os.asm's `D_...`, the same layout in `tools/mkimage.py`, k15-arm's
  with `D_LOW`; `DVER` changes when it does). A number that would cost a division or a
  test at run time is worked out by mkimage.py and is a field of its own; a bound the code
  relies on is pinned in os.asm and checked by the tool (`CHMAX`, `OBMAX`, the
  transcript, `LOWMAX`, the ETag place). `make systems` must stay reproducible. Every
  number of the image's that the code reads through is followed by `tools/mkimage.py`'s
  `check` (verify, make, mkdisk) to inside the part it is meant for: a new one gets a check
  there and a case in `tools/verifytest.py`.

## Where it stands
- The system is 15,530 bytes. It asks for its address by DHCP; made with one (`IP=`,
  `-i`) it has no DHCP client and is 15,048. With an IPv6 address as well (`IP6=`, `-6`:
  it has to be told one) it is 16,170. An image adds the descriptor and the key (112),
  the chain (229 generated) and the site. (Between 63 and 73 of those bytes are padding
  in front of the hot routines, which goes by what lies before them: `HOT`.)
- A processor that has found nothing to do for a millisecond or two rests: it halts
  until its APIC's timer interrupts it, 267 us later (170 bytes; `make NAPQ=0`: the
  system without, as it was). Seen in QEMU with KVM only: on no host yet.
- `make MON=1` is a variant (`-mon`, 128 to 160 bytes; `make systems` makes none) that
  writes what the machine is doing over the end of port 80's answer, as k15-arm's does:
  its `tools/mon.py` reads both.
- Four systems (`make systems`: `x86-{dhcp,fixed}[-v6].bin`, `boot.bin`, `efi.bin`,
  `SHA256SUMS`), the same bytes for every site, certificate, key and address; an image
  is one of them and `tools/mkimage.py`'s part (descriptor, key, EECERT, site), and
  `make` makes it that way. `tools/mkimage.py verify SYSTEM IMAGE`. Our memory is at
  2 MiB whatever the image's length (`D_LOW`: it lies higher in RAM, the page tables put
  it back), and the site is read through a window of its own (`IMGW`).
- It boots from BIOS, UEFI (`src/efi.asm`: 2,048 bytes of the disk, none of the
  system; tested with OVMF in QEMU, on no host yet) or GRUB, uses all the RAM and up to 4 processors,
  modern virtio-net, and serves GET and HEAD by path with compressed forms, ETag and
  304, keep-alive, a 400 without Host, and a redirect on port 80. The timer for what it sent goes by the
  connection's round trip. What it sends stays inside the client's window, and a client
  that stops reading is served again when it reads.
- `./k15 publish`, `deploy` and `renew` write the raw disk from a host's rescue system
  (`--grub`: beside a Linux, for a server that is measured); `ci/publish.yml` publishes
  on a push; its daily look at the certificate has never been seen to start on GitHub.
- Every build says what its image is without its key (`OUT/made`, with the system's
  hash: the shipped one's); the system can be made again from the source and that file
  alone (`tools/repro.sh system OUT/made`). With NASM 3.01.
- Memory per held connection: 24 bytes on port 80, 128 bytes for TLS.
- On a Hetzner cx23 (2 shared vCPUs): 10,000 to 11,100 new TLS connections a second,
  100,000 to 120,000 requests a second on kept connections, large files at 1.2 GB/s;
  two to three times nginx. X25519 and a signature take 205,000 cycles (OpenSSL:
  329,000). `bench/README.md`.
- Tested from outside as well: Wycheproof's vectors, Valgrind with the secrets
  undefined, tlsfuzzer, real ClientHellos damaged at random. All pass. What tlsfuzzer's
  scripts miss in us is the shortcuts of `docs/internals.md` and nothing else; each is
  named in `tools/tlsfuzz.sh`.

## What "secure" means here
A validating client gets server authentication, confidentiality, integrity and forward
secrecy against a network attacker, and no packet makes the server leak its key:
- a fresh X25519 secret, ECDSA nonce and server random per handshake, from `rdrand`.
  Each draw is compared with the one before (`rand`); a stuck generator ends the machine
- ECDSA nonces are made 64 at a time per processor and each is used once (`stock`). A
  nonce used twice gives the key away: keep it that way
- the key exists only in the image and, on a machine written from its rescue system, in
  the last 64 KiB of that machine's disk. `build*/` and `cert*/` hold it, are not in
  git, and are for their owner's eyes only; so is /boot/k15.bin on a server with `--grub`
- a machine in its rescue system is sent nothing secret until it has signed with the key
  of a certificate known to be its own (`k15`: `proves`; `--first` says there is none)
- a client record is read only after its AEAD tag has verified, compared in constant time
- only code is executed and it is never written; nor is the site. A page that can be
  executed holds code and nothing else of the image (no constant, no key, no
  certificate, no byte of the site), and nothing a loader left. Everything a packet
  can fill is data the processor refuses to run
- of a segment nothing is used unless it is where its connection is (its sequence
  number) and its ack is one the client can have sent; a RST ends a connection at one
  number, the one our acks have said
- a fault is the machine's end on every processor: none has a handler. A processor's
  interrupt table is empty until it enters its polling loop, and then has one entry, for
  the timer that ends its nap (number 32; the 32 in front of it are zeros), in a page
  that is not written. Interrupts are on for one instruction, the nap's `hlt`; any
  other than that timer's would have no handler either
- a connection's key seals 2^24 records (and takes at most 2^32 - 2 from the client),
  then the connection is closed
- nothing of a request is reflected in an answer
- nothing in the curve arithmetic, table lookups or ciphers branches on or indexes with
  a secret; an X25519 key share that makes the shared secret zero is refused
- attacker-controlled lengths and indices are bounded
- nothing is traded for forward secrecy: no reused key shares, no derived secrets
- an address is taken only from a DHCP answer to the question being asked, and from
  nobody while none is asked

## Workflow
Tests can't share the machine: run suites one after another and nothing beside them.
Don't change the source or a test script while a suite runs.
- After every change: `./measure.sh` (ten seconds).
- After touching crypto or `tools/ec.py`: `make test` (the model first, then the asm),
  `make outside` and `make ct` (`tools/outside.sh fetch` once, for what they run with).
- After touching the handshake, records, or what a bad packet gets:
  `unshare -Urn tools/tlsfuzz.sh` (three minutes).
- After touching whose segment a segment is (`tcp.est`, `.odd`, a RST's in `.slot`):
  `unshare -Urn ./tap.sh python3 tools/acktest.py` (seconds), and the lossy and
  reordered runs as below.
- After touching `dhask`, `dhsend`, `dhcp` or what `tcp` lets through to them:
  `unshare -Urn tools/dhcptest.sh` (a minute), a few times, and once with `real`.
- After touching `tcp6`, `nd`, `prf6`, `find`, `tcp_seg` or `drain`: `B=build-site6
  unshare -Urn ./tap.sh python3 tools/v6test.py`, and the suite's `*6*` runs.
- After touching `k15`: `tools/k15test.sh` and `unshare -Urn tools/hosttest.sh` (two and a half
  minutes: a machine that is made up; what a host does is not seen there).
- After touching `tools/gen.py`, `tools/pack.py`, `tools/made.py`, `tools/mkimage.py` or
  the Makefile: `tools/repro.sh` (half a minute).
- After touching the nap (`napon`, `poll.idle`, `napirq`, the table at `NAPIDT`):
  `tools/naptest.sh` (20 seconds; needs KVM), the same with `EFI=1`, and `tools/wxtest.sh`.
- After anything else: `tools/suite.sh` (89 runs, twenty minutes). Also with `SMP=1`
  after touching what processors share or how the machine starts.
- After touching boot or the polling loops: `measure.sh` with `DEBUG=1` and `LIFE=`
  images too (`DEBUG=1` fails at port 80's page: its page is the counters).
- After touching `start`, the page tables, `tramp`, `codend`, the descriptor's memory
  fields (`D_LOW`, `D_BSSOFF`, `D_ROLAST`), `src/boot.asm`, `src/efi.asm`,
  `tools/mkdisk.py` or how the Makefile finds `DELTA`:
  `tools/wxtest.sh` (half a minute: what must not run, with controls), the same with
  `EFI=1` (a minute: started by OVMF), and once through QEMU's own loader (`-kernel`).
  After `src/efi.asm` or `tools/mkdisk.py` also an image of over 32 MiB both ways,
  and what QEMU says of the machine (CR0, CR4, EFER) next to a BIOS start's.
- After touching `.resend`, `.tx`, `sendseg`, `tcp_send`, the timers, handshake buffers
  or cookie rules: the lossy runs many times over (16 runs of each kind, and the site
  test under loss a few times). What is wrong there is wrong once in thousands.
- After touching what lets segments go (`C_CW`, the window, what counts as lost):
  `tools/bneck.sh` over a few paths next to the last commit's image.
- make says if a hot routine has a jump on a 32-byte boundary: then
  `tools/jcc.py build/sys/system.lst mask ROUTINE` and the new mask after `HOT`.
- Then a real machine, for anything that could behave differently there, and `bench/`
  from a load generator for anything that could change what it does under load: on a
  server made for it.
- A claim about the machine is checked on the machine (QEMU's monitor, a packet
  capture), not read from the docs. A new behaviour gets a test that fails without it.
