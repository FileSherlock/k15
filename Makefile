# Two steps, as k15-studio takes them: the system (src/os.asm assembled: the same bytes for
# every site, certificate, key and address; `make system`, `make systems`), then the image
# (tools/mkimage.py: the system, and behind it the descriptor, the key, the certificate
# chain and the site) and the disk around it (tools/mkdisk.py).
#
# B: where generated files go (the system's in $(B)/sys). CERT: the server's identity (see
# tools/gen.py). Both can be set to build a second image, e.g. `make B=build-real CERT=cert-real`.
# IP: the address the server answers on, if the image is to have one of its own. Without it
# (the default) the image asks for its address where it boots (DHCP), and is not tied to a
# machine. For a real server: `make B=build-hz CERT=cert-hz NAME=<name or IP in the certificate>`.
# IP6: an IPv6 address for the image as well (it is not asked for anywhere: a host says
# which one a machine has). Without it the image has no IPv6 in it.
B ?= build
CERT ?= cert
IP ?=
IP6 ?=
# The variant of the system: with an address of its own (FIXIP=1), else with a DHCP client;
# with IPv6 (V6=1), else without. IP and IP6 say them, and their values go into the image
# alone (the descriptor); for a system alone (make system), FIXIP=1 and V6=1.
FIXIP ?= $(if $(IP),1,0)
V6 ?= $(if $(IP6),1,0)
# MON=1: the variant that says what the machine is doing (-mon): processors, seconds up, each
# processor's naps, handshakes, requests, frames lost, in hex at the end of what port 80 says to
# everyone, which is then where to go instead (P80=redirect) and a line for them (tools/pack.py);
# k15-arm's tools/mon.py reads it. `make systems` makes no such system.
MON ?=
VARDEF := $(if $(filter 1,$(FIXIP)),-DOURIP,) $(if $(filter 1,$(V6)),-DOURIP6,) $(if $(filter 1,$(MON)),-DMON,)
# CAP=n (tests): no more than n slots in each connection table, however much memory there is.
# IDLE=n (tests): how long a connection must have been quiet to be replaced when there is no room
# TSHARE=n: the table of TLS connections gets 1/2^n of the memory (default 3: an eighth), the
# table of port 80 connections the rest
CAP ?=
IDLE ?=
TSHARE ?=
TABLEDEF := $(if $(CAP),-DCAP=$(CAP),) $(if $(IDLE),-DIDLE=$(IDLE),) $(if $(TSHARE),-DTSHARE=$(TSHARE),)
# DEBUG=1 (development): count dropped and resent packets, shown in the page on port 80
# (DEBUG=2: and how busy each processor is, see bench/busy.sh; DEBUG=3: and what was
# asked of DHCP and answered with a yes)
# DHMAX=n (a trial): a DHCP lease counts as n seconds at most, so it is renewed after n/2
# LIFE=n (development): the machine is reset after about n minutes (at 2.1 GHz), come what may
DEBUGDEF := $(if $(DEBUG),-DDEBUG=$(DEBUG),) $(if $(LIFE),-DLIFE=$(LIFE),) $(if $(DHMAX),-DDHMAX=$(DHMAX),)
# SITE: the folder of files that is served (tools/pack.py makes them part of the image).
# P80=redirect: port 80 sends everybody to https://NAME/ (default: it serves the page at /)
# HSTS=seconds, CACHE=seconds, HEADERS='Name: value': headers for every file (tools/pack.py)
# COMPRESS=0: no file is also packed compressed
SITE ?= www
P80 ?= $(if $(filter 1,$(MON)),redirect,page)
HSTS ?=
CACHE ?= 600
HEADERS ?=
COMPRESS ?= 1
# (they reach tools/pack.py and tools/made.py by way of the environment, as they are: a
# header's quotes are a header's, and no shell reads them)
export P80 HSTS CACHE HEADERS COMPRESS MON
# WIN=n: so many segments of a response may be on their way to a client at once
# NOTSO=1 (tests): a segment a frame, also where the card would cut frames into segments
# BIGSH=n (tests): each processor has 2^n buffers for the frames the card cuts up (default 3)
# RACE=n (tests): the timer stops in the middle of a connection it has in hand (tools/racetest.py)
# NAPQ=0 (to measure against): no processor ever rests (src/poll.asm); NAPQ=n: not while n wait for an ack
WIN ?=
WINDEF := $(if $(WIN),-DWIN=$(WIN),) $(if $(WXTEST),-DWXTEST=$(WXTEST),) $(if $(WXOPEN),-DWXOPEN,) $(if $(WXPAD),-DWXPAD,) $(if $(ISNTOP),-DISNTOP=$(ISNTOP),) $(if $(ISNBITS),-DISNBITS=$(ISNBITS),) $(if $(KEYLIFE),-DKEYLIFE=$(KEYLIFE),) $(if $(STLIFE),-DSTLIFE=$(STLIFE),) $(if $(NOTSO),-DNOTSO,) $(if $(BIGSH),-DBIGSH=$(BIGSH),) $(if $(RACE),-DRACE=$(RACE),) $(if $(NAPQ),-DNAPQ=$(NAPQ),)
# (the options of a system: all of the above but the site's. `make systems` says none of them)
OPTS := CAP IDLE TSHARE DEBUG LIFE DHMAX WIN WXTEST WXOPEN WXPAD ISNTOP ISNBITS KEYLIFE STLIFE NOTSO BIGSH RACE NAPQ

# the routines a handshake spends its time in: none of their jumps may lie on a 32-byte
# boundary (tools/jcc.py; of `xdh` and `seal` the jumps inside loops)
HOT := shablk xdh:loops cswap comb select vm fas fmul fsqr fmul1 inv seal:loops ks64 gh1 aeskey aes4

# (the image, the disk and gen.py's regs.inc hold the private key, and so do the tests' object
# and what is linked with it: for their owner's eyes only from the moment they are made
# (umask 077), and if they were there before (chmod). The system holds no secret.)
# os.asm includes the other files of src/, a subsystem each: one unit for the assembler.
OS := $(filter-out src/boot.asm src/efi.asm,$(wildcard src/*.asm))
S := $(B)/sys
PACKED := $(B)/site.inc $(B)/site.bin
all: $(B)/disk.img

# $(B)/ip, ip6, $(S)/opts, names.conf, site.conf change when the addresses, the system's
# variant and options, the names, or the site's settings and files (names, sizes, times) do
$(B)/ip: FORCE
	@mkdir -p $(B)
	@printf '%s' '$(IP)' > $@.$$$$; if cmp -s $@.$$$$ $@; then rm $@.$$$$; else mv $@.$$$$ $@; fi
$(B)/ip6: FORCE
	@mkdir -p $(B)
	@printf '%s' '$(IP6)' > $@.$$$$; if cmp -s $@.$$$$ $@; then rm $@.$$$$; else mv $@.$$$$ $@; fi
$(S)/opts: FORCE
	@mkdir -p $(S)
	@printf '%s' '$(strip $(ASDEF))' > $@.$$$$; if cmp -s $@.$$$$ $@; then rm $@.$$$$; else mv $@.$$$$ $@; fi
FORCE:

# ---- The system ---------------------------------------------------------------------------
# Hand-written assembly (src/os.asm) -> a flat binary, loaded at 1 MiB and a few bytes
# (DELTA, below), with the curves' public part (tools/gen.py --public). Nothing of a site, a
# certificate, a key or an address is in it: what differs between images is read at run time
# from the descriptor behind it (src/os.asm: D_...). It is assembled twice. Memory is barred
# from execution a page at a time, so the system's code has to end where a page ends, and
# nothing is padded for that: it is loaded DELTA bytes above 1 MiB instead (its header says
# where). The first time says where the code ends (-DSIZING: the last four bytes of
# $(S)/sizing), DELTA is what puts a page boundary there, a multiple of 64, and the second
# time is the system. (src/os.asm, `codend`, refuses any other DELTA.) So DELTA, and the
# padding in front of the HOT routines, is found once for each system, never for a site.
ASDEF := $(VARDEF) $(TABLEDEF) $(DEBUGDEF) $(WINDEF)
$(S)/ec.inc $(S)/step.inc $(S)/curve.inc &: tools/gen.py tools/ec.py
	@mkdir -p $(S)
	python3 tools/gen.py --public $(S)
$(S)/system.bin: $(OS) $(S)/ec.inc $(S)/step.inc $(S)/curve.inc $(S)/opts
	@nasm -f bin $(ASDEF) -DSIZING -I$(S)/ -Isrc/ -o $(S)/sizing src/os.asm
	@echo "-DDELTA=$$(( (4096 - $$(tail -c 4 $(S)/sizing | od -An -tu4) / 64 * 64 % 4096) % 4096 ))" > $(S)/delta
	nasm -f bin $(ASDEF) $$(cat $(S)/delta) -I$(S)/ -Isrc/ -o $@ -l $(S)/system.lst src/os.asm
	@echo "system: $$(stat -c %s $@) bytes ($$(python3 -c 'import sys; sys.path.insert(0, "tools"); import mkimage; print(mkimage.variant(mkimage.sysid(open("$@", "rb").read())))'))"
	@python3 tools/jcc.py $(S)/system.lst $(HOT) || echo "(these jumps lie on 32-byte boundaries: see HOT in src/os.asm)"
$(B)/boot.bin: src/boot.asm
	@mkdir -p $(B)
	nasm -f bin -o $@ src/boot.asm
$(B)/efi.bin: src/efi.asm
	@mkdir -p $(B)
	nasm -f bin -o $@ src/efi.asm
system: $(S)/system.bin

# The systems k15-studio ships: every variant (an address of its own or DHCP, IPv6 or none),
# each in systems/ as x86-{dhcp,fixed}[-v6].bin, with what makes the disk (boot.bin, efi.bin:
# the same for all of them) and SHA256SUMS. Made with none of the options above, and each must
# say so and name its variant (tools/mkimage.py shipped) before its sum is written.
SYSTEMS := x86-dhcp x86-dhcp-v6 x86-fixed x86-fixed-v6
systems:
	@set -e; for s in $(SYSTEMS); do \
	  f=0; v=0; case $$s in *-fixed*) f=1;; esac; case $$s in *-v6) v=1;; esac; \
	  $(MAKE) --no-print-directory B=build-sys/$$s FIXIP=$$f V6=$$v IP= IP6= MON= $(OPTS:%=%=) system; \
	  python3 tools/mkimage.py shipped $$s build-sys/$$s/sys/system.bin; \
	  mkdir -p systems; cp build-sys/$$s/sys/system.bin systems/$$s.bin; done
	@$(MAKE) --no-print-directory B=build-sys build-sys/boot.bin build-sys/efi.bin
	@cp build-sys/boot.bin build-sys/efi.bin systems/
	@cd systems && sha256sum $(SYSTEMS:%=%.bin) boot.bin efi.bin > SHA256SUMS && cat SHA256SUMS

# ---- The image and the disk ---------------------------------------------------------------
# The image: the system, and behind it the descriptor, the key, the chain and the site
# (tools/mkimage.py: what k15-studio does too); then the disk that boots it (tools/mkdisk.py):
# the boot sector (src/boot.asm, for a BIOS), then a partition with the image in it, and
# what UEFI firmware starts (src/efi.asm).
$(B)/os.bin: $(S)/system.bin tools/mkimage.py $(B)/gen.inc $(B)/regs.inc $(PACKED) $(B)/ip $(B)/ip6
	umask 077; python3 tools/mkimage.py $(S)/system.bin $(B) $@ $(if $(IP),-4 $(IP)) $(if $(IP6),-6 $(IP6))
	@chmod go= $@
	@python3 tools/made.py $(B) nasm $(ASDEF) $$(cat $(S)/delta)
	@echo "image: $$(stat -c %s $@) bytes: the system $$(stat -c %s $(S)/system.bin), the descriptor, key and chain $$(( $$(stat -c %s $@) - $$(stat -c %s $(S)/system.bin) - $$(stat -c %s $(B)/site.bin) )), the site $$(stat -c %s $(B)/site.bin)"

$(B)/disk.img: $(B)/boot.bin $(B)/efi.bin $(B)/os.bin tools/mkdisk.py tools/mkimage.py
	umask 077; python3 tools/mkdisk.py $(B)/boot.bin $(B)/efi.bin $(B)/os.bin $@
	@chmod go= $@

# cert/ is made on the first build (a private CA and a leaf) or holds a real certificate.
# NAME: the name a generated certificate is for, and the one of a certificate's names
# that port 80 sends everybody to (default: the certificate's first). SAN='a b': further
# names for a generated certificate. $(B)/names.conf changes when they do.
# (A NAME from the environment that is this machine's own name is not meant for us: WSL
# exports that to every shell, and the first build would make its certificate for it.)
ifeq ($(origin NAME),environment)
ifeq ($(NAME),$(shell hostname))
NAME :=
endif
endif
# KEYLESS=1: the image without its key, made from the certificates alone ($(CERT) needs
# no server.key): the same bytes as the one that has the key, but for the key's 32. For
# comparing (tools/repro.sh; $(B)/made says what an image is without its key): it cannot sign.
KEYLESS ?=
GEN := $(B)/gen.inc $(B)/ec.inc $(B)/step.inc $(B)/regs.inc $(B)/conf.inc $(B)/curve.inc
ID := $(if $(KEYLESS),,$(CERT)/server.key) $(CERT)/server.pem
$(ID) &:
	@mkdir -p $(B)
	KEYLESS=$(KEYLESS) CERT=$(CERT) python3 tools/gen.py $(B)

$(B)/names.conf: FORCE
	@mkdir -p $(B)
	@echo '$(NAME) $(SAN)' > $@.$$$$; if cmp -s $@.$$$$ $@; then rm $@.$$$$; else mv $@.$$$$ $@; fi

$(GEN) &: tools/gen.py tools/ec.py $(ID) $(B)/names.conf
	@mkdir -p $(B)
	KEYLESS=$(KEYLESS) CERT=$(CERT) python3 tools/gen.py $(B)

# The site: every file under $(SITE) as the response it is sent as, and the table of paths.
# It is made again when $(B)/site.conf changes, which lists the settings and the files
# (names, sizes, times: file names are not for make to read).
$(B)/site.conf: FORCE
	@mkdir -p $(B)
	@{ printf '%s\n' '$(SITE)' "$$P80" "$$HSTS" "$$CACHE" "$$HEADERS" "$$COMPRESS" $(if $(filter 1,$(MON)),MON); find $(SITE) -type f -printf '%p %s %T@\n' | sort; } > $@.$$$$; \
	 if cmp -s $@.$$$$ $@; then rm $@.$$$$; else mv $@.$$$$ $@; fi
$(PACKED) &: tools/pack.py $(B)/site.conf $(GEN)
	python3 tools/pack.py $(SITE) $(B)

# asm crypto checked against pyca/cryptography on the host (the asm calls and pushes as it
# likes: no red zone; and it wants its buffers below 4 GiB: no PIE)
HOSTCC := gcc -no-pie -fno-pie -O1 -mno-red-zone
$(B)/test_asm: test/test_asm.c test/asm.h $(OS) $(GEN)
	umask 077; nasm -f elf64 -DHOST -I$(B)/ -Isrc/ -o $(B)/os_host.o src/os.asm
	umask 077; $(HOSTCC) -o $@ test/test_asm.c $(B)/os_host.o
	@chmod go= $@ $(B)/os_host.o

test: $(B)/test_asm
	python3 tools/ec.py
	CERT=$(CERT) python3 test/test_crypto.py $(B)/test_asm

# The same object against what others have made (tools/outside.sh fetch gets it into ext/):
# Wycheproof's vectors and RFC 6979's (test/outside.py), and under Valgrind with every
# secret marked undefined, so that a jump or an address made of one is an error
# (test/ct.c; the runs after the first are the controls: each has one, which must be found)
EXT ?= ext
VG := VALGRIND_LIB=$(EXT)/valgrind/usr/libexec/valgrind $(EXT)/valgrind/usr/bin/valgrind -q --error-exitcode=9
outside: $(B)/test_asm
	CERT=$(CERT) python3 -I test/outside.py $(B)/test_asm $(EXT)/wycheproof/testvectors_v1
$(B)/ct: test/ct.c test/asm.h $(B)/test_asm
	umask 077; $(HOSTCC) -I$(EXT)/valgrind/usr/include -o $@ test/ct.c $(B)/os_host.o
	@chmod go= $@
ct: $(B)/ct
	$(VG) $(B)/ct
	@for n in 1 2 3 4 5 6; do if $(VG) $(B)/ct $$n >/dev/null 2>&1; then echo "FAIL: control $$n went unnoticed"; exit 1; fi; done
	@echo "ok   nothing jumps on or indexes with a secret (and each of six controls that does is noticed)"

# what the curve and hash code cost natively (the same object the tests use, timed on this host)
bench: $(B)/test_asm test/bench.c
	umask 077; $(HOSTCC) -o $(B)/bench_asm test/bench.c $(B)/os_host.o
	@chmod go= $(B)/bench_asm
	$(B)/bench_asm

.PHONY: all system systems test outside ct bench FORCE
