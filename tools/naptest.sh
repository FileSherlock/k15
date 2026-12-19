#!/usr/bin/env bash
# naptest.sh: a machine that nobody asks anything rests (src/poll.asm: the nap), by the host's
# word: QEMU's processor time over three seconds, which for a machine that goes round its
# polling loop is all there is (SMP processors' worth). Then it still answers, and rests
# again. The control is the same image made with NAPQ=0, which never rests: it must be
# seen not to, or this test would see nothing.
#
#   tools/naptest.sh            (the suite's `nap`; EFI=1: started by UEFI firmware, whose
#                               timer is the one the nap takes over)
# Needs KVM: a host that emulates the processor is at work while the guest halts and wakes.
set -uo pipefail
cd "$(dirname "$0")/.."
[[ -w /dev/kvm && ${KVM:-1} == 1 ]] || { echo "skipped: no KVM"; exit 0; }
export PORT=${PORT:-8613} SMP=${SMP:-2}
HZ=$(getconf CLK_TCK)
bad=0
check() { if [[ $2 == ok ]]; then echo "ok   $1"; else echo "FAIL $1"; bad=1; fi; }
used() {   # QEMU's processor time over three seconds, in percent of one processor
  local a b
  a=$(awk '{print $14 + $15}' "/proc/$QEMU_PID/stat"); sleep 3
  b=$(awk '{print $14 + $15}' "/proc/$QEMU_PID/stat")
  echo $(( (b - a) * 100 / HZ / 3 ))
}
run() (   # B, the options it is made with: prints what it used at rest, after a request, and "served" or not
  export B=$1; shift
  make -s B="$B" "$@" >/dev/null || exit 1
  IMG=$B/os.bin
  source tools/vm.sh
  boot
  sleep 2
  first=$(used)
  body=$("${CURL[@]}" "$URL") && [[ $body == "$(cat www/index.html)" ]] && served=served || served="not served"
  sleep 1
  echo "$first $(used) $served"
)
read -r a b served < <(run build)
check "nobody asks: QEMU uses $a% of a processor (of $SMP), and $b% after a request, which is $served" \
  "$([[ $served == served && $a -lt $((25 * SMP)) && $b -lt $((25 * SMP)) ]] && echo ok)"
read -r a b served < <(run build-nonap NAPQ=0)
check "the control, made with NAPQ=0, is seen not to rest: $a%" "$([[ $served == served && $a -gt $((75 * SMP)) ]] && echo ok)"
[[ $bad == 0 ]] && echo "all ok" || echo "FAILED"
exit $bad
