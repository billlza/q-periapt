#!/bin/sh
# Check a complete Binary CT transcript from a single native matrix job.
# The workflow separately checks all exit statuses and the executable hashes.
set -eu
export LC_ALL=C
cd "$1"
case "$2" in
    x86_64-portable) implementation=mlkem-native-2.1.0/portable-c ;;
    aarch64-native) implementation=mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar ;;
    *) echo "unexpected Binary CT gate identity: $2" >&2; exit 2 ;;
esac

check_summary() {
    log=$1
    outcome=$2
    if [ ! -f "$log" ] || [ -L "$log" ] ||
       [ "$(grep -cF 'ERROR SUMMARY:' "$log")" != 1 ] ||
       ! grep -Eq "^==[0-9]+== ERROR SUMMARY: $outcome [(]suppressed: [0-9]+ from [0-9]+[)]$" "$log"; then
        echo "missing, ambiguous or invalid Memcheck summary in $log" >&2
        exit 1
    fi
}

check_provider() {
    if [ "$(grep -c '^MLKEM_ACTIVE_IMPLEMENTATION=' "$1")" != 1 ] ||
       ! grep -Fxq "MLKEM_ACTIVE_IMPLEMENTATION=$implementation" "$1"; then
        echo "expected $implementation in $1" >&2
        exit 1
    fi
}

check_summary composition.log '0 errors from 0 contexts'
grep -Fxq 'ct_verify: exercised the constant-time paths (no-op outside Valgrind)' composition.log
for parameter in 512 768 1024; do
    control="control-$parameter.log"
    probe="probe-$parameter.log"
    check_summary "$control" '[1-9][0-9]* errors from [1-9][0-9]* contexts'
    check_summary "$probe" '0 errors from 0 contexts'
    check_provider "$control"
    check_provider "$probe"
done
printf 'gate=%s\nimplementation=%s\n' "$2" "$implementation"
printf 'scope=ct_eq,ct_select32,ContextBound,ML-KEM-512/768/1024-expanded-decapsulation\n'
printf 'excluded=PreparedPeer-encapsulation,Compact-X25519\n'
