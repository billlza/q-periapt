#!/bin/bash
# Use APT's bounded mirror failover with the runner's existing archive trust.
# -n omits recommended packages. -t sets the deadline for update and install together.
# -p uses only the official primary Ubuntu archive, with zero per-object retries.
set -euo pipefail
umask 022

write_sources() {
  local apt_workspace=$1 distribution=$2 suite=$3 architecture=$4 source_mode=${5:-mirrors}
  local primary secondary origin pocket
  case "$distribution:$suite:$architecture" in
    ubuntu:jammy:amd64|ubuntu:noble:amd64|ubuntu:resolute:amd64|ubuntu:resolute:amd64v3)
      primary=https://archive.ubuntu.com/ubuntu
      secondary=https://mirrors.edge.kernel.org/ubuntu ;;
    ubuntu:noble:arm64)
      # Noble ARM packages use a separate Ubuntu Ports archive.
      primary=https://ports.ubuntu.com/ubuntu-ports
      secondary=https://mirrors.ocf.berkeley.edu/ubuntu-ports ;;
    *) echo "unsupported Ubuntu suite/architecture: $distribution:$suite:$architecture" >&2; return 2 ;;
  esac
  case "$source_mode" in
    primary) origin=$primary ;;
    mirrors)
      # APT retries failed acquisitions against the second fixed HTTPS origin.
      # Its signed Release and package-hash checks apply to both mirrors. Keeping
      # one acquisition avoids retrying an install that has already changed dpkg.
      printf '%s\tpriority:1\n%s\tpriority:2\n' "$primary" "$secondary" > "$apt_workspace/mirrors.list"
      chmod 0644 "$apt_workspace/mirrors.list"
      origin=mirror+file:$apt_workspace/mirrors.list ;;
    *) echo 'expected primary or mirrors source mode' >&2; return 2 ;;
  esac
  # Preserve APT's configured architectures and variants, including amd64v3.
  for pocket in "$suite" "$suite-updates" "$suite-security" "$suite-backports"; do
    printf 'deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] %s %s main restricted universe multiverse\n' \
      "$origin" "$pocket"
  done > "$apt_workspace/sources.list"
  chmod 0644 "$apt_workspace/sources.list"
  if [[ $source_mode == primary ]]; then
    printf 'APT sources: primary-only=%s; suite=%s; architecture=%s\n' "$primary" "$suite" "$architecture"
  else
    printf 'APT sources: %s -> %s; suite=%s; architecture=%s\n' "$primary" "$secondary" "$suite" "$architecture"
  fi
}

install_packages() {
  local apt_workspace=$1 deadline=$2 acquisition_retries=$3
  shift 3
  # One deadline covers update and install, including every per-object retry.
  sudo -n /usr/bin/timeout --signal=TERM --kill-after=10s "${deadline}s" /bin/bash -c '
    set -euo pipefail
    apt_workspace=$1; acquisition_retries=$2; shift 2
    options=(-o "Dir::Etc::sourcelist=$apt_workspace/sources.list"
             -o "Dir::Etc::sourceparts=$apt_workspace/sourceparts"
             -o "Dir::State::lists=$apt_workspace/lists"
             -o "Dir::Cache=$apt_workspace/cache"
             -o "Acquire::Retries=$acquisition_retries" -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20
             -o Acquire::Languages=none -o Acquire::Check-Date=true -o Acquire::Check-Valid-Until=true
             -o Acquire::AllowInsecureRepositories=false -o Acquire::AllowDowngradeToInsecureRepositories=false
             -o APT::Get::AllowUnauthenticated=false -o APT::Update::Error-Mode=any
             -o DPkg::Lock::Timeout=30)
    export DEBIAN_FRONTEND=noninteractive
    # APT can cancel a sibling index after the first size mismatch. Noble
    # then prints its URL with an empty reason. Admit that form only after
    # a positive size diagnostic for the same origin, pocket and architecture.
    # A new signed list generation never changes the primary-only source.
    export LC_ALL=C
    log="$apt_workspace/update.log"
    if ! /usr/bin/apt-get "${options[@]}" update 2>&1 | tee "$log"; then
      status=("${PIPESTATUS[@]}")
      if (( status[1] != 0 )); then exit "${status[1]}"; fi
      if (( status[0] != 100 )); then exit "${status[0]}"; fi
      index="^E: Failed to fetch (https://[^ ]+/dists/[a-z-]+)/(main|universe|restricted|multiverse)/(binary-[a-z0-9]+)/Packages[.](xz|gz|bz2|lz4|zst) +"
      race="File has unexpected size [(][0-9]+ != [0-9]+[)][.] Mirror sync in progress[?]( \[IP: [^]]+\])?$"
      # Primary-only runners can lose DNS for one InRelease while the
      # other pockets download. Admit only an exact temporary lookup
      # failure for the configured signed archive, without mixed errors.
      printf -v quote "\\047"
      dns="^E: Failed to fetch https://archive[.]ubuntu[.]com/ubuntu/dists/([a-z-]+)/InRelease +Temporary failure resolving ${quote}archive[.]ubuntu[.]com${quote}$"
      primary="deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://archive.ubuntu.com/ubuntu"
      lookup=0
      generation=""
      while IFS= read -r line || [[ -n $line ]]; do
        case "$line" in
          "E: Some index files failed to download."*) continue ;;
          "W:"*) exit 100 ;;
          "E:"*) ;;
          *) continue ;;
        esac
        if (( acquisition_retries == 0 )) && [[ -z $generation && $line =~ $dns ]] &&
           grep -Fxq "$primary ${BASH_REMATCH[1]} main restricted universe multiverse" "$apt_workspace/sources.list"; then
          lookup=1
        elif (( lookup )); then
          exit 100
        elif [[ $line =~ $index$race ]]; then
          generation="${BASH_REMATCH[1]}/${BASH_REMATCH[3]}"
        elif [[ -n $generation && $line =~ ${index}$ &&
                $generation == "${BASH_REMATCH[1]}/${BASH_REMATCH[3]}" ]]; then
          continue
        else
          exit 100
        fi
      done < "$log"
      if (( lookup )); then
        echo "Temporary Ubuntu archive lookup failure; refreshing signed lists once" >&2
      else
        [[ -n $generation ]] || exit 100
        echo "APT mirror index changed during acquisition; refreshing signed lists once" >&2
      fi
      sleep 5
      mkdir "$apt_workspace/refreshed-lists"
      options+=(-o "Dir::State::lists=$apt_workspace/refreshed-lists"
                -o Acquire::https::No-Cache=true -o Acquire::http::No-Cache=true)
      /usr/bin/apt-get "${options[@]}" update
    fi
    /usr/bin/apt-get "${options[@]}" install --yes "$@"
  ' bash "$apt_workspace" "$acquisition_retries" "$@"
}

main() {
  local OPTIND=1 option deadline=360 source_mode=mirrors acquisition_retries=1
  local omit_recommends=0
  while getopts ':npt:' option; do
    case "$option" in
      n) omit_recommends=1 ;;
      p) source_mode=primary; acquisition_retries=0 ;;
      t)
        [[ "$OPTARG" =~ ^[1-9][0-9]{0,2}$ && "$OPTARG" -le 900 ]] || {
          echo 'expected a 1..900 second acquisition deadline' >&2; return 2;
        }
        deadline=$OPTARG ;;
      *) echo 'usage: ci_apt.sh [-n] [-p] [-t seconds] package ...' >&2; return 2 ;;
    esac
  done
  shift "$((OPTIND - 1))"
  test "$#" -gt 0
  for package in "$@"; do
    [[ "$package" =~ ^[a-z0-9][a-z0-9+.-]*$ ]] || { echo 'expected package names' >&2; exit 2; }
  done
  . /etc/os-release
  suite=${VERSION_CODENAME:-}
  architecture=$(dpkg --print-architecture)
  keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
  test -r "$keyring"
  apt_workspace=$(mktemp -d /tmp/qperiapt-apt.XXXXXXXX)
  trap 'sudo -n rm -rf -- "$apt_workspace"' EXIT
  chmod 0755 "$apt_workspace"
  mkdir -p "$apt_workspace/sourceparts" "$apt_workspace/lists" "$apt_workspace/cache/archives"
  write_sources "$apt_workspace" "${ID:-}" "$suite" "$architecture" "$source_mode"
  if (( omit_recommends )); then
    set -- --no-install-recommends "$@"
  fi
  install_packages "$apt_workspace" "$deadline" "$acquisition_retries" "$@"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
