#!/usr/bin/env bash
# One runner-local builder. Retry only the observed BuildKit token throttle.
set -euo pipefail
export LC_ALL=C
log=$(mktemp)
trap 'rm -f "$log"' EXIT
docker buildx version
docker buildx create --name qp-easycrypt --driver docker-container
for delay in 20 60 0; do
    if docker buildx inspect --bootstrap --builder qp-easycrypt >"$log" 2>&1; then
        cat "$log"
        exit 0
    else
        rc=$?
    fi
    cat "$log" >&2
    if [[ "$delay" == 0 ]] || ! awk '
      /^(#[0-9]+ )?ERROR:/ {
        if (index($0, "failed to resolve reference \"docker.io/moby/buildkit:buildx-stable-1\"") &&
            index($0, "failed to fetch oauth token:") &&
            $0 ~ / (GET|POST) request to https:\/\/auth\.docker\.io\/token: 429 Too Many Requests$/) {
            rate++
        } else {
            other++
        }
      }
      END {exit !(rate && !other)}
    ' "$log"; then
        exit "$rc"
    fi
    echo "BuildKit token service returned HTTP 429. Retrying bootstrap in ${delay}s." >&2
    sleep "$delay"
done
exit 1
