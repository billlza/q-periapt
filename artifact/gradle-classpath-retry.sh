#!/usr/bin/env bash
# Retry only a Maven Central 429 while configuring the Kotlin root project.
# Keep the exact invocation, tracer environment, warning policy and test tasks.
set -euo pipefail
log=$(mktemp "$RUNNER_TEMP/qperiapt-kotlin.XXXXXXXX")
trap 'rm -f -- "$log"' EXIT

for delay in 0 30 90; do
    if (( delay )); then
        printf 'Maven Central rate-limited Kotlin configuration. Retrying in %s seconds.\n' "$delay" >&2
        sleep "$delay"
    fi
    if "$@" 2>&1 | tee "$log"; then
        exit 0
    else
        codes=("${PIPESTATUS[@]}")
    fi
    if (( codes[1] != 0 )); then
        exit "${codes[1]}"
    fi
    if (( codes[0] != 1 || delay == 90 )); then
        exit "${codes[0]}"
    fi
    # No retry after any task starts, for another HTTP status, or for a
    # different repository. A successful retry must run the full test command.
    if ! grep -Fxq "A problem occurred configuring root project 'q-periapt-hybrid'." "$log" ||
       ! grep -Fxq "> Could not resolve all artifacts for configuration 'classpath'." "$log" ||
       ! awk '
         /^> Task |Execution failed for task/ { reject = 1 }
         /Received status code/ {
             if (previous ~ /Could not GET \047https:\/\/repo\.maven\.apache\.org\/maven2\// &&
                 /Received status code 429 from server: Too Many Requests$/) limited = 1
             else reject = 1
         }
         { previous = $0 }
         END { exit !(limited && !reject) }
       ' "$log"; then
        exit 1
    fi
done
exit 1
