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
         {
             # A split status belongs only to the immediately preceding GET.
             # An inline status must match its own request, even after a 429.
             central = /^[[:space:]]*(>[[:space:]]+)?Could not GET \047https:\/\/repo\.maven\.apache\.org\/maven2\/[^\047]+\047\./
             if (/Received status code/) {
                 inline429 = central && /\047\. Received status code 429 from server: Too Many Requests$/
                 split429 = previous_get && /^[[:space:]]*(>[[:space:]]+)?Received status code 429 from server: Too Many Requests$/
                 if (inline429 || split429) limited = 1
                 else reject = 1
             }
             previous_get = central && /\047\.$/
         }
         END { exit !(limited && !reject) }
       ' "$log"; then
        exit 1
    fi
done
exit 1
