#!/usr/bin/env bash
# The full SDK evidence gate still checks every historical distribution.
# For source builds only, keep all paths except lowercase evidence ZIPs.
set -euo pipefail
export LC_ALL=C
shopt -u nocasematch

# A case-insensitive checkout can also skip .ZIP. Re-evaluate the same
# patterns with a command-local override before any build reads the tree.
git -c core.ignoreCase=false sparse-checkout reapply --no-cone

# Check the actual index flags. Preserve filenames with spaces and newlines.
git ls-files -t -z | while IFS= read -r -d '' record; do
    case "$record" in
        'S research/sdk-alpha1/evidence/'*.zip) ;;
        'S '*|?' research/sdk-alpha1/evidence/'*.zip)
            printf 'unexpected checkout selection: %q\n' "$record" >&2
            exit 1
            ;;
    esac
done
