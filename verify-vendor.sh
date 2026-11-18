#!/usr/bin/env bash
# Verifies ./vendor (the Client's dependencies) and ./vendor-server (Relays + Authority) against
# vendor.sha256 and vendor-server.sha256: the exact file set and contents of each tree.
# Run from the repo root before building. Exits non-zero on any mismatch, missing file, or extra file.
set -euo pipefail
cd "$(dirname "$0")"

verify_tree() {  # verify_tree <dir> <manifest>
    local dir=$1 manifest=$2
    [ -f "$manifest" ] || { echo "$manifest missing" >&2; exit 1; }
    [ -d "$dir" ] || { echo "$dir/ missing" >&2; exit 1; }
    (cd "$dir" && sha256sum --check --quiet --strict "../$manifest")
    local extra
    extra=$(cd "$dir" && LC_ALL=C find . -type f | LC_ALL=C sort | diff - <(awk '{print substr($0, index($0,$2))}' "../$manifest" | LC_ALL=C sort) || true)
    if [ -n "$extra" ]; then
        echo "$dir/ file set differs from $manifest:" >&2
        echo "$extra" >&2
        exit 1
    fi
    echo "$dir/ verified: $(wc -l < "$manifest") files match $manifest"
}

verify_tree vendor vendor.sha256
verify_tree vendor-server vendor-server.sha256
