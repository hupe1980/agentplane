#!/usr/bin/env bash
# The Actions tag event supplies the immutable revision.
set -euo pipefail
revision=${1:?expected tag revision}
[[ "$(git rev-parse HEAD)" == "$revision" ]]
for lock in Cargo.lock python/Cargo.lock; do
    expected=$(git rev-parse --verify "$revision:$lock")
    actual=$(git hash-object --no-filters "$lock")
    if [[ "$actual" != "$expected" ]]; then
        echo "Release refused: $lock differs from the tag" >&2
        exit 1
    fi
done
