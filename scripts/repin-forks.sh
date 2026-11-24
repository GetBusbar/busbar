#!/usr/bin/env bash
# scripts/repin-forks.sh <repository checkout>...: move every fork pin of scripts/fork-pins.tsv from its
# old revision to its new one in each checkout's manifests (every Cargo.toml, fuzz manifests too).
# Text edits only: no cargo runs here. Afterwards, on a build machine, in each checkout:
#   cargo update -p http -p h2 -p hyper -p hyper-util -p serde-saphyr -p granit-parser   (those it locks)
# Prints one line per manifest changed, and fails if a checkout still names an old revision.
set -euo pipefail
[ "$#" -gt 0 ] || { echo "usage: repin-forks.sh <checkout>..." >&2; exit 2; }
pins=$(cd "$(dirname "$0")" && pwd)/fork-pins.tsv
for repo in "$@"; do
  if [ "$(git -C "$repo" rev-parse --is-inside-work-tree)" != true ]; then
    echo "repin-forks.sh: not a working checkout: $repo" >&2; exit 1
  fi
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
awk -F '\t' '!/^#/ && NF {print $2}' "$pins" > "$tmp/olds"
left=0
for repo in "$@"; do
  while IFS=$'\t' read -r fork old new branch; do
    case "$fork" in ''|'#'*) continue ;; esac
    # git grep returns 1 for no matches and >1 on an actual checkout/read failure.
    git -C "$repo" grep -lzF "$old" -- '*Cargo.toml' > "$tmp/matches" || {
      status=$?; [ "$status" -eq 1 ] || exit "$status"
    }
    while IFS= read -r -d '' manifest; do
      sed "s/$old/$new/g" "$repo/$manifest" > "$tmp/manifest"
      cat "$tmp/manifest" > "$repo/$manifest"
      echo "$(basename "$repo")/$manifest: $fork $branch"
    done < "$tmp/matches"
  done < "$pins"
  if git -C "$repo" grep -nFf "$tmp/olds" -- '*Cargo.toml'; then
    left=1
  else
    status=$?; [ "$status" -eq 1 ] || exit "$status"
  fi
done
exit "$left"
