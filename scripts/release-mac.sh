#!/usr/bin/env bash
# Build the Apple Silicon binary on this Mac and upload it to a release.
# GitHub's macOS runners queue for a long time, so the release workflow
# builds only Linux; run this after it, then scripts/update-tap.sh.
#
#   scripts/release-mac.sh v0.3.0
set -euo pipefail

REPO="aakara-dev/rcred"
TARGET="aarch64-apple-darwin"

tag="${1:-}"
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "usage: $0 vX.Y.Z" >&2
  exit 2
fi
if [[ "$(uname -s)/$(uname -m)" != "Darwin/arm64" ]]; then
  echo "error: run this on an Apple Silicon Mac" >&2
  exit 1
fi
cd "$(git rev-parse --show-toplevel)"
# Build exactly the tagged commit, with nothing uncommitted mixed in.
if [[ -n "$(git status --porcelain)" ]]; then
  echo "error: working tree has changes; commit or stash them first" >&2
  exit 1
fi
if [[ "$(git rev-parse HEAD)" != "$(git rev-parse "$tag^{commit}")" ]]; then
  echo "error: HEAD is not $tag; run: git switch --detach $tag" >&2
  exit 1
fi
gh release view "$tag" -R "$REPO" >/dev/null

cargo clippy --locked --all-targets --target "$TARGET" -- -D warnings
cargo test --locked --target "$TARGET"
cargo build --release --locked --target "$TARGET"

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
name="rcred-$tag-$TARGET"
mkdir "$out/$name"
cp "target/$TARGET/release/rcred" README.md "$out/$name/"
# Same layout and checksum format as the release workflow's Linux archives.
(cd "$out" && tar czf "$name.tar.gz" "$name" && shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256")
"$out/$name/rcred" --version
gh release upload "$tag" -R "$REPO" "$out/$name.tar.gz" "$out/$name.tar.gz.sha256"
echo "uploaded $name.tar.gz; next: scripts/update-tap.sh $tag"
