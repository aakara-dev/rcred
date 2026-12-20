#!/usr/bin/env bash
# Write Formula/rcred.rb for a published release and commit it to
# aakara-dev/homebrew-tap with your own `gh` login (no CI token needed).
#
#   scripts/update-tap.sh v0.1.0            # commit the formula
#   DRY_RUN=1 scripts/update-tap.sh v0.1.0  # print it instead
set -euo pipefail

REPO="aakara-dev/rcred"
TAP="aakara-dev/homebrew-tap"
FORMULA_PATH="Formula/rcred.rb"

tag="${1:-}"
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "usage: $0 vX.Y.Z" >&2
  exit 2
fi
version="${tag#v}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
gh release download "$tag" -R "$REPO" -p '*.sha256' -D "$tmp"

sha() {
  local f="$tmp/rcred-$tag-$1.tar.gz.sha256"
  [[ -s "$f" ]] || { echo "error: missing $(basename "$f") in release $tag" >&2; exit 1; }
  awk '{print $1}' "$f"
}
url() { echo "https://github.com/$REPO/releases/download/$tag/rcred-$tag-$1.tar.gz"; }

formula="$(cat <<RUBY
class Rcred < Formula
  desc "Keyboard-driven local credential manager (TUI and CLI)"
  homepage "https://github.com/$REPO"
  version "$version"
  license "MIT"

  # Apple Silicon only; no Intel Mac build is released.
  on_macos do
    depends_on arch: :arm64
    on_arm do
      url "$(url aarch64-apple-darwin)"
      sha256 "$(sha aarch64-apple-darwin)"
    end
  end

  on_linux do
    on_arm do
      url "$(url aarch64-unknown-linux-musl)"
      sha256 "$(sha aarch64-unknown-linux-musl)"
    end
    on_intel do
      url "$(url x86_64-unknown-linux-musl)"
      sha256 "$(sha x86_64-unknown-linux-musl)"
    end
  end

  def install
    bin.install "rcred"
    generate_completions_from_executable(bin/"rcred", "completions")
  end

  def caveats
    <<~EOS
      Create your vault, then open the TUI:
        rcred init
        rcred
    EOS
  end

  test do
    assert_match "rcred #{version}", shell_output("#{bin}/rcred --version")
    ENV["HOME"] = testpath
    assert_match "rcred init", shell_output("#{bin}/rcred list 2>&1", 1)
  end
end
RUBY
)"

if [[ "${DRY_RUN:-}" == 1 ]]; then
  printf '%s\n' "$formula"
  exit 0
fi

# The contents API needs the current blob sha to update an existing file.
current="$(gh api "repos/$TAP/contents/$FORMULA_PATH" --jq .sha 2>/dev/null || true)"
args=(-X PUT "repos/$TAP/contents/$FORMULA_PATH"
  -f message="rcred $version"
  -f content="$(printf '%s\n' "$formula" | base64 | tr -d '\n')")
[[ -n "$current" ]] && args+=(-f sha="$current")
gh api "${args[@]}" --jq '.commit.html_url'
echo "done: brew update && brew install aakara-dev/tap/rcred"
