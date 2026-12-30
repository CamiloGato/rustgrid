#!/usr/bin/env bash
# Print, as Markdown, what the original project has that this branch does not. Prints nothing when
# there is nothing to bring. `.github/workflows/upstream.yml` puts it in an issue.
#
#   tools/release/upstream-news.sh <upstream commit or branch>
set -euo pipefail

upstream=$1
total=$(git rev-list --no-merges --count "HEAD..$upstream")
[ "$(git rev-list --count "HEAD..$upstream")" != 0 ] || exit 0

version_of() {
  git show "$1:Cargo.toml" | sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p'
}

echo "The original project has $total new commits (version $(version_of "$upstream"); here: $(version_of HEAD))."
echo
if conflicts=$(git merge-tree --write-tree --name-only --no-messages HEAD "$upstream"); then
  echo "They merge into \`develop\` without conflicts."
else
  echo "Merging them into \`develop\` needs these files to be resolved by hand:"
  echo
  # The first line is the merged tree.
  sed 1d <<<"$conflicts" | sed 's/^/    /'
fi
echo
# Indented, so GitHub neither links `#123` to this repository nor notifies anybody.
git log --no-merges -n 100 --format='    %h %s' "HEAD..$upstream"
[ "$total" -le 100 ] || printf '\nOnly the newest 100 are listed.\n'
cat <<'EOF'

To bring them:

    git fetch --no-tags https://github.com/yisier/rustgrid.git main
    git checkout develop
    git merge --no-ff FETCH_HEAD
EOF
