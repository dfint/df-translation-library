#!/usr/bin/env bash
set -euo pipefail

tag="$RELEASE_TAG"
tags=$(gh api --paginate "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/$tag" --jq '.[].ref')
releases=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" --jq '.[].tag_name')
if grep -Fxq "refs/tags/$tag" <<< "$tags" || grep -Fxq "$tag" <<< "$releases"; then
  echo "::error::Tag or release $tag already exists"
  exit 1
fi
