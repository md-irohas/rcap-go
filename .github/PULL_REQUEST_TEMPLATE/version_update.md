---
# GitHub does not apply these fields automatically. Enter them manually.
name: Package release
about: Use this template for package releases.
title: 'Release vX.Y.Z'
labels: ['build']
assignees: 'md-irohas'
---

**Version**

vX.Y.Z


**Changes**

- #issue-number
- Other changes


**Checklist**

- [ ] Review the GitHub Actions results.
    - [ ] Did linting pass? (`make lint`)
    - [ ] Did the tests pass? (`make test`)
    - [ ] Is the target branch correct and free of merge conflicts?
- [ ] Update the release version.
    - [ ] Run `make tidy` for `go.mod` and `go.sum` if dependencies changed.
    - [ ] Record the changes in CHANGELOG.md.

For a release, merge the pull request with a merge commit (do not squash or rebase).

After merging, create and push the tag from the target branch.

```sh
$ git switch main
$ git pull --ff-only
$ git tag vX.Y.Z
$ git push origin vX.Y.Z
```


<!--
**Notes**

- Use the Git tag `vX.Y.Z` as the single source for the SemVer version `X.Y.Z`. Keep the version out of the source code.
- The release workflow accepts tags matching `v*`.

**Workflow after release**

Pushing the tag triggers the GitHub Release workflow (release.yml).

1. GoReleaser obtains the version from the tag and builds the binaries for Linux amd64 and arm64.
1. GoReleaser uploads the archives to GitHub Releases.
-->
