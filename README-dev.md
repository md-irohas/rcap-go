# Development Guide

See [README.md](README.md) for usage.


## Dev tools

- Language: Go 1.26 or later
- Development environment: local or DevContainer (VS Code)
- Package management: Go Modules (`go mod`)
- Formatter: gofmt / goimports (run via `golangci-lint fmt`)
- Linter: [golangci-lint](https://golangci-lint.run/) v2
- Static analysis: `go vet`
- Testing: `go test` (the standard `testing` package)
- CI/CD: GitHub Actions
- Release: [GoReleaser](https://goreleaser.com/)

[gopacket](https://github.com/gopacket/gopacket) requires libpcap and cgo, so `libpcap-dev` and a C compiler are required to build and test the project.

```sh
$ sudo apt install libpcap-dev
```


### Makefile

Common development tasks (build, test, lint, format, etc.) are defined in the [Makefile](Makefile).


### DevContainer

[.devcontainer/devcontainer.example.json](.devcontainer/devcontainer.example.json) is a minimal DevContainer configuration.
Copy it and run "Dev Containers: Rebuild and Reopen in Container" in VS Code.

```sh
$ cp -vi .devcontainer/devcontainer.example.json .devcontainer/devcontainer.json
```


## CI/CD

Workflows are defined in [.github/workflows/](.github/workflows/).

- [test.yml](.github/workflows/test.yml): runs lint (golangci-lint) and tests on pushes and pull requests.
- [release.yml](.github/workflows/release.yml): runs GoReleaser and creates a GitHub release when a tag matching `v*` is pushed.


## Branches and releases

- `develop`: the default branch for development. Small changes are committed directly.
- `main`: the released state. Do not commit directly.
- Work branches (e.g. `fix/<issue>-<summary>`): created from `develop` for larger changes, and merged back into `develop` with fast-forward, or with squash if the history is noisy.

To release:

1. Add an entry for the new version to [CHANGELOG.md](CHANGELOG.md) on `develop`.
2. Merge `develop` into `main` with fast-forward (`git merge --ff-only develop`).
3. Tag the release on `main` (e.g. `v0.2.2`) and push the tag. The [release.yml](.github/workflows/release.yml) workflow then creates the GitHub release.
