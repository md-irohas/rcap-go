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

[gopacket](https://github.com/google/gopacket) requires libpcap and cgo, so `libpcap-dev` and a C compiler are required to build and test the project.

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

