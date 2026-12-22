# rcap-go (for Developers)

This README is for rcap-go developers.


## Development tools and tasks

- Use `go mod` for package management, `golangci-lint` (v2) for formatting and linting, `go vet` for static analysis, and `go test` for testing.
- Follow the Go Doc Comments conventions. Start comments on exported symbols with the symbol name.
- Use `make` to run tasks.

Use the same [Makefile](Makefile) locally and in the DevContainer.

Building and testing require Go 1.26 or later, cgo, a C compiler and the libpcap development headers (`libpcap-dev` on Debian and Ubuntu).
To use the DevContainer, copy the example configuration and run "Dev Containers: Rebuild and Reopen in Container" in VS Code.

```sh
$ cp -vi .devcontainer/devcontainer.example.json .devcontainer/devcontainer.json
```

Run the following tasks to check formatting, lint, run static analysis, and test.

```sh
$ make format
$ make lint
$ make vet
$ make test
```

Run the following tasks to apply formatting and automatic lint fixes.

```sh
$ make format-fix
$ make lint-fix
```

After adding or removing dependencies, use the following tasks to organize `go.mod` and `go.sum`.

```sh
# Update packages
$ go get -u ./...
# Update module files
$ make tidy
```

