# rcap-go (for Developers)

This README is for rcap-go developers.


## Development tools and tasks

- Use `go mod` for package management, `golangci-lint` (v2) for formatting and linting, `go vet` for static analysis, and `go test` for testing.
- Follow the Go Doc Comments conventions. Start comments on exported symbols with the symbol name.
- Use `make` to run tasks.

Use the same [Makefile](Makefile) locally and in the DevContainer.

Building and testing on Linux (amd64 and arm64) require Go 1.26 or later and the libpcap runtime library (`libpcap0.8` on Debian and Ubuntu, `libpcap` on RHEL-family distributions); cgo, a C compiler, and libpcap development headers are not required. Other platforms use the cgo backend and also require a C compiler and libpcap development headers.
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


### End-to-end tests

The tests in [e2e_test.go](e2e_test.go) run the built binary against the loopback interface and verify the output pcap files.
They are behind the `e2e` build tag, so `make test` does not run them.

```sh
$ make test-e2e
```

Live capture requires `CAP_NET_RAW`. The task uses `sudo` to grant it to `dist/rcap-e2e` only, and the tests run as a normal user.
The binary keeps the capability until it is rebuilt or removed by `make clean`.

On Linux systems which allow unprivileged user namespaces, the tests can also run without `sudo` in an isolated network namespace.

```sh
$ go mod download
$ go build -race -o dist/rcap-e2e .
$ unshare -rn sh -c 'ip link set lo up && RCAP_E2E_BIN=$PWD/dist/rcap-e2e go test -v -count=1 -tags e2e .'
```
