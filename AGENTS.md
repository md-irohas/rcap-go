# Working on rcap-go

rcap-go captures packets with libpcap and rotates pcap files. The CLI entry
point is in `main.go`. Capture, configuration and file handling live in `rcap/`.

## Development

- Work on `develop` or a branch based on it. Do not commit directly to `main`.
- Use Go 1.26 or later, cgo, a C compiler, libpcap development headers and
  golangci-lint v2. See [README-dev.md](README-dev.md) for setup.
- Use the same [Makefile](Makefile) locally and in the DevContainer.
  Run `make install-dev` to download modules and check for golangci-lint.
- Run `make format`, `make lint`, `make vet`, `make show-usage` and `make test`.
  Use `make format-fix` or `make lint-fix` to apply fixes and review the diff.
- Prefer fixtures in `rcap/testdata/` for tests that need packet data.
- Keep CLI and configuration changes in sync with [README.md](README.md)
  and [rcap.example.toml](rcap.example.toml).

## Releases

`make build` writes `dist/rcap`. Git tags supply the version. Follow the
[release procedure](README-dev.md#branches-and-releases) for releases.
