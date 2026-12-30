# CHANGELOG

## v0.3

### v0.3.0 / 2026-12-31

- feat: support pcapng as an output format (`-F pcapng` or `outputFormat = "pcapng"`)
  - Note: in append mode, rcap now appends only to a file in the output format. Otherwise, it writes to another file with a suffix.
- feat: add experimental Linux arm64 binaries to GitHub releases
- fix: write the file header when appending to an existing empty file
- fix: avoid a data race on the exit and reload flags
- docs: document the runtime requirements of released binaries and add contributor docs
- test: add an end-to-end test that captures packets on the loopback interface
- chore: add issue templates, dependabot and CI checks

## v0.2

### v0.2.3 / 2026-12-13

- chore: replace github.com/google/gopacket with github.com/gopacket/gopacket
- chore: replace github.com/pelletier/go-toml with github.com/pelletier/go-toml/v2
- chore: replace github.com/jehiah/go-strftime with github.com/lestrrat-go/strftime
- feat: reject unsupported strftime specifiers in fileFmt at startup (they were output as-is before)
  - Note: a config file that contains unsupported specifiers in fileFmt, which worked in v0.2.2, now fails to start.

### v0.2.2 / 2026-12-11

- fix: return an error when writing the PCAP file header fails
- fix: log errors on closing the reader and writer, and on closing the file at rotation
- chore: bump go directive to 1.26.0 and update dependencies
- chore: add golangci-lint configuration, Makefile and lint job to CI
- docs: add README-dev.md and polish README

### v0.2.1 / 2023-07-08

- fix: a bug that version is not set when building
- chore: print version number to log when it starts
- docs: update a template of unit file for systemd and add comment

### v0.2.0 / 2023-07-05

- refactor: refactor codes
- feat: add configuration checker
- feat: add configuration reloader
- feat: print configuration to log
- feat: add fileAppend option to append packet data to the existing file
- feat: add utcOffset option for better offset value


## v0.1

### v0.1.0 / 2019-02-16

- feat: dumping packets as PCAP file
- feat: file rotation
- feat: flexible filename format (timezone-aware)
- feat: random sampling
- feat: configuration file
- feat: logging
