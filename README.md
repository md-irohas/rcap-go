# rcap-go

[![Release](https://github.com/md-irohas/rcap-go/actions/workflows/release.yml/badge.svg)](https://github.com/md-irohas/rcap-go/actions/workflows/release.yml)
[![Test](https://github.com/md-irohas/rcap-go/actions/workflows/test.yml/badge.svg)](https://github.com/md-irohas/rcap-go/actions/workflows/test.yml)

`rcap` is a simple packet capture utility written in Go.

I wanted a utility to capture traffic for honeypot monitoring.
Existing tools such as tcpdump and tshark did not meet my needs, so I wrote `rcap`.

`rcap` provides the following features:

* Dump packets to PCAP or PCAPNG files.
* Rotate PCAP files at a specified interval with an offset (even if no packets are captured).
* Flexible, timezone-aware filename format.
* Random packet sampling.
* Configuration file support.
* Logging.


## Installation

### Compiled Binaries

Compiled binaries for Linux (x86_64 and arm64) are available on the GitHub releases page.

See https://github.com/md-irohas/rcap-go/releases.

The Linux binaries load libpcap at runtime and do not link to a specific libpcap soname or require
libpcap development headers. They probe `libpcap.so.1` (RHEL-family distributions), `libpcap.so.0.8`
(Debian and Ubuntu), and `libpcap.so`, in that order. Install the libpcap runtime package
(`libpcap` on RHEL-family distributions, `libpcap0.8` on Debian and Ubuntu).


### Manual Compilation

#### Requirements

* Go 1.26 or later
* libpcap runtime library (for running rcap and its tests)

On Linux (amd64 and arm64), libpcap is loaded dynamically, so cgo, a C compiler, and libpcap
development headers are not required. Other platforms use the cgo backend and also require a C
compiler and libpcap development headers.


#### Compilation

```sh
$ git clone git@github.com:md-irohas/rcap-go.git
$ cd rcap-go/
$ make build
```


## Usage

```sh
$ ./rcap --help
Usage of ./rcap:
  -F string
        file format of output file (pcap or pcapng). (default "pcap")
  -L string
        [deprecated] log file.
  -S    use system time as a time source of rotation (default: use packet-captured time).
  -T int
        rotation interval [sec]. (default 60)
  -append
        append data to a file if it exists. (default true)
  -c string
        config file (other arguments will be ignored).
  -f string
        BPF rules.
  -i string
        device name (e.g. en0, eth0). (default "any")
  -offset int
        [deprecated] rotation interval offset [sec].
  -p    do NOT put into promiscuous mode. (default true)
  -s uint
        snapshot length. (default 65535)
  -sampling float
        sampling rate (0 <= p <= 1). (default 1)
  -t uint
        timeout of reading packets from interface [milli-sec]. (default 100)
  -utcoffset duration
        rotation interval offset from UTC [sec]. The negative value is also available.
  -v    show version and exit.
  -w string
        filename format of output file. (default "dump/%Y%m%d/traffic-%Y%m%d%H%M%S.pcap")
  -z string
        timezone used for output file. (default "UTC")
```


### Examples

Example-1: Capture HTTP traffic (80/tcp) on the interface `en0`, rotating files every day at 00:00 (UTC).

```sh
$ ./rcap -i en0 -w http-%Y%m%d.pcap -f "tcp and port 80" -T 86400
```

Example-2: Capture all traffic on the interface `en0`, rotating files every day at 09:00 (UTC), i.e., 00:00 (JST).
Filenames are also formatted in the "Asia/Tokyo" timezone.

```sh
$ ./rcap -i en0 -w traffic-%Y%m%d.pcap -T 86400 -utcoffset 9h -z Asia/Tokyo
```

Valid timezone names are listed here:
https://en.wikipedia.org/wiki/List_of_tz_database_time_zones

Example-3: Write PCAPNG files. Set the extension of the filename to `.pcapng`.
The files do not record the capture environment (e.g., interface name, BPF rules and OS).

```sh
$ ./rcap -i en0 -F pcapng -w traffic-%Y%m%d%H%M%S.pcapng
```

Example-4: Use a configuration file.

```sh
# Copy and edit a configuration file.
$ cp -vi rcap.example.toml rcap.toml
$ vim rcap.toml
... (edit) ...

$ ./rcap -c rcap.toml
```


### Configuration file

See [rcap.example.toml](rcap.example.toml).


### systemd

[rcap.example.service](rcap.example.service) is a template systemd unit file.
Edit it, then start and enable the service.

```sh
# Copy the unit file to the systemd directory.
$ cp -vi rcap.example.service /etc/systemd/system/rcap.service

# Edit the unit file.
$ vim /etc/systemd/system/rcap.service
...(edit)...

# Start the rcap service.
$ systemctl start rcap

# (Optional) Enable the rcap service at boot.
$ systemctl enable rcap
```


## Alternatives

- tcpdump
- tshark
- dumpcap


## License

MIT License ([LICENSE](LICENSE)).


## Contact

mkt (E-mail: md.irohas at gmail.com)


## Links

- Repository: https://github.com/md-irohas/rcap-go
- Issues: https://github.com/md-irohas/rcap-go/issues
