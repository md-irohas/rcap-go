//go:build e2e

// End-to-end tests which run the built rcap binary against the loopback interface.
//
// The binary is built and given CAP_NET_RAW outside of this test (see
// README-dev.md), and its path is passed by the RCAP_E2E_BIN environment
// variable.

package main_test

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

const (
	timeout      = 10 * time.Second
	pollInterval = 10 * time.Millisecond

	// timeFormat is the Go layout of the timestamp in fileFmt.
	timeFormat = "20060102150405"
	// fileFmt has no extension, which is the output format of each test.
	fileFmt = "e2e-%Y%m%d%H%M%S."
)

type process struct {
	cmd    *exec.Cmd
	ready  chan struct{} // closed when the capture handle is open
	done   chan struct{} // closed when the process has exited
	err    error         // result of the process, valid after done is closed
	closed bool          // whether the writer was closed, valid after done is closed
}

// startRcap starts rcap on the loopback interface and waits until it starts
// capturing packets.
func startRcap(t *testing.T, dir string, format string, bpfRules string) *process {
	t.Helper()

	bin := os.Getenv("RCAP_E2E_BIN")
	if bin == "" {
		t.Fatal("RCAP_E2E_BIN is not set. Run 'make test-e2e'.")
	}

	// Rotation is disabled not to split packets into multiple files.
	cmd := exec.Command(bin, "-i", "lo", "-p=false", "-T", "0", "-f", bpfRules,
		"-F", format, "-w", filepath.Join(dir, fileFmt+format))
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	p := &process{cmd: cmd, ready: make(chan struct{}), done: make(chan struct{})}

	go func() {
		defer close(p.done)

		isReady := false
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			line := scanner.Text()
			t.Log(line)

			if !isReady && strings.Contains(line, "open interface:") {
				isReady = true
				close(p.ready)
			}
			if strings.Contains(line, "close writer.") {
				p.closed = true
			}
		}
		// Wait must be called after all reads from the pipe have completed.
		p.err = cmd.Wait()
	}()

	t.Cleanup(func() {
		// Kill fails if the process has already exited, which is expected.
		_ = cmd.Process.Kill()
		<-p.done
	})

	select {
	case <-p.ready:
	case <-p.done:
		t.Fatalf("rcap exited before capturing: %v", p.err)
	case <-time.After(timeout):
		t.Fatal("timed out waiting for rcap to start capturing")
	}

	return p
}

// stop sends SIGINT to rcap and checks that it exits cleanly.
func (p *process) stop(t *testing.T) {
	t.Helper()

	if err := p.cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatalf("failed to send SIGINT: %v", err)
	}

	select {
	case <-p.done:
	case <-time.After(timeout):
		t.Fatal("rcap did not exit on SIGINT")
	}

	// The exit status is also non-zero when the race detector finds a race.
	if p.err != nil {
		t.Errorf("rcap did not exit cleanly: %v", p.err)
	}
	if !p.closed {
		t.Error("rcap did not close the output file")
	}
}

// listenUDP opens a UDP socket on the loopback address. Packets are sent to
// open sockets not to get ICMP errors back.
func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	return conn
}

// packetReader is implemented by the readers of both pcap and pcapng.
type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType() layers.LinkType
}

func newPacketReader(file *os.File) (packetReader, error) {
	if filepath.Ext(file.Name()) == ".pcapng" {
		return pcapgo.NewNgReader(file, pcapgo.DefaultNgReaderOptions)
	}
	return pcapgo.NewReader(file)
}

// readPcap returns the link type and UDP payloads of the packets in the file.
func readPcap(filename string) (layers.LinkType, []string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = file.Close() }()

	reader, err := newPacketReader(file)
	if err != nil {
		return 0, nil, err
	}

	payloads := []string{}
	for {
		data, _, err := reader.ReadPacketData()
		if errors.Is(err, io.EOF) {
			return reader.LinkType(), payloads, nil
		}
		if err != nil {
			return 0, nil, err
		}

		packet := gopacket.NewPacket(data, reader.LinkType(), gopacket.Default)
		udp, ok := packet.Layer(layers.LayerTypeUDP).(*layers.UDP)
		if !ok {
			return 0, nil, fmt.Errorf("not a UDP packet: %v", packet)
		}
		payloads = append(payloads, string(udp.Payload))
	}
}

// outputFile returns the only file in the output directory.
func outputFile(t *testing.T, dir string) string {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("expected one output file, but got %v", files)
	}

	return files[0]
}

// waitForPackets waits until the output file has at least n packets. Packets
// which rcap has not read yet are lost on SIGINT, so this must be called
// before stopping it.
func waitForPackets(t *testing.T, dir string, n int) {
	t.Helper()

	var payloads []string
	var err error

	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(pollInterval) {
		files, _ := filepath.Glob(filepath.Join(dir, "*"))
		if len(files) == 0 {
			continue
		}
		// An error is retried because the file may be being written.
		_, payloads, err = readPcap(files[0])
		if err == nil && len(payloads) >= n {
			return
		}
	}

	t.Fatalf("timed out waiting for %v packets: got %v (last error: %v)", n, payloads, err)
}

func checkOutput(t *testing.T, filename string, want []string) {
	t.Helper()

	linkType, payloads, err := readPcap(filename)
	if err != nil {
		t.Fatalf("failed to read %v: %v", filename, err)
	}
	if linkType != layers.LinkTypeEthernet {
		t.Errorf("link type: got %v, want %v", linkType, layers.LinkTypeEthernet)
	}
	if diff := cmp.Diff(want, payloads); diff != "" {
		t.Errorf("payloads mismatch (-want +got):\n%v", diff)
	}
}

// checkFileName checks that the file is named after a time between from and to
// in UTC, which is the default timezone.
func checkFileName(t *testing.T, filename string, from, to time.Time) {
	t.Helper()

	name := filepath.Base(filename)
	stamp := strings.TrimSuffix(strings.TrimPrefix(name, "e2e-"), filepath.Ext(name))

	ts, err := time.Parse(timeFormat, stamp)
	if err != nil {
		t.Fatalf("unexpected file name %v: %v", name, err)
	}
	if ts.Before(from.Truncate(time.Second)) || ts.After(to) {
		t.Errorf("unexpected time in file name %v: not between %v and %v", name, from.UTC(), to.UTC())
	}
}

// runFormats runs the test with each output format.
func runFormats(t *testing.T, test func(t *testing.T, format string)) {
	for _, format := range []string{"pcap", "pcapng"} {
		t.Run(format, func(t *testing.T) { test(t, format) })
	}
}

func TestCapture(t *testing.T) {
	runFormats(t, testCapture)
}

func testCapture(t *testing.T, format string) {
	const numPackets = 10

	dir := t.TempDir()
	match, other, sender := listenUDP(t), listenUDP(t), listenUDP(t)
	port := match.LocalAddr().(*net.UDPAddr).Port

	start := time.Now()
	p := startRcap(t, dir, format, fmt.Sprintf("udp and dst port %d", port))

	// Unmatched packets are sent first in each iteration so that all of them
	// have been processed when the last matched packet is written.
	want := []string{}
	for i := range numPackets {
		if _, err := sender.WriteTo(fmt.Appendf(nil, "other-%d", i), other.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		payload := fmt.Sprintf("match-%d", i)
		if _, err := sender.WriteTo([]byte(payload), match.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		want = append(want, payload)
	}

	waitForPackets(t, dir, numPackets)
	p.stop(t)

	filename := outputFile(t, dir)
	checkFileName(t, filename, start, time.Now())
	checkOutput(t, filename, want)
}

// TestStopWithoutPackets checks that SIGINT stops rcap while it is waiting for
// packets.
func TestStopWithoutPackets(t *testing.T) {
	runFormats(t, testStopWithoutPackets)
}

func testStopWithoutPackets(t *testing.T, format string) {
	dir := t.TempDir()
	port := listenUDP(t).LocalAddr().(*net.UDPAddr).Port

	p := startRcap(t, dir, format, fmt.Sprintf("udp and dst port %d", port))
	p.stop(t)

	checkOutput(t, outputFile(t, dir), []string{})
}
