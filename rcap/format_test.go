package rcap

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"github.com/gopacket/gopacket/pcapgo"
)

// writeFile writes a packet into the file by a new Writer, and returns the name
// of the file which the Writer opened.
func writeFile(t *testing.T, filename string, outputFormat string) string {
	t.Helper()

	c := makeConfig(t)
	c.Rcap.FileFmt = filename
	c.Rcap.Interval = 0
	c.Rcap.OutputFormat = outputFormat
	if err := c.CheckAndFormat(); err != nil {
		t.Fatal(err)
	}

	w, _ := NewWriter(c, layers.LinkTypeEthernet)
	if err := w.Update(0); err != nil {
		t.Fatal(err)
	}
	name := w.file.Name()

	data := []byte("data")
	capinfo := gopacket.CaptureInfo{
		Timestamp:     time.Unix(86400, 0),
		CaptureLength: len(data),
		Length:        len(data),
		// The index of a network interface, which libpcap sets.
		InterfaceIndex: 2,
	}
	if err := w.WritePacket(capinfo, data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	return name
}

// countPackets returns the number of packets which libpcap reads from the file.
func countPackets(t *testing.T, filename string) int {
	t.Helper()

	handle, err := pcap.OpenOffline(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()

	for n := 0; ; n++ {
		_, _, err := handle.ReadPacketData()
		if errors.Is(err, io.EOF) {
			return n
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestWriterAppend(t *testing.T) {
	for _, format := range []string{OutputFormatPcap, OutputFormatPcapng} {
		t.Run(format, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "traffic."+format)

			writeFile(t, filename, format)
			if got := writeFile(t, filename, format); got != filename {
				t.Errorf("'%v' is expected, but got '%v'.", filename, got)
			}

			if n := countPackets(t, filename); n != 2 {
				t.Errorf("2 packets are expected, but got %v.", n)
			}
		})
	}
}

func TestWriterAppendToDifferentFormat(t *testing.T) {
	cases := []struct{ existing, output string }{
		{OutputFormatPcap, OutputFormatPcapng},
		{OutputFormatPcapng, OutputFormatPcap},
	}

	for _, c := range cases {
		t.Run(c.existing+" to "+c.output, func(t *testing.T) {
			dir := t.TempDir()
			filename := filepath.Join(dir, "traffic.cap")
			alternative := filepath.Join(dir, "traffic-1.cap")

			writeFile(t, filename, c.existing)
			// The second write appends to the alternative file.
			for range 2 {
				if got := writeFile(t, filename, c.output); got != alternative {
					t.Errorf("'%v' is expected, but got '%v'.", alternative, got)
				}
			}

			if n := countPackets(t, filename); n != 1 {
				t.Errorf("1 packet is expected, but got %v.", n)
			}
			if n := countPackets(t, alternative); n != 2 {
				t.Errorf("2 packets are expected, but got %v.", n)
			}
		})
	}
}

func TestWriterAppendToEmptyFile(t *testing.T) {
	for _, format := range []string{OutputFormatPcap, OutputFormatPcapng} {
		t.Run(format, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "traffic."+format)
			if err := os.WriteFile(filename, nil, 0644); err != nil {
				t.Fatal(err)
			}

			if got := writeFile(t, filename, format); got != filename {
				t.Errorf("'%v' is expected, but got '%v'.", filename, got)
			}

			if n := countPackets(t, filename); n != 1 {
				t.Errorf("1 packet is expected, but got %v.", n)
			}
		})
	}
}

// Files may be shared, so they must not have information about the capture
// environment.
func TestPcapngWriterMetadata(t *testing.T) {
	filename := writeFile(t, filepath.Join(t.TempDir(), "traffic.pcapng"), OutputFormatPcapng)

	file, err := os.Open(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()

	reader, err := pcapgo.NewNgReader(file, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(pcapgo.NgSectionInfo{}, reader.SectionInfo()); diff != "" {
		t.Errorf("section info mismatch (-want +got):\n%v", diff)
	}

	intf, err := reader.Interface(0)
	if err != nil {
		t.Fatal(err)
	}
	want := pcapgo.NgInterface{
		LinkType:            layers.LinkTypeEthernet,
		SnapLength:          65535,
		TimestampResolution: 9,
	}
	// Statistics are not written, and the reader sets the values meaning so.
	intf.Statistics = pcapgo.NgInterfaceStatistics{}
	if diff := cmp.Diff(want, intf, cmpopts.IgnoreUnexported(pcapgo.NgInterface{})); diff != "" {
		t.Errorf("interface mismatch (-want +got):\n%v", diff)
	}
}

func TestCanAppendToNamedPipe(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(filename, 0644); err != nil {
		t.Fatal(err)
	}

	// It blocks if the pipe is opened.
	if !canAppend(filename, OutputFormatPcap) {
		t.Error("'true' is expected, but got 'false'.")
	}
}
