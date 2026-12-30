package rcap

import (
	"bytes"
	"io"
	"os"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// Output formats of capture files.
const (
	OutputFormatPcap   = "pcap"
	OutputFormatPcapng = "pcapng"
)

// fileMagics holds the first bytes of the files which rcap writes.
var fileMagics = map[string][]byte{
	OutputFormatPcap:   {0xd4, 0xc3, 0xb2, 0xa1}, // little endian, microsecond
	OutputFormatPcapng: {0x0a, 0x0d, 0x0d, 0x0a}, // section header block
}

// packetWriter writes packets into a capture file.
type packetWriter interface {
	WritePacket(ci gopacket.CaptureInfo, data []byte) error
}

// newPacketWriter returns a packetWriter of the output format. A pcap file has
// a header only at its beginning, while a new section is added to a pcapng file
// even if it is not new.
func newPacketWriter(file io.Writer, outputFormat string, snapLen uint32, linkType layers.LinkType, isNewFile bool) (packetWriter, error) {
	if outputFormat == OutputFormatPcapng {
		return newPcapngWriter(file, snapLen, linkType)
	}

	writer := pcapgo.NewWriter(file)
	if isNewFile {
		if err := writer.WriteFileHeader(snapLen, linkType); err != nil {
			return nil, err
		}
	}

	return writer, nil
}

// pcapngWriter writes packets into a section of a pcapng file.
type pcapngWriter struct {
	writer *pcapgo.NgWriter
}

func newPcapngWriter(file io.Writer, snapLen uint32, linkType layers.LinkType) (*pcapngWriter, error) {
	// The default options of gopacket are not used because they record the
	// capture environment, which should not be disclosed when files are shared.
	intf := pcapgo.NgInterface{LinkType: linkType, SnapLength: snapLen}
	writer, err := pcapgo.NewNgWriterInterface(file, intf, pcapgo.NgWriterOptions{})
	if err != nil {
		return nil, err
	}

	// NgWriter is buffered. It is flushed every time so that the file is
	// up-to-date as with pcap.
	if err := writer.Flush(); err != nil {
		return nil, err
	}

	return &pcapngWriter{writer: writer}, nil
}

// WritePacket writes packet data to the file.
func (w *pcapngWriter) WritePacket(ci gopacket.CaptureInfo, data []byte) error {
	// libpcap sets the index of the network interface, but NgWriter expects the
	// index of an interface in the file, which has only one.
	ci.InterfaceIndex = 0

	if err := w.writer.WritePacket(ci, data); err != nil {
		return err
	}

	return w.writer.Flush()
}

// isEmptyFile returns true if the filename is a regular file without data.
func isEmptyFile(filename string) bool {
	info, err := os.Stat(filename)
	return err == nil && info.Mode().IsRegular() && info.Size() == 0
}

// canAppend returns true if packets can be appended to the existing file in the
// output format.
func canAppend(filename string, outputFormat string) bool {
	// Special files such as named pipes are not read because reading them
	// blocks or consumes data.
	info, err := os.Stat(filename)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return true
	}

	file, err := os.Open(filename)
	if err != nil {
		// Leave the error to the caller, which opens the file for writing.
		return true
	}
	defer func() { _ = file.Close() }()

	magic := fileMagics[outputFormat]
	head := make([]byte, len(magic))
	_, err = io.ReadFull(file, head)

	return err == nil && bytes.Equal(head, magic)
}
