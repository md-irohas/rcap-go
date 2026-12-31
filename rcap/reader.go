package rcap

import (
	"log"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

type Reader struct {
	config     *Config
	handle     pcapHandle
	numPackets uint
}

func openAndSetUpReader(config *Config, _pcap string) (*Reader, error) {
	c := &config.Rcap

	var handle pcapHandle
	var err error

	if _pcap == "" {
		handle, err = openLive(c.Device, int32(c.SnapLen), c.Promisc, time.Duration(c.ToMs)*time.Millisecond)
	} else {
		handle, err = openOffline(_pcap)
	}
	if err != nil {
		return nil, err
	}

	if c.BpfRules != "" {
		if err := handle.SetBPFFilter(c.BpfRules); err != nil {
			_ = handle.Close()
			return nil, err
		}
	}

	log.Printf("open interface: %v (linktype: %v)", c.Device, handle.LinkType())
	log.Printf("set bpf rule: %v", c.BpfRules)

	reader := &Reader{
		config:     config,
		handle:     handle,
		numPackets: 0,
	}

	return reader, nil
}

// NewReader creates a new struct Reader. It opens a live capture and applies
// the configured BPF filter to the handle.
func NewReader(config *Config) (*Reader, error) {
	return openAndSetUpReader(config, "")
}

// LinkType returns the layers.LinkType of the interface.
func (r *Reader) LinkType() layers.LinkType {
	return r.handle.LinkType()
}

// NumPackets returns the number of packets read from the packet source.
func (r *Reader) NumPackets() uint {
	return r.numPackets
}

// ResetNumPackets resets NumPackets to 0.
func (r *Reader) ResetNumPackets() {
	r.numPackets = 0
}

// ReadPacket returns a packet data with the same format as
// ZeroCopyReadPacketData.
func (r *Reader) ReadPacket() ([]byte, gopacket.CaptureInfo, error) {
	data, capinfo, pkterr := r.handle.ReadPacket()

	if pkterr == nil {
		r.numPackets++
	}

	return data, capinfo, pkterr
}

// Close closes the handle.
func (r *Reader) Close() error {
	return r.handle.Close()
}
