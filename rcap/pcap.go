package rcap

import (
	"errors"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// ErrReadTimeout is returned when libpcap times out waiting for a packet.
var ErrReadTimeout = errors.New("pcap read timeout")

// blockForever asks libpcap to wait without a read timeout.
const blockForever time.Duration = -1 * time.Millisecond

// pcapHandle is the part of a libpcap handle used by rcap.
type pcapHandle interface {
	SetBPFFilter(expr string) error
	LinkType() layers.LinkType
	ReadPacket() ([]byte, gopacket.CaptureInfo, error)
	Close() error
}
