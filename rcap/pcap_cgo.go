//go:build !linux || (!amd64 && !arm64)

package rcap

import (
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
)

type cgoHandle struct {
	handle *pcap.Handle
}

func (h *cgoHandle) SetBPFFilter(expr string) error {
	return h.handle.SetBPFFilter(expr)
}

func (h *cgoHandle) LinkType() layers.LinkType {
	return h.handle.LinkType()
}

func (h *cgoHandle) ReadPacket() ([]byte, gopacket.CaptureInfo, error) {
	data, info, err := h.handle.ZeroCopyReadPacketData()
	if err == pcap.NextErrorTimeoutExpired {
		err = ErrReadTimeout
	}
	return data, info, err
}

func (h *cgoHandle) Close() error {
	h.handle.Close()
	return nil
}

func openLive(device string, snaplen int32, promisc bool, timeout time.Duration) (pcapHandle, error) {
	handle, err := pcap.OpenLive(device, snaplen, promisc, timeout)
	if err != nil {
		return nil, err
	}
	return &cgoHandle{handle: handle}, nil
}

func openOffline(fname string) (pcapHandle, error) {
	handle, err := pcap.OpenOffline(fname)
	if err != nil {
		return nil, err
	}
	return &cgoHandle{handle: handle}, nil
}

func compileBPFFilter(linkType layers.LinkType, captureLength int, expr string) error {
	_, err := pcap.CompileBPFFilter(linkType, captureLength, expr)
	return err
}

func findDeviceNames() ([]string, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(devices))
	for _, device := range devices {
		names = append(names, device.Name)
	}
	return names, nil
}
