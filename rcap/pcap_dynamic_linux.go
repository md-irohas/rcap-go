//go:build linux && (amd64 || arm64)

package rcap

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	pcapErrBufSize     = 256
	pcapNetmaskUnknown = 0xffffffff
)

// Library names used on Linux. RHEL-family distributions ship libpcap.so.1, while Debian and
// Ubuntu ship libpcap.so.0.8; libpcap.so is present with the development package.
var pcapLibraryNames = []string{"libpcap.so.1", "libpcap.so.0.8", "libpcap.so"}

// pcapIf matches struct pcap_if on 64-bit Linux.
type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   unsafe.Pointer
	Flags       uint32
	_           uint32
}

// pcapPkthdr matches struct pcap_pkthdr on 64-bit Linux (timeval has two 64-bit fields).
type pcapPkthdr struct {
	TsSec  int64
	TsUsec int64
	Caplen uint32
	Len    uint32
}

// bpfProgram matches struct bpf_program on 64-bit Linux.
type bpfProgram struct {
	Len   uint32
	_     uint32
	Insns unsafe.Pointer
}

type pcapLibrary struct {
	name   string
	handle uintptr

	openLive    func(device string, snaplen int32, promisc int32, toMs int32, errbuf *byte) uintptr
	openOffline func(fname string, errbuf *byte) uintptr
	openDead    func(linkType int32, snaplen int32) uintptr
	compile     func(p uintptr, fp unsafe.Pointer, expr string, optimize int32, netmask uint32) int32
	setFilter   func(p uintptr, fp unsafe.Pointer) int32
	freeCode    func(fp unsafe.Pointer)
	nextEx      func(p uintptr, hdr **pcapPkthdr, data *unsafe.Pointer) int32
	datalink    func(p uintptr) int32
	geterr      func(p uintptr) *byte
	close       func(p uintptr)
	findAllDevs func(alldevs **pcapIf, errbuf *byte) int32
	freeAllDevs func(alldevs *pcapIf)
	lookupNet   func(device string, netp *uint32, maskp *uint32, errbuf *byte) int32
}

func bindPCAPFunc(handle uintptr, name string, fn any) error {
	addr, err := purego.Dlsym(handle, name)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", name, err)
	}
	if addr == 0 {
		return fmt.Errorf("resolve %s: symbol not found", name)
	}
	purego.RegisterFunc(fn, addr)
	return nil
}

func (lib *pcapLibrary) bind() error {
	symbols := []struct {
		name string
		fn   any
	}{
		{"pcap_open_live", &lib.openLive},
		{"pcap_open_offline", &lib.openOffline},
		{"pcap_open_dead", &lib.openDead},
		{"pcap_compile", &lib.compile},
		{"pcap_setfilter", &lib.setFilter},
		{"pcap_freecode", &lib.freeCode},
		{"pcap_next_ex", &lib.nextEx},
		{"pcap_datalink", &lib.datalink},
		{"pcap_geterr", &lib.geterr},
		{"pcap_close", &lib.close},
		{"pcap_findalldevs", &lib.findAllDevs},
		{"pcap_freealldevs", &lib.freeAllDevs},
		{"pcap_lookupnet", &lib.lookupNet},
	}
	for _, s := range symbols {
		if err := bindPCAPFunc(lib.handle, s.name, s.fn); err != nil {
			return err
		}
	}
	return nil
}

// loadPcapLibrary loads the first usable libpcap from names. A name may be a soname or a path.
func loadPcapLibrary(names []string) (*pcapLibrary, error) {
	var failures []string
	for _, name := range names {
		handle, err := purego.Dlopen(name, purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		lib := &pcapLibrary{name: name, handle: handle}
		if err := lib.bind(); err != nil {
			_ = purego.Dlclose(handle)
			failures = append(failures, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		return lib, nil
	}
	return nil, fmt.Errorf("load libpcap failed (%s); install libpcap (e.g. libpcap0.8 on Debian/Ubuntu or libpcap on RHEL)", strings.Join(failures, "; "))
}

var (
	pcapOnce    sync.Once
	pcapLoaded  *pcapLibrary
	pcapLoadErr error
)

func getPcapLibrary() (*pcapLibrary, error) {
	pcapOnce.Do(func() {
		pcapLoaded, pcapLoadErr = loadPcapLibrary(pcapLibraryNames)
	})
	return pcapLoaded, pcapLoadErr
}

func cString(p *byte) string {
	if p == nil {
		return ""
	}
	var b []byte
	for ptr := unsafe.Pointer(p); *(*byte)(ptr) != 0; ptr = unsafe.Add(ptr, 1) {
		b = append(b, *(*byte)(ptr))
	}
	return string(b)
}

func (lib *pcapLibrary) lastError(handle uintptr) string {
	if msg := cString(lib.geterr(handle)); msg != "" {
		return msg
	}
	return "unknown libpcap error"
}

func (lib *pcapLibrary) setBPFFilter(handle uintptr, expr string, netmask uint32) error {
	var prog bpfProgram
	if rc := lib.compile(handle, unsafe.Pointer(&prog), expr, 1, netmask); rc != 0 {
		return fmt.Errorf("compile BPF filter %q: %s", expr, lib.lastError(handle))
	}
	defer lib.freeCode(unsafe.Pointer(&prog))
	if rc := lib.setFilter(handle, unsafe.Pointer(&prog)); rc != 0 {
		return fmt.Errorf("set BPF filter %q: %s", expr, lib.lastError(handle))
	}
	return nil
}

type dynamicHandle struct {
	lib      *pcapLibrary
	ptr      uintptr
	linkType layers.LinkType
	netmask  uint32
}

func newDynamicHandle(lib *pcapLibrary, ptr uintptr, netmask uint32) *dynamicHandle {
	return &dynamicHandle{
		lib:      lib,
		ptr:      ptr,
		linkType: layers.LinkType(lib.datalink(ptr)),
		netmask:  netmask,
	}
}

func openLive(device string, snaplen int32, promisc bool, timeout time.Duration) (pcapHandle, error) {
	lib, err := getPcapLibrary()
	if err != nil {
		return nil, err
	}

	var promiscInt int32
	if promisc {
		promiscInt = 1
	}
	toMs := int32(timeout / time.Millisecond)
	if timeout < 0 {
		toMs = -1
	}

	var errbuf [pcapErrBufSize]byte
	ptr := lib.openLive(device, snaplen, promiscInt, toMs, &errbuf[0])
	if ptr == 0 {
		return nil, errors.New(cString(&errbuf[0]))
	}

	var net, mask uint32
	if lib.lookupNet(device, &net, &mask, &errbuf[0]) != 0 {
		mask = pcapNetmaskUnknown
	}
	return newDynamicHandle(lib, ptr, mask), nil
}

func openOffline(fname string) (pcapHandle, error) {
	lib, err := getPcapLibrary()
	if err != nil {
		return nil, err
	}

	var errbuf [pcapErrBufSize]byte
	ptr := lib.openOffline(fname, &errbuf[0])
	if ptr == 0 {
		return nil, errors.New(cString(&errbuf[0]))
	}
	return newDynamicHandle(lib, ptr, pcapNetmaskUnknown), nil
}

// compileBPFFilter compiles expr for linkType without opening a live device. It is used when the
// caller cannot open the device (for example, in an unprivileged validation test).
func compileBPFFilter(linkType layers.LinkType, captureLength int, expr string) error {
	lib, err := getPcapLibrary()
	if err != nil {
		return err
	}

	ptr := lib.openDead(int32(linkType), int32(captureLength))
	if ptr == 0 {
		return errors.New("open dead capture")
	}
	defer lib.close(ptr)

	var prog bpfProgram
	if rc := lib.compile(ptr, unsafe.Pointer(&prog), expr, 1, pcapNetmaskUnknown); rc != 0 {
		return fmt.Errorf("compile BPF filter %q: %s", expr, lib.lastError(ptr))
	}
	lib.freeCode(unsafe.Pointer(&prog))
	return nil
}

func findDeviceNames() ([]string, error) {
	lib, err := getPcapLibrary()
	if err != nil {
		return nil, err
	}

	var head *pcapIf
	var errbuf [pcapErrBufSize]byte
	if rc := lib.findAllDevs(&head, &errbuf[0]); rc != 0 {
		return nil, errors.New(cString(&errbuf[0]))
	}
	if head != nil {
		defer lib.freeAllDevs(head)
	}

	var names []string
	for dev := head; dev != nil; dev = dev.Next {
		if dev.Name != nil {
			names = append(names, cString(dev.Name))
		}
	}
	return names, nil
}

func (h *dynamicHandle) SetBPFFilter(expr string) error {
	return h.lib.setBPFFilter(h.ptr, expr, h.netmask)
}

func (h *dynamicHandle) LinkType() layers.LinkType {
	return h.linkType
}

func (h *dynamicHandle) ReadPacket() ([]byte, gopacket.CaptureInfo, error) {
	var hdr *pcapPkthdr
	var data unsafe.Pointer
	rc := h.lib.nextEx(h.ptr, &hdr, &data)
	switch {
	case rc > 0:
		if hdr == nil {
			return nil, gopacket.CaptureInfo{}, errors.New("libpcap returned a packet without a header")
		}
		info := gopacket.CaptureInfo{
			Timestamp:     time.Unix(hdr.TsSec, hdr.TsUsec*1000),
			CaptureLength: int(hdr.Caplen),
			Length:        int(hdr.Len),
		}
		var pkt []byte
		if hdr.Caplen > 0 && data != nil {
			pkt = unsafe.Slice((*byte)(data), int(hdr.Caplen))
		}
		return pkt, info, nil
	case rc == 0:
		return nil, gopacket.CaptureInfo{}, ErrReadTimeout
	case rc == -2:
		return nil, gopacket.CaptureInfo{}, io.EOF
	default:
		return nil, gopacket.CaptureInfo{}, fmt.Errorf("read packet: %s", h.lib.lastError(h.ptr))
	}
}

func (h *dynamicHandle) Close() error {
	if h.ptr != 0 {
		h.lib.close(h.ptr)
		h.ptr = 0
	}
	return nil
}
