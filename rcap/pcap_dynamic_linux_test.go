//go:build linux && (amd64 || arm64)

package rcap

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestLoadPcapLibraryReportsFailedCandidates(t *testing.T) {
	const first = "libpcap-definitely-missing-first.so"
	const second = "libpcap-definitely-missing-second.so"

	lib, err := loadPcapLibrary([]string{first, second})
	if err == nil || lib != nil {
		t.Fatalf("loadPcapLibrary() = (%v, %v), want (nil, error)", lib, err)
	}
	for _, name := range []string{first, second} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not name failed candidate %q", err, name)
		}
	}
}

func TestLoadPcapLibraryFallsBackToAvailableSoname(t *testing.T) {
	names := append([]string{"libpcap-definitely-missing.so"}, pcapLibraryNames...)
	lib, err := loadPcapLibrary(names)
	if err != nil {
		t.Fatalf("loadPcapLibrary() failed: %v", err)
	}

	h := newDynamicHandle(lib, lib.openOfflinePtr(t, "testdata/sample.pcap"), pcapNetmaskUnknown)
	defer func() { _ = h.Close() }()
	data, info, err := h.ReadPacket()
	if err != nil {
		t.Fatalf("ReadPacket() failed: %v", err)
	}
	if len(data) == 0 || info.CaptureLength != len(data) {
		t.Fatalf("ReadPacket() = (%d bytes, %+v), want a captured packet", len(data), info)
	}
	if info.Timestamp.Unix() != 1688205150 {
		t.Errorf("timestamp = %v, want Unix 1688205150", info.Timestamp)
	}

	if _, _, err := h.ReadPacket(); !errors.Is(err, io.EOF) {
		t.Errorf("second ReadPacket() error = %v, want io.EOF", err)
	}
}

func (lib *pcapLibrary) openOfflinePtr(t *testing.T, fname string) uintptr {
	t.Helper()
	var errbuf [pcapErrBufSize]byte
	ptr := lib.openOffline(fname, &errbuf[0])
	if ptr == 0 {
		t.Fatalf("pcap_open_offline(%q): %s", fname, cString(&errbuf[0]))
	}
	return ptr
}
