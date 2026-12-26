// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package libtailscale

import (
	"encoding/binary"
	"net"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const (
	groTestSegment  = 1200
	groTestSegments = 3
	udpSegmentLevel = 17  // SOL_UDP
	udpSegmentOpt   = 103 // UDP_SEGMENT
)

// groTestReads sends one burst through UDP_SEGMENT and returns each read's size.
func groTestReads(t *testing.T, configure func(fd int)) []int {
	t.Helper()
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()
	raw, err := rx.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Control(func(fd uintptr) { configure(int(fd)) }); err != nil {
		t.Fatal(err)
	}
	tx, err := net.DialUDP("udp4", nil, rx.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()

	oob := make([]byte, syscall.CmsgSpace(2))
	hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
	hdr.Level, hdr.Type = udpSegmentLevel, udpSegmentOpt
	hdr.SetLen(syscall.CmsgLen(2))
	binary.NativeEndian.PutUint16(oob[syscall.CmsgLen(0):], groTestSegment)
	if _, _, err := tx.WriteMsgUDP(make([]byte, groTestSegment*groTestSegments), oob, nil); err != nil {
		t.Skipf("kernel cannot send a UDP_SEGMENT burst: %v", err)
	}

	var sizes []int
	buf := make([]byte, 65535)
	for total := 0; total < groTestSegment*groTestSegments; {
		rx.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := rx.Read(buf)
		if err != nil {
			t.Fatalf("read after %v: %v", sizes, err)
		}
		sizes = append(sizes, n)
		total += n
	}
	return sizes
}

func TestDisableUDPGROKeepsDatagramsSeparate(t *testing.T) {
	// Without this control, the test would pass on a kernel that never merges.
	merged := groTestReads(t, func(fd int) {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_UDP, udpGROSockopt, 1); err != nil {
			t.Skipf("kernel has no UDP_GRO: %v", err)
		}
	})
	if len(merged) != 1 {
		t.Skipf("kernel did not merge the burst (reads %v)", merged)
	}

	separate := groTestReads(t, func(fd int) {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_UDP, udpGROSockopt, 1); err != nil {
			t.Fatal(err)
		}
		if err := disableUDPGRO(fd); err != nil {
			t.Fatal(err)
		}
	})
	if len(separate) != groTestSegments {
		t.Fatalf("reads = %v, want %d separate datagrams", separate, groTestSegments)
	}
	for _, n := range separate {
		if n != groTestSegment {
			t.Fatalf("reads = %v, want each %d bytes", separate, groTestSegment)
		}
	}
}
