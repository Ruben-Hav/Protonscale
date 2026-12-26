// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package libtailscale

import (
	"errors"
	"syscall"
)

// udpGROSockopt is UDP_GRO from linux/udp.h.
const udpGROSockopt = 104

// disableUDPGRO stops the kernel merging a burst of datagrams into one read.
//
// The pinned wireguard-go enables UDP_GRO on Android sockets, but its Android
// getGSOSize stub always returns 0. A merged read is therefore never split: it
// is decrypted as one oversized WireGuard message, fails authentication, and
// every packet in the burst is silently lost. Downloads collapse to a few KB/s
// while spaced traffic such as ping and uploads remain healthy.
func disableUDPGRO(fd int) error {
	err := syscall.SetsockoptInt(fd, syscall.IPPROTO_UDP, udpGROSockopt, 0)
	if errors.Is(err, syscall.ENOPROTOOPT) {
		return nil // This kernel cannot merge datagrams.
	}
	return err
}
