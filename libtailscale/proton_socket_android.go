// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package libtailscale

import (
	"errors"
	"fmt"
	"log"

	"github.com/tailscale/wireguard-go/conn"
)

func protectProtonBind(bind conn.Bind) error {
	pk, ok := bind.(conn.PeekLookAtSocketFd)
	if !ok {
		return errors.New("WireGuard bind cannot expose its sockets")
	}
	opened := 0
	for _, peek := range []func() (int, error){pk.PeekLookAtSocketFd4, pk.PeekLookAtSocketFd6} {
		fd, err := protonSocketFD(peek)
		if err != nil {
			return err
		}
		if fd < 0 {
			continue
		}
		opened++
		if !protectSocket(fd) {
			return fmt.Errorf("VpnService rejected socket protection for fd %d", fd)
		}
		// Receivers have not started yet, so no merged read can occur after this.
		if err := disableUDPGRO(fd); err != nil {
			log.Printf("proton: could not disable UDP GRO on fd %d: %v", fd, err)
		}
		log.Printf("proton: protected socket fd %d before WireGuard activation", fd)
	}
	if opened == 0 {
		return errors.New("WireGuard opened no protectable socket")
	}
	return nil
}

// The pinned StdNetBind dereferences a nil UDPConn for an unopened address
// family. That family is absent; a real SyscallConn error remains fatal.
func protonSocketFD(peek func() (int, error)) (fd int, err error) {
	fd = -1
	defer func() {
		if recover() != nil {
			fd = -1
		}
	}()
	return peek()
}

// protectSocket asks the active VpnService to exclude fd from the TUN.
func protectSocket(fd int) bool {
	if vpnService == nil || vpnService.service == nil {
		log.Printf("proton: no active VpnService to protect fd %d", fd)
		return false
	}
	if !vpnService.service.Protect(int32(fd)) {
		log.Printf("proton: VpnService.protect(%d) returned false", fd)
		return false
	}
	return true
}
