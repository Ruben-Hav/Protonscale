// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The ProtonVPN data-plane device. Unlike Tailscale's engine, ProtonVPN servers
// are plain WireGuard endpoints (no disco/DERP), so we run a second, fully
// independent wireguard-go device. It is driven by the persistent protonTUN
// (see proton_split.go) and sends its encrypted UDP via a protected socket so
// the VpnService's 0.0.0.0/0 route does not loop it back into the tunnel.
package libtailscale

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
)

// Open must protect every socket before WireGuard starts its receivers or
// sends a handshake/keepalive. This also covers sockets opened by BindUpdate.
type protonProtectedBind struct {
	conn.Bind
	protect func(conn.Bind) error
}

func (b *protonProtectedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	if err := b.protect(b.Bind); err != nil {
		b.Bind.Close()
		return nil, 0, fmt.Errorf("proton: protect WireGuard sockets: %w", err)
	}
	for i, fn := range fns {
		fns[i] = watchMergedDatagrams(fn)
	}
	return fns, actualPort, nil
}

// protonSocketFD returns -1 for an address family that WireGuard did not open.
// StdNetBind reports that as EINVAL (it used to dereference a nil socket). Any
// other error means a socket exists that could not be protected, so it is fatal.
func protonSocketFD(peek func() (int, error)) (int, error) {
	fd, err := peek()
	if errors.Is(err, syscall.EINVAL) {
		return -1, nil
	}
	return fd, err
}

// protonMaxDatagram is the largest UDP payload on a standard 1500-byte link.
// WireGuard cannot authenticate a larger read if the kernel merged a burst.
const protonMaxDatagram = 1472

var protonMergedDatagrams atomic.Int64

// watchMergedDatagrams reports reads that would fail decryption silently, as
// WireGuard's own logging of them is disabled at this log level.
func watchMergedDatagrams(recv conn.ReceiveFunc) conn.ReceiveFunc {
	return func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		n, err := recv(slab, packets)
		for _, p := range packets[:n] {
			if p.Size > protonMaxDatagram {
				if c := protonMergedDatagrams.Add(1); c == 1 || c%1000 == 0 {
					log.Printf("proton: oversized WireGuard read: count=%d last=%d bytes", c, p.Size)
				}
			}
		}
		return n, err
	}
}

// protonConfig holds the resolved parameters needed to bring up the tunnel.
// The Kotlin control plane produces these after login + cert + server pick.
type protonConfig struct {
	privateKeyHex string // X25519 interface private key (hex)
	serverPubHex  string // server X25519 public key (hex)
	endpoint      string // "ip:port", e.g. 1.2.3.4:51820
	keepalive     int    // persistent keepalive seconds (0 -> 25)
}

// protonDevice owns the ProtonVPN wireguard-go device and its TUN. The TUN
// survives Android VpnService reconfigures, but never a WireGuard device close.
type protonDevice struct {
	mu   sync.Mutex
	tun  *protonTUN
	dev  *device.Device
	peer device.NoisePublicKey // the Proton server
}

func newProtonDevice(mtu int, cfg protonConfig) (*protonDevice, error) {
	// Device.Close also closes its TUN. Reusing that TUN for another device
	// makes its reader immediately return os.ErrClosed and close the new device.
	ptun := newProtonTUN(mtu)
	// protectProtonBind can only reach the first socket of each address family,
	// so never let WireGuard open more than one.
	bind := &protonProtectedBind{Bind: conn.NewStdNetBind(conn.WithSockets(1)), protect: protectProtonBind}
	logger := device.NewLogger(device.LogLevelError, "proton-wg: ")
	dev := device.NewDevice(ptun, bind, logger)
	// NOTE: upstream wireguard-go's DisableSomeRoamingForBrokenMobileSemantics()
	// does not exist in the tailscale fork; the fork already handles mobile
	// roaming. We rely on persistent_keepalive + Rebind() on network changes.

	p := &protonDevice{tun: ptun, dev: dev}
	if err := p.peer.FromHex(cfg.serverPubHex); err != nil {
		dev.Close()
		return nil, fmt.Errorf("proton: server key: %w", err)
	}
	if err := p.configure(cfg); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("proton: device up: %w", err)
	}
	return p, nil
}

func (p *protonDevice) configure(cfg protonConfig) error {
	keepalive := cfg.keepalive
	if keepalive <= 0 {
		keepalive = 25
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", cfg.privateKeyHex)
	fmt.Fprintf(&b, "public_key=%s\n", cfg.serverPubHex)
	fmt.Fprintf(&b, "endpoint=%s\n", cfg.endpoint)
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", keepalive)
	fmt.Fprintf(&b, "allowed_ip=0.0.0.0/0\n")
	fmt.Fprintf(&b, "allowed_ip=::/0\n")
	if err := p.dev.IpcSet(b.String()); err != nil {
		return fmt.Errorf("proton: IpcSet: %w", err)
	}
	return nil
}

// Rebind reopens the UDP socket after a network change and re-protects it.
func (p *protonDevice) Rebind() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dev == nil {
		return
	}
	if err := p.dev.BindUpdate(); err != nil {
		log.Printf("proton: BindUpdate: %v", err)
		return
	}
}

// Refresh reopens the UDP socket and negotiates a new session right away. After
// sleep, WireGuard would otherwise keep using a session that the server already
// dropped, and only notice about 15 seconds after the first unanswered packet.
func (p *protonDevice) Refresh() {
	p.Rebind()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dev == nil {
		return
	}
	peer, ok := p.dev.LookupActivePeer(p.peer)
	if !ok {
		return
	}
	peer.ExpireCurrentKeypairs()
	if err := peer.SendHandshakeInitiation(false); err != nil {
		log.Printf("proton: renegotiate: %v", err) // WireGuard retries by itself.
	}
}

// lastHandshake returns the wall-clock time of the last completed handshake, or
// the zero time if there was none.
func (p *protonDevice) lastHandshake() time.Time {
	t, _ := p.readHandshake()
	return t
}

func (p *protonDevice) readHandshake() (time.Time, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dev == nil {
		return time.Time{}, os.ErrClosed
	}
	state, err := p.dev.IpcGet()
	if err != nil {
		return time.Time{}, fmt.Errorf("proton: read handshake status: %w", err)
	}
	// The IPC response contains private keys; only inspect the timestamp and
	// never include the response in logs or errors.
	var sec, nsec int64
	for line := range strings.SplitSeq(state, "\n") {
		if value, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			sec, _ = strconv.ParseInt(value, 10, 64)
		} else if value, ok := strings.CutPrefix(line, "last_handshake_time_nsec="); ok {
			nsec, _ = strconv.ParseInt(value, 10, 64)
		}
	}
	if sec <= 0 {
		return time.Time{}, nil
	}
	return time.Unix(sec, nsec), nil
}

func (p *protonDevice) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dev != nil {
		p.dev.Close()
		p.dev = nil
	}
}

// waitForHandshake verifies the peer rather than treating Device.Up as a
// successful connection. Closing or replacing the device cancels the wait.
func (p *protonDevice) waitForHandshake(timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		last, err := p.readHandshake()
		if err != nil {
			return err
		}
		if !last.IsZero() {
			return nil
		}
		select {
		case <-p.tun.closeCh:
			return os.ErrClosed
		case <-timer.C:
			return fmt.Errorf("proton: WireGuard handshake timed out after %s", timeout)
		case <-ticker.C:
		}
	}
}
