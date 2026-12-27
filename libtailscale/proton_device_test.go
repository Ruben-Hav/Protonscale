// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package libtailscale

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/tun"

	"golang.org/x/crypto/curve25519"
)

func TestProtonSocketProtectionBeforeActivation(t *testing.T) {
	inner := conn.NewStdNetBind()
	defer inner.Close()
	calls := 0
	bind := &protonProtectedBind{Bind: inner, protect: func(open conn.Bind) error {
		if open != inner {
			t.Error("protected a different bind")
		}
		calls++
		return nil
	}}
	for range 3 {
		fns, port, err := bind.Open(0)
		if err != nil || port == 0 || len(fns) == 0 {
			t.Fatalf("open failed: %v", err)
		}
		if calls == 0 {
			t.Fatal("receivers exposed before socket protection")
		}
		bind.Close()
	}
	if calls != 3 {
		t.Fatal("reopened sockets were not protected")
	}
	rejected := errors.New("test protection rejected")
	bind.protect = func(conn.Bind) error { return rejected }
	if fns, _, err := bind.Open(0); !errors.Is(err, rejected) || len(fns) != 0 {
		t.Fatal("failed protection exposed an active socket")
	}
	// Failed protection must release the bind so a subsequent retry can open it.
	if _, _, err := inner.Open(0); err != nil {
		t.Fatalf("failed protection leaked bind: %v", err)
	}
}

func TestProtonSocketFDTreatsUnopenedFamilyAsAbsent(t *testing.T) {
	if fd, err := protonSocketFD(func() (int, error) { return 7, nil }); fd != 7 || err != nil {
		t.Fatalf("open socket = %d, %v", fd, err)
	}
	if fd, err := protonSocketFD(func() (int, error) { return -1, syscall.EINVAL }); fd != -1 || err != nil {
		t.Fatalf("unopened family = %d, %v; want absent", fd, err)
	}
	if _, err := protonSocketFD(func() (int, error) { return -1, os.ErrClosed }); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("real socket error was hidden: %v", err)
	}
}

func TestWatchMergedDatagramsCountsOversizedReads(t *testing.T) {
	before := protonMergedDatagrams.Load()
	recv := watchMergedDatagrams(func(_ []byte, packets []conn.ReceivedPacket) (int, error) {
		packets[0].Size = protonMaxDatagram
		packets[1].Size = protonMaxDatagram + 1
		return 2, nil
	})
	packets := make([]conn.ReceivedPacket, 3)
	packets[2].Size = 1 << 16 // Beyond n, so it must not be counted.
	if n, err := recv(nil, packets); n != 2 || err != nil {
		t.Fatalf("recv = %d, %v", n, err)
	}
	if got := protonMergedDatagrams.Load() - before; got != 1 {
		t.Fatalf("counted %d oversized reads, want 1", got)
	}
}

func protonTestKey(t *testing.T) (private, public string) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	pub, err := curve25519.X25519(key, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(key), hex.EncodeToString(pub)
}

func protonTestDevice(t *testing.T, cfg protonConfig) *protonDevice {
	t.Helper()
	p, err := newProtonDevice(1280, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// A real loopback WireGuard peer must remain reachable after repeatedly
// replacing the client device. Each old device closes its own TUN and event
// reader; the replacement must own a fresh, working TUN.
func TestProtonDeviceReconnect(t *testing.T) {
	clientPrivate, clientPublic := protonTestKey(t)
	serverPrivate, serverPublic := protonTestKey(t)
	server := protonTestDevice(t, protonConfig{
		privateKeyHex: serverPrivate,
		serverPubHex:  clientPublic,
		endpoint:      "127.0.0.1:9",
	})
	state, err := server.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var port string
	for line := range strings.SplitSeq(state, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = value
		}
	}
	if port == "" || port == "0" {
		t.Fatal("server did not open a UDP socket")
	}
	cfg := protonConfig{
		privateKeyHex: clientPrivate,
		serverPubHex:  serverPublic,
		endpoint:      "127.0.0.1:" + port,
	}
	var previous *protonTUN
	for attempt := 0; attempt < 3; attempt++ {
		t.Run(fmt.Sprint(attempt), func(t *testing.T) {
			client := protonTestDevice(t, cfg)
			if client.tun == previous {
				t.Fatal("replacement reused the closed TUN")
			}
			// Current Tailscale WireGuard keeps endpoints fixed. Point the test
			// server at each new client's UDP port instead of relying on roaming.
			clientState, err := client.dev.IpcGet()
			if err != nil {
				t.Fatal(err)
			}
			for line := range strings.SplitSeq(clientState, "\n") {
				if clientPort, ok := strings.CutPrefix(line, "listen_port="); ok {
					err := server.dev.IpcSet("public_key=" + clientPublic + "\nendpoint=127.0.0.1:" + clientPort + "\n")
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			// Trigger a fresh keepalive after the server's endpoint is installed.
			if err := client.dev.IpcSet("public_key=" + serverPublic + "\npersistent_keepalive_interval=0\npersistent_keepalive_interval=25\n"); err != nil {
				t.Fatal(err)
			}
			// The first reply can go to the previous endpoint. WireGuard retries after 5 s.
			if err := client.waitForHandshake(12 * time.Second); err != nil {
				t.Fatal(err)
			}
			client.Close()
			if _, err := client.tun.Read(make([]byte, 2048), make([]tun.ReadPacket, 1)); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("old TUN read error = %v, want os.ErrClosed", err)
			}
			for range client.tun.Events() {
			}
			previous = client.tun
		})
	}
}

func TestProtonHandshakeTimeout(t *testing.T) {
	private, _ := protonTestKey(t)
	_, public := protonTestKey(t)
	p := protonTestDevice(t, protonConfig{privateKeyHex: private, serverPubHex: public, endpoint: "127.0.0.1:9"})
	if err := p.waitForHandshake(100 * time.Millisecond); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("handshake error = %v, want timeout", err)
	}
}

func TestProtonHandshakeCancelledOnClose(t *testing.T) {
	private, _ := protonTestKey(t)
	_, public := protonTestKey(t)
	p := protonTestDevice(t, protonConfig{privateKeyHex: private, serverPubHex: public, endpoint: "127.0.0.1:9"})
	result := make(chan error, 1)
	go func() { result <- p.waitForHandshake(15 * time.Second) }()
	p.Close()
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("handshake error = %v, want os.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing the device did not cancel handshake verification")
	}
}

// A server drops the session while the phone sleeps. WireGuard on the phone does
// not know, because its clock stood still, and keeps using the old keys.
func TestProtonDeviceRefreshAfterForgottenSession(t *testing.T) {
	clientPrivate, clientPublic := protonTestKey(t)
	serverPrivate, serverPublic := protonTestKey(t)
	server := protonTestDevice(t, protonConfig{privateKeyHex: serverPrivate, serverPubHex: clientPublic, endpoint: "127.0.0.1:9"})
	port := func(p *protonDevice) string {
		state, err := p.dev.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		_, rest, _ := strings.Cut(state, "listen_port=")
		value, _, _ := strings.Cut(rest, "\n")
		return value
	}
	client := protonTestDevice(t, protonConfig{privateKeyHex: clientPrivate, serverPubHex: serverPublic, endpoint: "127.0.0.1:" + port(server)})
	forget := func() {
		if err := server.dev.IpcSet("public_key=" + clientPublic + "\nremove=true\npublic_key=" + clientPublic +
			"\nallowed_ip=0.0.0.0/0\nendpoint=127.0.0.1:" + port(client) + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	renegotiated := func(before time.Time, limit time.Duration) bool {
		for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if client.lastHandshake().After(before) {
				return true
			}
		}
		return false
	}
	forget()
	// The client also started a handshake when it was created, and a server
	// ignores a second one within 50 ms.
	time.Sleep(100 * time.Millisecond)
	first := client.lastHandshake() // Zero, unless that first one got through.
	client.Refresh()
	if !renegotiated(first, 3*time.Second) {
		t.Fatal("no first handshake")
	}
	for range 3 {
		before := client.lastHandshake()
		forget()
		peer, _ := client.dev.LookupActivePeer(client.peer)
		peer.SendKeepalive()
		if renegotiated(before, time.Second) {
			t.Fatal("WireGuard noticed by itself; this test no longer covers the problem")
		}
		start := time.Now()
		client.Refresh()
		if !renegotiated(before, 2*time.Second) {
			t.Fatal("Refresh did not negotiate a new session")
		}
		t.Logf("renegotiated in %v", time.Since(start))
	}
	client.Close()
	client.Refresh() // Must be harmless on a closed device.
	if !client.lastHandshake().IsZero() {
		t.Fatal("closed device still reports a handshake")
	}
}
