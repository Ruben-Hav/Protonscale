// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build android

package libtailscale

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agent "github.com/ProtonVPN/go-vpn-lib/localAgent"
	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"tailscale.com/wgengine/router"
)

// These tests run the real connect, WireGuard and local-agent code against a
// fake Proton on loopback. Only the account API and VpnService are mocked.

// fakeProtonServer is one physical Proton server: a WireGuard peer and an agent.
type fakeProtonServer struct {
	t       *testing.T
	id      string
	country string
	entry   string // Secure Core
	ip      string
	score   float64
	private string
	public  string
	wg      *device.Device
	port    string

	mu        sync.Mutex
	clientKey string
	agent     net.Listener
	conns     []net.Conn
}

func ipcValue(t *testing.T, dev *device.Device, key string) string {
	t.Helper()
	state, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(state, "\n") {
		if value, ok := strings.CutPrefix(line, key+"="); ok {
			return value
		}
	}
	return ""
}

// forgetSession makes the server drop its session keys, as a real one does
// three minutes after a phone falls asleep. The client is not told.
func (s *fakeProtonServer) forgetSession(clientPort string) {
	s.mu.Lock()
	key := s.clientKey
	s.mu.Unlock()
	if key == "" {
		return
	}
	err := s.wg.IpcSet("public_key=" + key + "\nremove=true\npublic_key=" + key + "\nallowed_ip=0.0.0.0/0\nendpoint=127.0.0.1:" + clientPort + "\n")
	if err != nil {
		s.t.Error(err)
	}
}

func (s *fakeProtonServer) serveAgent(config *tls.Config) {
	for {
		c, err := s.agent.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		go func() {
			tc := tls.Server(c, config)
			msg := []byte(`{"status":{"state":"connected","features":{"split-tcp":true}}}`)
			if tc.Handshake() != nil || binary.Write(tc, binary.BigEndian, uint32(len(msg))) != nil {
				return
			}
			tc.Write(msg)
			io.Copy(io.Discard, bufio.NewReader(tc))
		}()
	}
}

func (s *fakeProtonServer) killAgent() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agent.Close()
	for _, c := range s.conns {
		c.Close()
	}
	s.conns = nil
}

type recoveryRecorder struct {
	mu     sync.Mutex
	states []string
	errors []string
}

func (r *recoveryRecorder) OnProtonState(state string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states = append(r.states, state)
}

func (r *recoveryRecorder) OnProtonError(_ int, text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errors = append(r.errors, text)
}

func (r *recoveryRecorder) saw(state string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.states, state)
}

type recoveryContext struct {
	AppContext
	network atomic.Value
	prefs   sync.Map
}

func (c *recoveryContext) GetUnderlyingNetworkInfo() string {
	return fmt.Sprintf(`{"key":%q,"ipv4":false}`, c.network.Load())
}
func (c *recoveryContext) WaitForVPNNetworkReady(int) bool { return true }
func (c *recoveryContext) EncryptToPref(key, value string) error {
	c.prefs.Store(key, value)
	return nil
}
func (c *recoveryContext) DecryptFromPref(key string) (string, error) {
	value, _ := c.prefs.Load(key)
	s, _ := value.(string)
	return s, nil
}

type recoveryHarness struct {
	t       *testing.T
	b       *backend
	ctx     *recoveryContext
	seen    *recoveryRecorder
	servers map[string]*fakeProtonServer
	calls   chan func()
	offset  atomic.Int64 // how far the fake clock is ahead
	apiDown atomic.Bool
	apiWait atomic.Int64
	fetches atomic.Int32
	certs   atomic.Int32
	life    time.Duration
	ca      *x509.Certificate
	caKey   ed25519.PrivateKey
	caPEM   string
}

func newRecoveryHarness(t *testing.T) *recoveryHarness {
	a, _, _ := protonConnectionFixture(t)
	oldService := vpnService.service
	vpnService.service = &protonConnectionVPNService{}
	t.Cleanup(func() { vpnService.service = oldService })

	h := &recoveryHarness{
		t: t, ctx: &recoveryContext{}, seen: &recoveryRecorder{}, calls: make(chan func()),
		servers: map[string]*fakeProtonServer{}, life: 24 * time.Hour,
	}
	h.ctx.network.Store("wifi-1")
	protonMgr.receiver = h.seen
	a.persist, a.maxTier = h.ctx, 2
	a.http = &http.Client{Transport: acceleratorRoundTripper(h.api)}

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake Proton CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	h.ca, _ = x509.ParseCertificate(der)
	h.caKey, h.caPEM = private, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	// DE-1 is the fastest server but in another country. NL-2 is the fastest
	// alternative for NL-1, but runs on the same machine.
	h.addServer("DE-1", "DE", "127.0.0.9", 0.1)
	h.addServer("NL-1", "NL", "127.0.0.1", 1)
	h.addServer("NL-2", "NL", "127.0.0.1", 2)
	h.addServer("NL-3", "NL", "127.0.0.3", 3)
	h.addServer("NL-4", "NL", "127.0.0.4", 4)

	h.b = &backend{
		appCtx: h.ctx, devices: newTUNDevices(),
		lastCfg:  &router.Config{LocalAddrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}},
		applyTUN: func() error { return nil },
	}
	h.b.protonRecovery.now = func() time.Time { return time.Now().Add(time.Duration(h.offset.Load())) }
	quit, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); h.loop(quit) }()
	t.Cleanup(func() { close(quit); <-done })
	return h
}

func (h *recoveryHarness) addServer(id, country, ip string, score float64) {
	private, public := protonTestKey(h.t)
	s := &fakeProtonServer{t: h.t, id: id, country: country, ip: ip, score: score, private: private, public: public}
	s.wg = device.NewDevice(newProtonTUN(1280), conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := s.wg.IpcSet("private_key=" + private + "\nlisten_port=0\n"); err != nil {
		h.t.Fatal(err)
	}
	if err := s.wg.Up(); err != nil {
		h.t.Fatal(err)
	}
	s.port = ipcValue(h.t, s.wg, "listen_port")
	public2, private2, _ := ed25519.GenerateKey(rand.Reader)
	cert := h.issue(public2, s.domain(), time.Hour)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	s.agent = listener
	go s.serveAgent(&tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: private2}},
		ClientAuth:   tls.RequireAnyClientCert,
	})
	h.t.Cleanup(func() { s.killAgent(); s.wg.Close() })
	h.servers[id] = s
}

func (s *fakeProtonServer) domain() string { return strings.ToLower(s.id) + ".protonvpn.test" }

func (h *recoveryHarness) issue(public ed25519.PublicKey, name string, life time.Duration) []byte {
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(life),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, h.ca, public, h.caKey)
	if err != nil {
		h.t.Error(err)
	}
	return der
}

// x25519Public converts an Ed25519 public key like Proton's servers do.
func x25519Public(public ed25519.PublicKey) string {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	le := slices.Clone([]byte(public))
	le[31] &= 0x7f
	slices.Reverse(le)
	y, one := new(big.Int).SetBytes(le), big.NewInt(1)
	u := new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Sub(one, y), p), p)
	u.Mod(u.Mul(u, new(big.Int).Add(one, y)), p)
	out := u.FillBytes(make([]byte, 32))
	slices.Reverse(out)
	return hex.EncodeToString(out)
}

func (h *recoveryHarness) api(req *http.Request) (*http.Response, error) {
	h.fetches.Add(1)
	select {
	case <-time.After(time.Duration(h.apiWait.Load())):
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	if h.apiDown.Load() {
		return nil, errors.New("fake API is down")
	}
	if strings.HasPrefix(req.URL.Path, "/vpn/v1/logicals") {
		var list []map[string]any
		for _, s := range h.servers {
			features := 0
			if s.entry != "" {
				features = protonFeatureSecureCore
			}
			raw, _ := hex.DecodeString(s.public)
			var port int
			fmt.Sscan(s.port, &port)
			list = append(list, map[string]any{
				"ID": s.id, "Name": s.id, "ExitCountry": s.country, "EntryCountry": s.entry, "Features": features, "Tier": 2, "Score": s.score, "Status": 1,
				"Servers": []any{map[string]any{
					"EntryIP": s.ip, "Domain": s.domain(), "Status": 1, "X25519PublicKey": base64.StdEncoding.EncodeToString(raw),
					"EntryPerProtocol": map[string]any{"WireGuardUDP": map[string]any{"IPv4": s.ip, "Ports": []int{port}}},
				}},
			})
		}
		data, _ := json.Marshal(map[string]any{"Code": 1000, "LogicalServers": list})
		return acceleratorResponse(200, string(data)), nil
	}
	var body struct{ ClientPublicKey string }
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		return nil, err
	}
	der, _ := base64.StdEncoding.DecodeString(body.ClientPublicKey)
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	public := parsed.(ed25519.PublicKey)
	for _, s := range h.servers {
		s.mu.Lock()
		s.clientKey = x25519Public(public)
		s.mu.Unlock()
	}
	h.certs.Add(1)
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.issue(public, "client", h.life)}))
	data, _ := json.Marshal(map[string]any{"Code": 1000, "Certificate": cert, "ExpirationTime": time.Now().Add(h.life).Unix()})
	return acceleratorResponse(200, string(data)), nil
}

// loop has the Proton cases of runBackend.
func (h *recoveryHarness) loop(quit chan struct{}) {
	b := h.b
	for {
		select {
		case <-quit:
			b.CloseTUNs()
			b.devices.Close()
			return
		case f := <-h.calls:
			f()
		case req := <-onProtonConnect:
			req.reply <- h.connect(req.params)
		case <-onProtonDisconnect:
			if protonConnections.shouldStop(protonMgr.connectAttemptID) {
				b.protonDisconnect()
			}
		case <-b.protonReadyTimeoutChan():
			b.protonReadinessTimedOut()
		case <-onProtonUnderlayCheck:
			b.startProtonUnderlayProbe(protonUnderlayForce.Swap(false))
		case <-onProtonAgent:
			b.handleProtonAgentEvents()
		case <-onProtonRecheck:
			b.recheckProton(false)
		case result := <-onProtonReconnect:
			b.protonReconnectFinished(result)
		case <-protonTimerChan(b.protonRecovery.retryTimer):
			b.startProtonReconnect()
		case <-protonTimerChan(b.protonRecovery.healthTimer):
			b.protonHealthTick()
		case <-protonTimerChan(b.protonRecovery.refreshTimer):
			b.protonRefreshTimedOut()
		}
	}
}

// connect points a request at the fake agent, since 10.2.0.1 does not exist
// here, and tells the fake servers the client's port: this WireGuard fork does
// not learn it from packets.
func (h *recoveryHarness) connect(p protonConnectParams) error {
	if s := h.servers[p.logicalID]; s != nil {
		p.agentHost, p.agentCAsPEM = s.agent.Addr().String(), h.caPEM
	}
	err := h.b.protonConnect(p)
	if dev := protonMgr.currentDevice(); err == nil && dev != nil {
		for _, s := range h.servers {
			s.forgetSession(h.clientPort())
		}
		time.Sleep(100 * time.Millisecond) // A server ignores two handshakes within 50 ms.
		dev.Refresh()
	}
	return err
}

func (h *recoveryHarness) clientPort() string {
	return ipcValue(h.t, protonMgr.currentDevice().dev, "listen_port")
}

func (h *recoveryHarness) do(f func()) {
	done := make(chan struct{})
	h.calls <- func() { defer close(done); f() }
	<-done
}

func (h *recoveryHarness) wait(what string, limit time.Duration, cond func() bool) time.Duration {
	h.t.Helper()
	start := time.Now()
	for {
		ok := false
		h.do(func() { ok = cond() })
		if ok {
			return time.Since(start)
		}
		if time.Since(start) > limit {
			h.seen.mu.Lock()
			defer h.seen.mu.Unlock()
			h.t.Fatalf("timed out waiting for %s; states=%v errors=%v", what, h.seen.states, h.seen.errors)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func onServer(id string) bool {
	current, _ := protonMgr.currentConn()
	return current == id && protonMgr.ready.Load() && !protonMgr.reconnecting && !protonMgr.currentDevice().lastHandshake().IsZero()
}

// connected connects to NL-1 and starts recording from there.
func (h *recoveryHarness) connected() {
	h.t.Helper()
	if err := ProtonConnectServer("NL-1"); err != nil {
		h.t.Fatal(err)
	}
	h.wait("the first connection", 10*time.Second, func() bool { return onServer("NL-1") && h.b.protonRecovery.established })
	h.seen.mu.Lock()
	h.seen.states, h.seen.errors = nil, nil
	h.seen.mu.Unlock()
}

// blocked checks that traffic can't leave outside Proton during an outage.
func (h *recoveryHarness) blocked() {
	h.t.Helper()
	h.do(func() {
		if !protonMgr.enabled.Load() || protonMgr.ready.Load() {
			h.t.Errorf("outage is not fail-closed: captured=%v forwarding=%v", protonMgr.enabled.Load(), protonMgr.ready.Load())
		}
	})
}

func (h *recoveryHarness) neverDisconnected() {
	h.t.Helper()
	if h.seen.saw("Disconnected") || h.seen.saw("Disconnecting") {
		h.t.Errorf("connection was given up: %v", h.seen.states)
	}
}

// wake lets the fake clock jump by the time slept, for the wake-up check only.
func (h *recoveryHarness) wake(slept time.Duration) {
	h.offset.Store(int64(slept))
	ProtonDeviceWoke()
	h.wait("the wake-up check", time.Second, func() bool { return len(onProtonRecheck) == 0 })
	h.offset.Store(0)
}

func (h *recoveryHarness) kill(id string) {
	h.servers[id].wg.Down()
	h.servers[id].killAgent()
}

func TestProtonRecoverySwitchesFromDeadServer(t *testing.T) {
	h := newRecoveryHarness(t)
	h.connected()
	h.kill("NL-1")
	h.wait("the outage", 5*time.Second, func() bool { return !protonMgr.ready.Load() })
	h.blocked()
	// The deadline itself runs in TestProtonRecoveryRealDeadline.
	h.do(h.b.protonReadinessTimedOut)
	h.blocked()
	took := h.wait("another server", 10*time.Second, func() bool { return onServer("NL-3") })
	t.Logf("switched NL-1 -> NL-3 in %v", took)
	h.neverDisconnected()
	if h.certs.Load() != 2 {
		t.Errorf("used %d certificates, want a new one for the second connection", h.certs.Load())
	}
	h.do(func() {
		if r := &h.b.protonRecovery; r.active || r.tried != nil || h.b.protonReadyTimer != nil {
			t.Error("recovery is still busy after reconnecting")
		}
	})
}

func TestProtonRecoveryRealDeadline(t *testing.T) {
	h := newRecoveryHarness(t)
	h.connected()
	h.kill("NL-1")
	h.kill("NL-3") // The first replacement is dead as well.
	took := h.wait("a working server", 90*time.Second, func() bool { return onServer("NL-4") })
	t.Logf("two dead servers in a row: NL-4 after %v", took)
	h.neverDisconnected()
}

func TestProtonRecoveryWakeRenegotiates(t *testing.T) {
	h := newRecoveryHarness(t)
	h.connected()
	var before time.Time
	h.do(func() {
		before = protonMgr.currentDevice().lastHandshake()
		h.servers["NL-1"].forgetSession(h.clientPort())
	})
	h.wake(10 * time.Second) // A short sleep needs nothing.
	h.do(func() {
		if h.b.protonRecovery.refreshTimer != nil {
			t.Error("a healthy connection was disturbed")
		}
	})
	start := time.Now()
	h.wake(8 * time.Hour)
	h.wait("a new session", 5*time.Second, func() bool { return protonMgr.currentDevice().lastHandshake().After(before) })
	t.Logf("session renegotiated %v after waking", time.Since(start))
	h.do(h.b.protonRefreshTimedOut)
	h.do(func() {
		if !onServer("NL-1") || h.b.protonRecovery.active || h.certs.Load() != 1 {
			t.Error("waking up replaced a connection that only needed a new session")
		}
	})
	h.neverDisconnected()
}

func TestProtonRecoveryWakeWithDeadServer(t *testing.T) {
	h := newRecoveryHarness(t)
	h.connected()
	h.servers["NL-1"].wg.Down() // The agent connection has not noticed.
	h.wake(8 * time.Hour)
	took := h.wait("another server", 25*time.Second, func() bool { return onServer("NL-3") })
	t.Logf("switched %v after waking", took)
	h.neverDisconnected()
}

func TestProtonRecoveryPausesWithoutNetwork(t *testing.T) {
	h := newRecoveryHarness(t)
	h.connected()
	network := func(key string) {
		h.ctx.network.Store(key)
		ProtonUnderlyingNetworkChanged()
	}
	network("")
	h.wait("the network loss", 5*time.Second, func() bool { return !protonMgr.ready.Load() })
	time.Sleep(500 * time.Millisecond)
	h.do(func() {
		if h.b.protonReadyTimer != nil {
			t.Error("the readiness deadline runs without a network")
		}
	})
	network("wifi-2")
	took := h.wait("the same connection", 10*time.Second, func() bool { return onServer("NL-1") })
	t.Logf("resumed %v after the network returned", took)
	if h.certs.Load() != 1 {
		t.Error("a short network loss replaced the connection")
	}

	// The same during a reconnect: no attempts offline, and one right after.
	h.kill("NL-1")
	h.wait("the outage", 5*time.Second, func() bool { return !protonMgr.ready.Load() })
	network("")
	h.wait("the network loss", 5*time.Second, h.b.protonOffline)
	h.do(func() { h.b.recoverProton("test") })
	fetches := h.fetches.Load()
	time.Sleep(3 * time.Second)
	if h.fetches.Load() != fetches {
		t.Error("tried to reconnect without a network")
	}
	h.blocked()
	network("mobile-1")
	h.wait("another server", 5*time.Second, func() bool { return onServer("NL-3") })
	h.neverDisconnected()
}

func TestProtonRecoveryRetriesUntilDisconnect(t *testing.T) {
	h := newRecoveryHarness(t)
	h.connected()
	h.apiDown.Store(true)
	h.kill("NL-1")
	h.wait("the outage", 5*time.Second, func() bool { return !protonMgr.ready.Load() })
	h.do(h.b.protonReadinessTimedOut)
	h.wait("a third attempt", 15*time.Second, func() bool { return h.b.protonRecovery.attempts >= 3 })
	h.blocked()
	h.neverDisconnected()

	ProtonDisconnect()
	h.wait("the disconnect", 5*time.Second, func() bool { return !protonMgr.enabled.Load() && h.seen.saw("Disconnected") })
	h.apiDown.Store(false)
	fetches := h.fetches.Load()
	time.Sleep(6 * time.Second)
	h.do(func() {
		if protonMgr.enabled.Load() || h.fetches.Load() != fetches || h.b.protonRecovery.active {
			t.Error("Proton came back after the user disconnected")
		}
	})
}

func TestProtonRecoveryWakeRetriesAtOnce(t *testing.T) {
	h := newRecoveryHarness(t)
	h.connected()
	h.apiDown.Store(true)
	h.kill("NL-1")
	h.wait("the outage", 5*time.Second, func() bool { return !protonMgr.ready.Load() })
	h.do(h.b.protonReadinessTimedOut)
	// As after a night of failed attempts: the next one is minutes away.
	h.wait("a failed attempt", 5*time.Second, func() bool { return h.b.protonRecovery.waiting })
	h.do(func() { h.b.protonRecovery.attempts = 20; h.b.scheduleProtonReconnect() })
	h.apiDown.Store(false)
	h.wake(8 * time.Hour)
	took := h.wait("another server", 5*time.Second, func() bool { return onServer("NL-3") })
	t.Logf("reconnected %v after waking", took)
	h.neverDisconnected()
}

// An attempt that hangs since before the sleep must not hold up the next one.
func TestProtonRecoveryWakeReplacesHangingAttempt(t *testing.T) {
	h := newRecoveryHarness(t)
	h.connected()
	h.apiWait.Store(int64(time.Hour))
	h.kill("NL-1")
	h.wait("the outage", 5*time.Second, func() bool { return !protonMgr.ready.Load() })
	h.do(h.b.protonReadinessTimedOut)
	time.Sleep(200 * time.Millisecond)
	h.apiWait.Store(0)
	h.wake(8 * time.Hour)
	took := h.wait("another server", 5*time.Second, func() bool { return onServer("NL-3") })
	t.Logf("replaced a hanging attempt %v after waking", took)
	h.neverDisconnected()
}

func TestProtonRecoveryUserActionWins(t *testing.T) {
	h := newRecoveryHarness(t)
	h.connected()
	h.apiDown.Store(true)
	h.kill("NL-1")
	h.wait("the outage", 5*time.Second, func() bool { return !protonMgr.ready.Load() })
	h.do(h.b.protonReadinessTimedOut)
	h.wait("a failed attempt", 5*time.Second, func() bool { return h.b.protonRecovery.waiting })
	if err := ProtonConnectServer("DE-1"); err == nil {
		t.Fatal("connecting without the API succeeded")
	}
	h.blocked() // A failed tap must neither unblock traffic nor end the recovery.
	h.apiDown.Store(false)
	h.wait("the recovery to continue", 10*time.Second, func() bool { return onServer("NL-3") })

	h.kill("NL-3")
	h.apiDown.Store(true)
	h.wait("the outage", 5*time.Second, func() bool { return !protonMgr.ready.Load() })
	h.do(h.b.protonReadinessTimedOut)
	h.wait("a failed attempt", 5*time.Second, func() bool { return h.b.protonRecovery.waiting })
	h.apiDown.Store(false)
	if err := ProtonConnectServer("DE-1"); err != nil {
		t.Fatal(err)
	}
	h.wait("the chosen server", 10*time.Second, func() bool { return onServer("DE-1") })
	time.Sleep(5 * time.Second)
	h.do(func() {
		if !onServer("DE-1") || h.b.protonRecovery.active {
			t.Error("the recovery replaced the server that the user chose")
		}
	})
}

func TestProtonRecoveryRenewsCertificate(t *testing.T) {
	h := newRecoveryHarness(t)
	h.connected()
	h.apiWait.Store(int64(300 * time.Millisecond))
	h.wake(23*time.Hour + 58*time.Minute)
	time.Sleep(100 * time.Millisecond)
	h.do(func() {
		if !protonMgr.ready.Load() || !h.b.protonRecovery.renewing {
			t.Error("renewal stopped traffic before the new connection was prepared")
		}
	})
	h.wait("the renewed connection", 10*time.Second, func() bool { return h.certs.Load() == 2 && onServer("NL-1") && !h.b.protonRecovery.active })
	h.apiWait.Store(0)

	// Already expired: the agent gives up, so waiting for a deadline is useless.
	start := time.Now()
	protonMgr.agentCallbacks(protonMgr.currentDevice()).onState(agent.Constants().StateClientCertificateExpiredError)
	h.wait("a new certificate", 5*time.Second, func() bool { return h.certs.Load() == 3 && onServer("NL-3") })
	t.Logf("replaced an expired certificate in %v", time.Since(start))
	h.neverDisconnected()
}

func TestProtonRecoveryIgnoresWrongClock(t *testing.T) {
	h := newRecoveryHarness(t)
	h.life = time.Minute // Looks expired right away, like with a wrong phone clock.
	h.connected()
	h.do(h.b.checkProtonHealth)
	time.Sleep(200 * time.Millisecond)
	if h.certs.Load() != 1 {
		t.Error("a wrong clock makes the connection renew itself forever")
	}
}

func TestProtonRecoveryEndsWithVPN(t *testing.T) {
	h := newRecoveryHarness(t)
	h.connected()
	h.apiWait.Store(int64(300 * time.Millisecond))
	h.kill("NL-1")
	h.wait("the outage", 5*time.Second, func() bool { return !protonMgr.ready.Load() })
	h.do(h.b.protonReadinessTimedOut)
	h.do(h.b.CloseTUNs)
	time.Sleep(4 * time.Second)
	h.do(func() {
		r := &h.b.protonRecovery
		if protonMgr.enabled.Load() || protonMgr.currentDevice() != nil || r.active || r.healthTimer != nil || r.retryTimer != nil {
			t.Error("Proton kept reconnecting after the VPN stopped")
		}
	})
}

func TestProtonRecoveryOnlyWhenPossible(t *testing.T) {
	// Without an account there is no new certificate; close it like before.
	h := newRecoveryHarness(t)
	h.connected()
	protonAPIClient.mu.Lock()
	protonAPIClient.session.loggedIn = false
	protonAPIClient.mu.Unlock()
	h.kill("NL-1")
	h.wait("the outage", 5*time.Second, func() bool { return !protonMgr.ready.Load() })
	h.do(h.b.protonReadinessTimedOut)
	h.wait("the disconnect", 5*time.Second, func() bool { return !protonMgr.enabled.Load() && h.seen.saw("Disconnected") })
}

// addSecureCore adds servers in NL that are slower than the normal ones. The way
// through Switzerland is faster than the second server via Iceland.
func (h *recoveryHarness) addSecureCore() {
	for i, id := range []string{"IS-NL-1", "CH-NL-1", "IS-NL-2"} {
		h.addServer(id, "NL", fmt.Sprintf("127.0.0.%d", 11+i), float64(10+i))
		h.servers[id].entry = id[:2]
	}
}

func TestProtonAutoConnectRoute(t *testing.T) {
	h := newRecoveryHarness(t)
	h.addSecureCore()
	if ProtonSetAutoConnect("NL", "IS"); ProtonGetAutoConnectCountry() != "NL" || ProtonGetAutoConnectEntry() != "IS" {
		t.Fatal("Secure Core route was not saved")
	}
	protonMaybeAutoConnect()
	h.wait("auto-connect via Iceland", 10*time.Second, func() bool { return onServer("IS-NL-1") })
	// The tile follows the same setting, but prefers a new server.
	tileOffAndOn := func() {
		t.Helper()
		ProtonDisconnect()
		h.wait("the disconnect", 5*time.Second, func() bool { return !protonMgr.enabled.Load() })
		if err := ProtonConnectFresh(); err != nil {
			t.Fatal(err)
		}
	}
	tileOffAndOn()
	h.wait("the other server via Iceland", 10*time.Second, func() bool { return onServer("IS-NL-2") })
	if ProtonSetAutoConnect("NL", ""); ProtonGetAutoConnectCountry() != "NL" || ProtonGetAutoConnectEntry() != "" {
		t.Fatal("direct route was not saved")
	}
	tileOffAndOn()
	h.wait("a normal server", 10*time.Second, func() bool { return onServer("NL-1") })
	if ProtonSetAutoConnect("", "IS"); ProtonGetAutoConnectCountry() != "" || ProtonGetAutoConnectEntry() != "" {
		t.Error("auto-connect was not turned off")
	}
}

func TestProtonRecoveryKeepsSecureCore(t *testing.T) {
	h := newRecoveryHarness(t)
	h.addSecureCore()
	if err := ProtonConnectVia("NL", "IS"); err != nil {
		t.Fatal(err)
	}
	h.wait("the first connection", 10*time.Second, func() bool { return onServer("IS-NL-1") && h.b.protonRecovery.established })
	h.kill("IS-NL-1")
	h.wait("the outage", 5*time.Second, func() bool { return !protonMgr.ready.Load() })
	h.do(h.b.protonReadinessTimedOut)
	h.wait("another server via Iceland", 10*time.Second, func() bool { return onServer("IS-NL-2") })
	if info := ProtonCurrentServer(); !strings.Contains(info, `"entry":"IS"`) {
		t.Errorf("status shows %s", info)
	}
}

func TestProtonRecoveryServerChoice(t *testing.T) {
	server := func(id, country, ip string, score float64) logicalServer {
		return logicalServer{ID: id, ExitCountry: country, Score: score, Status: 1, Servers: []connectingDomain{{
			EntryIP: ip, Domain: id, Status: 1, X25519PublicKey: "key"}}}
	}
	list := &logicalsResp{LogicalServers: []logicalServer{
		server("de", "DE", "9", 0), server("a", "NL", "1", 1), server("a2", "NL", "1", 2), server("b", "NL", "2", 3),
	}}
	list.LogicalServers = append(list.LogicalServers, logicalServer{ID: "broken", ExitCountry: "NL", Status: 1,
		Servers: []connectingDomain{{Status: 1, X25519PublicKey: "key"}}}) // No name or address to connect to.
	for _, tc := range []struct {
		name, prefer, want string
		avoid              []string
		exhausted          bool
	}{
		{name: "fastest in the country", want: "a"},
		{name: "another machine", avoid: []string{"a", "1"}, want: "b"},
		{name: "keeps the server on renewal", prefer: "b", want: "b"},
		{name: "preferred server is gone", prefer: "x", want: "a"},
		{name: "starts over", avoid: []string{"1", "2"}, want: "a", exhausted: true},
	} {
		avoid := map[string]bool{}
		for _, id := range tc.avoid {
			avoid[id] = true
		}
		ls, dom, exhausted := pickReconnectServer(list, 0, protonReconnectPlan{country: "NL", prefer: tc.prefer, avoid: avoid})
		if ls == nil || dom == nil || ls.ID != tc.want || exhausted != tc.exhausted {
			t.Errorf("%s: got %+v exhausted=%v, want %s", tc.name, ls, exhausted, tc.want)
		}
	}
	if _, dom, _ := pickReconnectServer(list, 0, protonReconnectPlan{country: "BE"}); dom != nil {
		t.Error("switched to another country")
	}
	for attempts, want := range map[int]time.Duration{0: 2 * time.Second, 1: 2 * time.Second, 3: 8 * time.Second, 500: protonReconnectMaxDelay} {
		if got := protonReconnectDelay(attempts); got != want {
			t.Errorf("delay after %d attempts = %v, want %v", attempts, got, want)
		}
	}
}
