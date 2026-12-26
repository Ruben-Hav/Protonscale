// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build android

package libtailscale

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/wgengine/router"
)

// All accounts, HTTP, keys and preferences in these tests are process-local
// fixtures. The standalone Android test binary never reads the installed app.
func protonConnectionFixture(t *testing.T) (*protonAPI, *logicalServer, *connectingDomain) {
	t.Helper()
	oldAPI, oldControl, oldManager := protonAPIClient, protonConnections, protonMgr
	a := &protonAPI{session: protonSession{UID: "connection-test", AccessToken: "test-token", loggedIn: true}}
	protonAPIClient, protonConnections, protonMgr = a, &protonConnectionControl{}, &protonManager{}
	t.Cleanup(func() {
		protonConnections.stop()
		protonAPIClient, protonConnections, protonMgr = oldAPI, oldControl, oldManager
		select {
		case <-onProtonDisconnect:
		default:
		}
	})
	ls := &logicalServer{ID: "fixture", Name: "fixture", ExitCountry: "NL"}
	dom := &connectingDomain{Domain: "fixture.protonvpn.net", EntryIP: "192.0.2.1", X25519PublicKey: "fixture-public-key", Status: 1}
	return a, ls, dom
}

func TestProtonConnectionTokenRefreshSurvivesCancellation(t *testing.T) {
	a, _, _ := protonConnectionFixture(t)
	a.session.RefreshToken = "old-refresh"
	started, release := make(chan struct{}), make(chan struct{})
	a.http = &http.Client{Transport: acceleratorRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/auth/v4/refresh" {
			close(started)
			<-release
			if req.Context().Err() != nil {
				t.Error("connection cancellation discarded rotated session tokens")
			}
			return acceleratorResponse(200, `{"Code":1000,"AccessToken":"new-access","RefreshToken":"new-refresh"}`), nil
		}
		if req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
		return acceleratorResponse(401, `{"Code":401,"Error":"expired"}`), nil
	})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := a.getCertificate(ctx, "test-public-key", true); done <- err }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("refresh did not start")
	}
	cancel()
	close(release)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("certificate result = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled request did not finish")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.session.AccessToken != "new-access" || a.session.RefreshToken != "new-refresh" {
		t.Fatal("rotated session was lost")
	}
}

func TestProtonConnectionConcurrentTokenRefresh(t *testing.T) {
	a, _, _ := protonConnectionFixture(t)
	a.session.RefreshToken = "old-refresh"
	var oldRequests, refreshes atomic.Int32
	allExpired := make(chan struct{})
	a.http = &http.Client{Transport: acceleratorRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/auth/v4/refresh" {
			refreshes.Add(1)
			return acceleratorResponse(200, `{"Code":1000,"AccessToken":"new-access","RefreshToken":"new-refresh"}`), nil
		}
		if req.Header.Get("Authorization") == "Bearer test-token" {
			if oldRequests.Add(1) == 2 {
				close(allExpired)
			}
			<-allExpired
			return acceleratorResponse(401, `{"Code":401,"Error":"expired"}`), nil
		}
		return acceleratorResponse(200, `{"Code":1000,"Certificate":"test-certificate"}`), nil
	})}
	done := make(chan error, 2)
	for range 2 {
		go func() { _, err := a.GetCertificate("test-public-key"); done <- err }()
	}
	waitProtonConnectionResult(t, done)
	waitProtonConnectionResult(t, done)
	if refreshes.Load() != 1 {
		t.Fatalf("same expired token caused %d refreshes", refreshes.Load())
	}
}

func waitProtonConnectionResult(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("connection operation did not finish")
	}
}

func TestProtonConnectionDisconnectCancelsCertificate(t *testing.T) {
	a, ls, dom := protonConnectionFixture(t)
	started := make(chan struct{})
	a.http = &http.Client{Transport: acceleratorRoundTripper(func(req *http.Request) (*http.Response, error) {
		close(started)
		<-req.Context().Done()
		return nil, req.Context().Err()
	})}
	done := make(chan error, 1)
	go func() {
		done <- runProtonConnect(func(attempt *protonConnectAttempt) error { return connectToLogical(attempt, ls, dom) })
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("certificate request did not start")
	}
	ProtonDisconnect()
	waitProtonConnectionResult(t, done)
	select {
	case <-onProtonConnect:
		t.Fatal("cancelled certificate request started a tunnel after disconnect")
	default:
	}
}

func TestProtonConnectionReplacementKeepsKeysAndSettings(t *testing.T) {
	a, ls, dom := protonConnectionFixture(t)
	store := &acceleratorTestContext{prefs: map[string]string{}}
	a.persist = store
	firstStarted, releaseFirst := make(chan struct{}), make(chan struct{})
	firstResult, secondResult := make(chan error, 1), make(chan error, 1)
	requests := 0
	a.http = &http.Client{Transport: acceleratorRoundTripper(func(req *http.Request) (*http.Response, error) {
		var body struct {
			ClientPublicKey string
			Features        map[string]bool
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			return nil, err
		}
		requests++
		if requests == 1 {
			close(firstStarted)
			<-releaseFirst // Simulate a late completion that ignores cancellation.
		} else {
			if !body.Features["SplitTCP"] {
				t.Error("unexpected initial feature setting")
			}
			store.prefs[protonAcceleratorPrefKey] = "false"
		}
		data, _ := json.Marshal(map[string]any{"Code": 1000, "Certificate": body.ClientPublicKey})
		return acceleratorResponse(200, string(data)), nil
	})}
	connect := func(attempt *protonConnectAttempt) error { return connectToLogical(attempt, ls, dom) }
	go func() { firstResult <- runProtonConnect(connect) }()
	select {
	case <-firstStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("first request did not start")
	}
	go func() { secondResult <- runProtonConnect(connect) }()
	select {
	case req := <-onProtonConnect:
		public, err := req.params.keys.PublicKeyPKIXBase64()
		if err != nil || public != req.params.certPEM {
			t.Error("certificate and tunnel keypair belong to different attempts")
		}
		if req.params.accelerator == nil || !*req.params.accelerator {
			t.Error("agent lost the setting used by its certificate")
		}
		req.reply <- nil
	case <-time.After(3 * time.Second):
		t.Error("replacement did not reach backend")
	}
	waitProtonConnectionResult(t, secondResult)
	close(releaseFirst)
	waitProtonConnectionResult(t, firstResult)
	select {
	case <-onProtonConnect:
		t.Fatal("retired request reached backend")
	default:
	}
}

func TestProtonConnectionQueuedRequestCancelled(t *testing.T) {
	_, _, _ = protonConnectionFixture(t)
	attempt := protonConnections.begin()
	done := make(chan error, 1)
	go func() {
		done <- submitProtonConnect(protonConnectRequest{params: protonConnectParams{attempt: attempt}, reply: make(chan error, 1)})
	}()
	protonConnections.stop()
	select {
	case err := <-done:
		if !errors.Is(err, attempt.ctx.Err()) {
			t.Fatalf("unexpected cancellation result: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled connect remained blocked waiting for backend")
	}
}

func TestProtonConnectionPickerSkipsUnavailablePhysicalServers(t *testing.T) {
	_, ls, dom := protonConnectionFixture(t)
	available := *ls
	available.ID, available.Score, available.Status = "available", 2, 1
	available.Servers = []connectingDomain{*dom}
	offline := *ls
	offline.ID, offline.Score, offline.Status = "offline", 1, 1
	list := &logicalsResp{LogicalServers: []logicalServer{offline, available}}
	selected, physical := pickBest(list, 0, func(*logicalServer) bool { return true })
	if selected == nil || selected.ID != "available" || physical == nil {
		t.Fatal("unusable top-scored logical hid a working server")
	}
}

func TestProtonConnectionReadinessTimeoutRestoresRoutes(t *testing.T) {
	_, _, _ = protonConnectionFixture(t)
	dev := &protonDevice{}
	r := &agentReadinessReceiver{}
	protonMgr.dev, protonMgr.receiver = dev, r
	protonMgr.enabled.Store(true)
	b := &backend{}
	b.startProtonReadyTimeout(dev)
	timer := b.protonReadyTimer
	b.startProtonReadyTimeout(dev)
	if b.protonReadyTimer != timer {
		t.Fatal("Connecting extended the deadline")
	}
	b.protonReadinessTimedOut()
	if protonMgr.enabled.Load() || protonMgr.currentDevice() != nil || b.protonReadyTimer != nil || r.errors != 1 {
		t.Fatal("readiness failure left capture/device active or omitted error")
	}
	if len(r.states) != 2 || r.states[0] != "Disconnecting" || r.states[1] != "Disconnected" {
		t.Fatal("failed connection did not use route restoration lifecycle")
	}
}

func TestProtonConnectionRetiredTimeoutIsIgnored(t *testing.T) {
	_, _, _ = protonConnectionFixture(t)
	retired, current := &protonDevice{}, &protonDevice{}
	protonMgr.dev = current
	protonMgr.enabled.Store(true)
	b := &backend{}
	b.startProtonReadyTimeout(retired)
	b.protonReadinessTimedOut()
	if protonMgr.currentDevice() != current || !protonMgr.enabled.Load() {
		t.Fatal("retired timeout disconnected replacement")
	}
}

func TestProtonConnectionHandshakeFailureRestoresRoutes(t *testing.T) {
	_, _, _ = protonConnectionFixture(t)
	dev := &protonDevice{}
	r := &agentReadinessReceiver{}
	protonMgr.dev, protonMgr.receiver = dev, r
	protonMgr.enabled.Store(true)
	protonMgr.ready.Store(true)
	b := &backend{}
	b.handshakeFinished(protonHandshakeResult{dev: dev, err: errors.New("test handshake failed")})
	if protonMgr.enabled.Load() || protonMgr.ready.Load() || protonMgr.currentDevice() != nil || r.errors != 1 {
		t.Fatal("failed handshake left dead capture active")
	}
}

func TestProtonConnectionFullVPNStopRetiresPreparationAndDevice(t *testing.T) {
	_, _, _ = protonConnectionFixture(t)
	attempt := protonConnections.begin()
	protonMgr.dev = &protonDevice{}
	protonMgr.enabled.Store(true)
	protonMgr.ready.Store(true)
	b := &backend{devices: newTUNDevices()}
	defer b.devices.Close()
	b.startProtonReadyTimeout(protonMgr.dev)
	b.CloseTUNs()
	if attempt.ctx.Err() == nil || protonMgr.currentDevice() != nil || protonMgr.enabled.Load() || protonMgr.ready.Load() || b.protonReadyTimer != nil {
		t.Fatal("full VPN stop left a connection/preparation alive")
	}
}

func TestProtonConnectionKeepCurrentOrdersPendingStop(t *testing.T) {
	_, ls, _ := protonConnectionFixture(t)
	oldService := vpnService.service
	vpnService.service = &protonConnectionVPNService{}
	t.Cleanup(func() { vpnService.service = oldService })
	old := protonConnections.begin()
	protonMgr.connectAttemptID = old.id
	protonMgr.curLogicalID = ls.ID
	protonMgr.enabled.Store(true)
	protonMgr.ready.Store(true)
	protonConnections.stop()
	newAction := protonConnections.begin()
	b := &backend{lastCfg: &router.Config{LocalAddrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}}
	if err := b.protonConnect(protonConnectParams{attempt: newAction, keepCurrentLogicalID: ls.ID}); err != nil {
		t.Fatal(err)
	}
	if protonConnections.shouldStop(protonMgr.connectAttemptID) {
		t.Fatal("pending earlier stop can override the later fastest-server action")
	}
	protonMgr.ready.Store(false)
	if err := b.protonConnect(protonConnectParams{attempt: newAction, keepCurrentLogicalID: ls.ID}); !errors.Is(err, errProtonConnectionChanged) {
		t.Fatal("unready tunnel was reported connected by a no-op action")
	}
}

type protonConnectionNetworkContext struct {
	AppContext
	info string
}

func (c *protonConnectionNetworkContext) GetUnderlyingNetworkInfo() string { return c.info }

type protonConnectionVPNService struct{ IPNService }

func (*protonConnectionVPNService) Protect(int32) bool { return true }

func TestProtonConnectionRebindOnlyOnNetworkChange(t *testing.T) {
	_, _, _ = protonConnectionFixture(t)
	oldService := vpnService.service
	vpnService.service = &protonConnectionVPNService{}
	t.Cleanup(func() { vpnService.service = oldService })
	private, _ := protonTestKey(t)
	_, public := protonTestKey(t)
	dev := protonTestDevice(t, protonConfig{privateKeyHex: private, serverPubHex: public, endpoint: "127.0.0.1:9"})
	protonMgr.dev = dev
	ctx := &protonConnectionNetworkContext{info: `{"key":"wifi-network-1","ipv4":false}`}
	b := &backend{appCtx: ctx, lastCfg: &router.Config{}}
	bind := dev.dev.Bind().(*protonProtectedBind)
	originalProtect := bind.protect
	rebinds := 0
	bind.protect = func(open conn.Bind) error { rebinds++; return originalProtect(open) }
	b.startProtonUnderlayProbe(false)
	b.startProtonUnderlayProbe(false)
	b.startProtonUnderlayProbe(true) // An IPv6 reachability recheck is not a network switch.
	if rebinds != 1 {
		t.Fatalf("unchanged network caused %d rebinds", rebinds)
	}
	ctx.info = `{"key":"mobile-network-2","ipv4":false}`
	b.startProtonUnderlayProbe(false)
	if rebinds != 2 {
		t.Fatal("real network change did not rebind")
	}
	ctx.info = `{"key":"","ipv4":false}`
	b.startProtonUnderlayProbe(false)
	ctx.info = `{"key":"mobile-network-2","ipv4":false}`
	b.startProtonUnderlayProbe(false)
	if rebinds != 3 {
		t.Fatal("network loss and restoration did not rebind")
	}
}
