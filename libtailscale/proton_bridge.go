// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Bridge between the Kotlin control plane and the Go data plane for ProtonVPN.
//
// The account connection functions in proton_login_bridge.go own the API
// preparation and keep each certificate with its own ephemeral keypair. Kotlin
// drives them from background threads. The legacy low-level bridge also exposes:
//
//   1. ProtonGenerateKey()  -> Go makes an ed25519 keypair, returns the PKIX
//      base64 public key. Kotlin sends it as ClientPublicKey to the cert API.
//   2. (Kotlin requests the cert and picks a server.)
//   3. ProtonConnect(...)   -> Go builds the Proton wireguard-go device + local
//      agent and installs the split-tunnel demux.
//   4. ProtonDisconnect()   -> Go tears it all down.
//
// Connection lifecycle work runs on the existing runBackend select loop (see
// backend.go) so it is serialized with updateTUN and never races it.

package libtailscale

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	agent "github.com/ProtonVPN/go-vpn-lib/localAgent"
	"github.com/gaissmai/bart"
)

// ProtonStatusReceiver is implemented in Kotlin to receive Proton connection
// state changes and errors (for the UI status line).
type ProtonStatusReceiver interface {
	OnProtonState(state string)
	OnProtonError(code int, description string)
}

// default routes used to capture all traffic into the TUN when Proton is on.
var (
	defaultRoute4 = netip.MustParsePrefix("0.0.0.0/0")
	defaultRoute6 = netip.MustParsePrefix("::/0")
)

// protonExcludedPrefixes are kept OFF the Proton tunnel and stay on the local
// network: RFC1918 private ranges, link-local, and multicast. Without this, LAN
// traffic gets captured by the 0/0 route and black-holed through Proton.
// NOTE: a Tailscale subnet route overlapping these ranges still wins, because
// the demux checks the tailnet table first; but such traffic is also excluded
// from the TUN here, so subnet routes into RFC1918 are a known limitation.
var protonExcludedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"), // v4 link-local
	netip.MustParsePrefix("224.0.0.0/4"),    // v4 multicast
	netip.MustParsePrefix("fe80::/10"),      // v6 link-local
	netip.MustParsePrefix("ff00::/8"),       // v6 multicast
}

// protonManager holds all ProtonVPN data-plane state. Single global instance.
type protonManager struct {
	mu       sync.Mutex
	keys     *protonKeys
	receiver ProtonStatusReceiver

	enabled atomic.Bool // demux installed + default route captured
	ready   atomic.Bool // forward non-tailnet to Proton (false = fail-closed drop)

	tun   *protonTUN    // persistent across reconfigures
	dev   *protonDevice // current data-plane device
	agent *protonAgent  // current local-agent connection
	cfg   protonConfig

	// Agent callbacks enqueue events without waiting on the backend loop.
	// Closing an agent can invoke callbacks synchronously on that loop.
	agentEvents      []protonAgentEvent // guarded by mu; drained on runBackend
	agentGeneration  uint64             // backend loop only; retires pending Android waits
	connectAttemptID uint64             // backend loop only; orders connect and stop actions
	agentState       string             // backend loop only; last state of the current agent
	reconnecting     bool               // backend loop only; report "Connecting", not each agent state

	// Proton-assigned client tunnel addresses (from the .conf [Interface]
	// Address), used to SNAT outbound traffic into the Proton tunnel.
	protonV4, protonV6 netip.Addr
	agentAddr          netip.Addr

	// tailnetTable holds the current tailnet prefixes for the demux; curDemux
	// is the live demux so its table can be updated in place on reconfigure.
	tailnetTable atomic.Pointer[bart.Lite]
	curDemux     atomic.Pointer[demuxRouter]

	// customDNS, when set, replaces the VpnService DNS servers while Proton is
	// enabled (routed through the tunnel). nil/empty means normal DNS.
	customDNS atomic.Pointer[[]netip.Addr]

	// curLogicalID / curCountry identify the currently-connected Proton logical
	// server and its exit country, for the "fastest" quick actions. curServerName
	// / curServerLoad / curEntryIP are shown in the UI and used by the latency
	// probe. All guarded by mu.
	curLogicalID  string
	curCountry    string
	curRoute      protonRoute
	curServerName string
	curServerLoad int
	curEntryIP    string

	// lastLogicalID is the server we were most recently connected to (captured on
	// disconnect), so the Exit-node tile can connect to a *different* server next
	// time ("never the previous server").
	lastLogicalID string
}

var protonMgr = &protonManager{}

// currentConn returns the connected logical server ID and exit country (empty
// when not connected via the dynamic path).
func (m *protonManager) currentConn() (logicalID, country string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.curLogicalID, m.curCountry
}

// currentRoute returns how the connected server is reached.
func (m *protonManager) currentRoute() protonRoute {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.curRoute
}

// currentServerInfo returns the connected server's display name, exit country,
// and (connect-time) load percentage.
func (m *protonManager) currentServerInfo() (name, country string, load int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.curServerName, m.curCountry, m.curServerLoad
}

// currentEntryIP returns the WireGuard entry IP of the connected server (for the
// latency probe), or "" when not connected.
func (m *protonManager) currentEntryIP() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.curEntryIP
}

// lastConnLogicalID returns the most recently connected server's logical ID, so
// the next connect can avoid reconnecting to the same node.
func (m *protonManager) lastConnLogicalID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastLogicalID
}

func (m *protonManager) clearCurrentConn() {
	m.mu.Lock()
	if m.curLogicalID != "" {
		m.lastLogicalID = m.curLogicalID
	}
	m.curLogicalID = ""
	m.curCountry = ""
	m.curRoute = protonRoute{}
	m.curServerName = ""
	m.curServerLoad = 0
	m.curEntryIP = ""
	m.mu.Unlock()
}

// protonConnectParams carries everything ProtonConnect needs to bring up a tunnel.
type protonConnectParams struct {
	keepCurrentLogicalID  string // backend-checked no-op for a fastest-server action
	attempt               *protonConnectAttempt
	keys                  *protonKeys // immutable keypair belonging to this certificate request
	accelerator           *bool       // setting captured with the certificate request
	serverPublicKeyBase64 string
	endpoint              string // "ip:port"
	certPEM               string // from POST /vpn/v1/certificate
	certExpires           time.Time
	agentHost             string // local-agent host inside the tunnel
	agentCAsPEM           string // local-agent CA bundle
	agentServerName       string // local-agent TLS server name
	keepalive             int

	// logicalID / country / serverName / serverLoad identify the Proton logical
	// server being connected, recorded on success for the "fastest" actions and
	// the connected-server UI.
	logicalID  string
	country    string
	route      protonRoute
	serverName string
	serverLoad int

	// manualPrivateKeyB64, when set, is a raw WireGuard private key (base64) used
	// instead of the dynamically generated key. Set by ProtonConnectManual for
	// testing the data plane from a downloaded .conf; no cert/agent is started.
	manualPrivateKeyB64 string

	// clientAddresses is the .conf [Interface] Address value, e.g.
	// "10.2.0.2/32" or "10.2.0.2/32,fd00::2/128". Used to SNAT into the tunnel.
	clientAddresses string
}

type protonConnectRequest struct {
	params protonConnectParams
	reply  chan error
}

type protonHandshakeResult struct {
	dev *protonDevice
	err error
}

type protonAgentEvent struct {
	dev          *protonDevice
	state        string
	code         int
	description  string
	networkReady bool
	generation   uint64
}

var (
	onProtonConnect    = make(chan protonConnectRequest)
	onProtonDisconnect = make(chan struct{}, 1)
	onProtonReceiver   = make(chan ProtonStatusReceiver, 1)
	onProtonRefresh    = make(chan struct{}, 1) // re-apply the TUN (e.g. custom DNS changed)
	onProtonHandshake  = make(chan protonHandshakeResult, 1)
	onProtonAgent      = make(chan struct{}, 1)
)

// --- Exported gomobile bridge functions (callable from Kotlin) ---

// ProtonGenerateKey generates an ephemeral ed25519 keypair and returns its PKIX
// base64 public key for the certificate request.
func ProtonGenerateKey() (string, error) {
	keys, err := newProtonKeys()
	if err != nil {
		return "", err
	}
	pub, err := keys.PublicKeyPKIXBase64()
	if err != nil {
		return "", err
	}
	protonMgr.mu.Lock()
	protonMgr.keys = keys
	protonMgr.mu.Unlock()
	return pub, nil
}

// ProtonConnect brings up the ProtonVPN tunnel to the given server and starts
// the local agent. Blocks until the data-plane device is up (or errors).
func ProtonConnect(serverPublicKeyBase64, endpoint, certPEM, agentHost, agentCAsPEM, agentServerName string, keepalive int) error {
	return runProtonConnect(func(attempt *protonConnectAttempt) error {
		protonMgr.mu.Lock()
		keys := protonMgr.keys
		protonMgr.mu.Unlock()
		req := protonConnectRequest{
			params: protonConnectParams{
				attempt:               attempt,
				keys:                  keys,
				serverPublicKeyBase64: serverPublicKeyBase64,
				endpoint:              endpoint,
				certPEM:               certPEM,
				agentHost:             agentHost,
				agentCAsPEM:           agentCAsPEM,
				agentServerName:       agentServerName,
				keepalive:             keepalive,
			},
			reply: make(chan error, 1),
		}
		return submitProtonConnect(req)
	})
}

// ProtonConnectManual brings up the Proton tunnel from raw WireGuard parameters
// (e.g. a ProtonVPN .conf downloaded from the account dashboard), bypassing
// login/certificate/local-agent. Intended for validating the split-tunnel data
// plane on-device. privateKeyBase64 and serverPublicKeyBase64 are standard
// WireGuard base64 keys; endpoint is "ip:port".
func ProtonConnectManual(privateKeyBase64, serverPublicKeyBase64, endpoint, clientAddresses string) error {
	return runProtonConnect(func(attempt *protonConnectAttempt) error {
		req := protonConnectRequest{
			params: protonConnectParams{
				attempt:               attempt,
				serverPublicKeyBase64: serverPublicKeyBase64,
				endpoint:              endpoint,
				manualPrivateKeyB64:   privateKeyBase64,
				clientAddresses:       clientAddresses,
			},
			reply: make(chan error, 1),
		}
		return submitProtonConnect(req)
	})
}

func submitProtonConnect(req protonConnectRequest) error {
	select {
	case <-req.params.attempt.ctx.Done():
		return req.params.attempt.ctx.Err()
	case onProtonConnect <- req:
	}
	select {
	case <-req.params.attempt.ctx.Done():
		return req.params.attempt.ctx.Err()
	case err := <-req.reply:
		return err
	}
}

// ProtonDisconnect tears down the ProtonVPN tunnel; non-tailnet traffic returns
// to the device's normal internet path.
func ProtonDisconnect() {
	protonConnections.stop()
	select {
	case onProtonDisconnect <- struct{}{}:
	default:
	}
}

// SetProtonStatusReceiver registers the Kotlin callback for state/error events.
func SetProtonStatusReceiver(r ProtonStatusReceiver) {
	select {
	case onProtonReceiver <- r:
	default:
		<-onProtonReceiver
		onProtonReceiver <- r
	}
}

// --- Backend-side lifecycle (run on the runBackend select loop) ---

func (b *backend) protonConnect(p protonConnectParams) (err error) {
	if p.attempt == nil || p.attempt.ctx.Err() != nil {
		return errors.New("proton: connection request cancelled")
	}
	if vpnService.service == nil || b.lastCfg == nil || len(b.lastCfg.LocalAddrs) == 0 {
		return errors.New("proton: start Tailscale before connecting Proton")
	}
	if p.keepCurrentLogicalID != "" {
		id, _ := protonMgr.currentConn()
		if id != p.keepCurrentLogicalID || !protonMgr.ready.Load() || !protonMgr.enabled.Load() {
			return errProtonConnectionChanged
		}
		protonMgr.connectAttemptID = p.attempt.id
		protonMgr.notifyState("Connected")
		return nil
	}
	started := false
	// A ProtonVPN failure must never crash the Tailscale backend (this runs on
	// the runBackend loop). Convert any panic into an error.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("proton: connect panicked: %v\n%s", r, debug.Stack())
			err = fmt.Errorf("proton: internal error: %v", r)
		}
		if started && (err != nil || p.attempt.ctx.Err() != nil) {
			if p.attempt.recovery {
				// Stay fail-closed: the reconnect loop tries again, and a
				// pending user action closes or replaces the connection.
				protonMgr.teardownDevice()
			} else {
				b.protonDisconnect()
			}
		}
	}()

	manual := p.manualPrivateKeyB64 != ""
	log.Printf("proton: protonConnect(manual=%v, endpoint=%s)", manual, p.endpoint)

	keys := p.keys

	var privHex string
	if manual {
		h, err := wgKeyB64ToHex(p.manualPrivateKeyB64)
		if err != nil {
			return err
		}
		privHex = h
	} else {
		if keys == nil {
			return errors.New("proton: no key generated; call ProtonGenerateKey first")
		}
		privHex = keys.X25519PrivateHex()
	}

	v4, v6 := parseClientAddrs(p.clientAddresses)
	agentAddr, _ := netip.ParseAddr(hostOnly(p.agentHost))

	serverHex, err := serverPublicHexFromBase64(p.serverPublicKeyBase64)
	if err != nil {
		return err
	}
	cfg := protonConfig{
		privateKeyHex: privHex,
		serverPubHex:  serverHex,
		endpoint:      p.endpoint,
		keepalive:     p.keepalive,
	}

	// Idempotency guard: if we're already up on exactly this config, don't tear
	// down and rebuild (that churn unprotects the socket and breaks traffic).
	protonMgr.mu.Lock()
	alreadyUp := protonMgr.dev != nil && protonMgr.cfg == cfg && protonMgr.protonV4 == v4 && protonMgr.protonV6 == v6 && protonMgr.agentAddr == agentAddr
	protonMgr.mu.Unlock()
	if alreadyUp {
		protonMgr.connectAttemptID = p.attempt.id
		log.Printf("proton: already connected to this config; ignoring duplicate connect")
		return nil
	}

	// Stop forwarding while replacing the device. Each WireGuard device owns
	// a fresh TUN; only Android VpnService reconfigures reuse that live TUN.
	b.cancelProtonDisconnect()
	b.cancelProtonReadyTimeout()
	protonMgr.connectAttemptID = p.attempt.id
	started = true
	if !p.attempt.recovery {
		b.resetProtonRecovery()
	}
	protonMgr.agentState = ""
	protonMgr.ready.Store(false)
	protonMgr.teardownDevice()
	protonMgr.protonV4, protonMgr.protonV6, protonMgr.agentAddr = v4, v6, agentAddr
	log.Printf("proton: client addrs v4=%v v6=%v", v4, v6)

	protonMgr.enabled.Store(true)

	dev, err := newProtonDevice(defaultMTU, cfg)
	if err != nil {
		return err
	}
	protonMgr.mu.Lock()
	protonMgr.dev = dev
	protonMgr.tun = dev.tun
	protonMgr.cfg = cfg
	protonMgr.curLogicalID = p.logicalID
	protonMgr.curCountry = p.country
	protonMgr.curRoute = p.route
	protonMgr.curServerName = p.serverName
	protonMgr.curServerLoad = p.serverLoad
	protonMgr.curEntryIP = hostOnly(p.endpoint)
	protonMgr.mu.Unlock()
	b.protonInstalled(p)

	// Re-run updateTUN to install the demux and capture the default route.
	if err := b.refreshTUN(); err != nil {
		return fmt.Errorf("proton: configure VPN routes: %w", err)
	}
	if err := p.attempt.ctx.Err(); err != nil {
		return err
	}

	// Only the explicit in-tunnel control address is available before the
	// agent confirms readiness. A WireGuard handshake alone does not mean
	// the server has authorized normal TLS traffic for this client yet.
	willStartAgent := !manual && p.certPEM != "" && p.agentHost != ""
	protonMgr.ready.Store(!willStartAgent)
	protonMgr.notifyState("Connecting")

	// Start the in-tunnel local agent (v1 scope) when an agent host is provided.
	if willStartAgent {
		ag, aerr := newProtonAgent(protonAgentParams{
			clientCertPEM:  p.certPEM,
			clientKeyPEM:   keys.Ed25519PrivatePEM(),
			serverCAsPEM:   p.agentCAsPEM,
			host:           p.agentHost,
			certServerName: p.agentServerName,
			accelerator:    p.accelerator,
		}, protonMgr.agentCallbacks(dev), true)
		if aerr != nil {
			log.Printf("proton: local agent start failed: %v", aerr)
			return fmt.Errorf("proton: local agent start: %w", aerr)
		} else {
			protonMgr.mu.Lock()
			protonMgr.agent = ag
			protonMgr.mu.Unlock()
		}
	} else {
		go func() {
			result := protonHandshakeResult{dev: dev, err: dev.waitForHandshake(15 * time.Second)}
			select {
			case onProtonHandshake <- result:
			case <-dev.tun.closeCh:
			}
		}()
	}
	b.startProtonReadyTimeout(dev)
	return nil
}

// currentDevice and currentAgent return the live device/agent under lock, for
// access from other goroutines (e.g. NetworkChanged).
func (m *protonManager) currentDevice() *protonDevice {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dev
}

func (m *protonManager) currentAgent() *protonAgent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.agent
}

func (b *backend) protonDisconnect() {
	b.resetProtonRecovery()
	b.cancelProtonReadyTimeout()
	b.cancelProtonDisconnect()
	b.protonDisconnectPending = true
	protonMgr.enabled.Store(false)
	protonMgr.ready.Store(false)
	protonMgr.clearCurrentConn()
	protonMgr.notifyState("Disconnecting")
	protonMgr.teardownDevice()
	// Re-run updateTUN to drop the demux + default route (back to tailnet-only).
	// A failed establish leaves the old default routes active, so do not report
	// Disconnected until they are removed. Preserve tailnet access while retrying.
	b.restoreAfterProtonDisconnect()
	requestProtonUnderlayCheck(true)
}

func (b *backend) protonDisconnectRetryChan() <-chan time.Time {
	if b.protonDisconnectTimer != nil {
		return b.protonDisconnectTimer.C
	}
	return nil
}

func (b *backend) cancelProtonDisconnect() {
	if b.protonDisconnectTimer != nil {
		b.protonDisconnectTimer.Stop()
		b.protonDisconnectTimer = nil
	}
	b.protonDisconnectPending = false
	b.protonDisconnectAttempts = 0
}

func (b *backend) restoreAfterProtonDisconnect() {
	if !b.protonDisconnectPending {
		return
	}
	b.protonDisconnectAttempts++
	if err := b.refreshTUN(); err != nil {
		// Back off from 250 ms to 4 seconds. The backend loop stays available
		// for reconnect, network changes, and the user's full VPN stop action.
		delay := 250 * time.Millisecond << min(b.protonDisconnectAttempts-1, 4)
		log.Printf("proton: restoring tailnet-only routes failed (attempt %d); retrying in %v: %v", b.protonDisconnectAttempts, delay, err)
		if b.protonDisconnectAttempts == 3 {
			protonMgr.notifyError(0, "Restoring internet access failed; retrying automatically")
		}
		if b.protonDisconnectTimer != nil {
			b.protonDisconnectTimer.Stop()
		}
		b.protonDisconnectTimer = time.NewTimer(delay)
		return
	}
	log.Printf("proton: tailnet-only routes restored after %d attempt(s)", b.protonDisconnectAttempts)
	b.cancelProtonDisconnect()
	protonMgr.notifyState("Disconnected")
}

// refreshTUN re-applies the last router/DNS config so updateTUN picks up the
// new Proton enabled/disabled state (installing or removing the demux and the
// captured default route).
func (b *backend) refreshTUN() error {
	if b.lastCfg == nil || vpnService.service == nil {
		return nil
	}
	if b.applyTUN != nil {
		return b.applyTUN()
	}
	return b.updateTUN(b.lastCfg, b.lastDNSCfg)
}

// teardownDevice closes the current agent, device, and device-owned TUN.
func (m *protonManager) teardownDevice() {
	m.mu.Lock()
	m.ready.Store(false)
	ag, dev := m.agent, m.dev
	m.agent, m.dev = nil, nil
	m.tun = nil
	m.mu.Unlock()
	if ag != nil {
		ag.Close()
	}
	if dev != nil {
		dev.Close()
	}
}

// handshakeFinished runs on the backend loop so a replaced device can never
// overwrite the new connection's state with a late success or timeout.
func (b *backend) handshakeFinished(result protonHandshakeResult) {
	m := protonMgr
	if m.currentDevice() != result.dev || !m.enabled.Load() {
		return
	}
	if result.err != nil {
		log.Printf("proton: connection failed: %v", result.err)
		b.protonDisconnect()
		m.notifyError(0, result.err.Error())
		return
	}
	log.Printf("proton: WireGuard handshake complete")
	b.cancelProtonReadyTimeout()
	b.protonConnectionReady()
	m.notifyState("Connected")
}

// Authentication, feature acknowledgement and later agent reconnection are
// bounded. Repeated Connecting callbacks cannot extend the same deadline.
const protonReadyTimeout = 30 * time.Second

// Without a network the deadline would only measure how long that lasts, so it
// starts when the network returns; see protonNetworkChanged.
func (b *backend) startProtonReadyTimeout(dev *protonDevice) {
	if b.protonReadyTimer == nil && !b.protonOffline() {
		b.protonReadyDevice = dev
		b.protonReadyStarted = b.protonRecovery.clock()
		b.protonReadyTimer = time.NewTimer(protonReadyTimeout)
	}
}

func (b *backend) cancelProtonReadyTimeout() {
	if b.protonReadyTimer != nil {
		b.protonReadyTimer.Stop()
	}
	b.protonReadyTimer, b.protonReadyDevice, b.protonReadyStarted = nil, nil, time.Time{}
}

func (b *backend) protonReadyTimeoutChan() <-chan time.Time {
	if b.protonReadyTimer != nil {
		return b.protonReadyTimer.C
	}
	return nil
}

func (b *backend) protonReadinessTimedOut() {
	dev, started := b.protonReadyDevice, b.protonReadyStarted
	b.cancelProtonReadyTimeout()
	if dev == nil || dev != protonMgr.currentDevice() || !protonMgr.enabled.Load() {
		return
	}
	if b.protonRecovery.established && b.protonRecovery.sleptSince(started, protonReadyTimeout) {
		b.startProtonReadyTimeout(dev)
		b.checkProtonHealth()
		return
	}
	if b.recoverProton("not ready within 30 seconds") {
		return
	}
	b.protonDisconnect()
	protonMgr.notifyError(0, "Proton connection did not become ready within 30 seconds; disconnected")
}

// agentCallbacks maps local-agent events to readiness + UI notifications.
func (m *protonManager) agentCallbacks(dev *protonDevice) protonAgentCallbacks {
	return protonAgentCallbacks{
		onState: func(state string) {
			m.enqueueAgentEvent(protonAgentEvent{dev: dev, state: state})
		},
		onError: func(code int, desc string) {
			m.enqueueAgentEvent(protonAgentEvent{dev: dev, code: code, description: desc})
		},
	}
}

func (m *protonManager) enqueueAgentEvent(event protonAgentEvent) {
	m.mu.Lock()
	if m.dev != event.dev || !m.enabled.Load() {
		m.mu.Unlock()
		return
	}
	m.agentEvents = append(m.agentEvents, event)
	m.mu.Unlock()
	select {
	case onProtonAgent <- struct{}{}:
	default:
	}
}

// handleAgentEvents runs on the same backend loop as connect/disconnect. A
// retired connection's callbacks cannot re-open forwarding or report Connected
// over a replacement connection or pending route restoration.
func (m *protonManager) handleAgentEvents(waitForNetwork func()) {
	m.mu.Lock()
	events := m.agentEvents
	m.agentEvents = nil
	m.mu.Unlock()
	for _, event := range events {
		if m.currentDevice() != event.dev || !m.enabled.Load() {
			continue
		}
		if event.state != "" {
			if event.networkReady {
				if event.generation == m.agentGeneration && m.ready.Load() {
					m.notifyState(event.state)
				}
				continue
			}
			m.agentGeneration++
			m.agentState = event.state
			m.ready.Store(event.state == agent.Constants().StateConnected)
			if m.ready.Load() && waitForNetwork != nil {
				generation := m.agentGeneration
				// Forwarding permits Android's own validation probes now that
				// Proton has authenticated the tunnel. Publish Connected after
				// Android acknowledges it, bounded to the official 500 ms wait.
				go func() {
					waitForNetwork()
					m.enqueueAgentEvent(protonAgentEvent{dev: event.dev, state: event.state, networkReady: true, generation: generation})
				}()
			} else if m.reconnecting && !m.ready.Load() {
				m.notifyState("Connecting")
			} else {
				m.notifyState(event.state)
			}
		} else {
			m.notifyError(event.code, event.description)
		}
	}
}

func (m *protonManager) notifyState(state string) {
	m.mu.Lock()
	r := m.receiver
	m.mu.Unlock()
	if r != nil {
		r.OnProtonState(state)
	}
}

func (m *protonManager) notifyError(code int, desc string) {
	m.mu.Lock()
	r := m.receiver
	m.mu.Unlock()
	if r != nil {
		r.OnProtonError(code, desc)
	}
}
