// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Automatic recovery of an established Proton connection. A connection that was
// working and then dies (sleep, an expired certificate, a dead server, a lost
// network) is replaced by a new one instead of being closed. Until that works,
// or the user disconnects, the default route stays captured and non-tailnet
// traffic stays blocked, so nothing leaves the phone outside Proton.

package libtailscale

import (
	"errors"
	"fmt"
	"log"
	"maps"
	"time"

	agent "github.com/ProtonVPN/go-vpn-lib/localAgent"
)

const (
	protonHealthInterval = 30 * time.Second

	// WireGuard renegotiates every two minutes while it runs, and the server
	// drops a session after three. An older handshake means the phone slept:
	// Go's timers stop during sleep, so WireGuard itself does not notice.
	protonStaleHandshake = 160 * time.Second

	// Long enough for three handshake tries, which WireGuard sends 5 s apart.
	protonRefreshTimeout = 12 * time.Second

	protonCertRenewBefore = 5 * time.Minute

	protonReconnectMaxDelay = 5 * time.Minute

	// An attempt that is still busy after this long when the phone wakes up was
	// most likely interrupted by the sleep, and would only run into timeouts.
	protonAttemptStuck = 5 * time.Second
)

var onProtonReconnect = make(chan protonReconnectResult, 1)

// protonRecovery is owned by the runBackend loop. The zero value is idle.
type protonRecovery struct {
	// established is set once the current connection has carried traffic. A first
	// connection that never worked is still closed and reported to the user.
	established bool
	country     string
	route       protonRoute
	certExpires time.Time // zero when unknown

	active     bool // a replacement connection is wanted
	renewing   bool // active, but the current connection still works
	running    bool // an attempt is preparing or installing a replacement
	waiting    bool // between attempts: on retryTimer, or on a network
	attempts   int
	generation uint64
	attempt    *protonConnectAttempt
	startedAt  time.Time // of attempt
	retryTimer *time.Timer
	tried      map[string]bool // logical IDs and entry IPs that failed
	lostDevice *protonDevice   // kept until it is replaced, in case it comes back

	healthTimer      *time.Timer
	refreshTimer     *time.Timer
	refreshDevice    *protonDevice
	refreshStarted   time.Time
	refreshHandshake time.Time // the last handshake before the refresh

	now func() time.Time // nil uses time.Now; deterministic tests only
}

// clock returns wall-clock time. Unlike Go's monotonic clock it counts sleep.
func (r *protonRecovery) clock() time.Time {
	if r.now != nil {
		return r.now().Round(0)
	}
	return time.Now().Round(0)
}

func protonTimerChan(t *time.Timer) <-chan time.Time {
	if t == nil {
		return nil
	}
	return t.C
}

func stopProtonTimer(t **time.Timer) {
	if *t != nil {
		(*t).Stop()
		*t = nil
	}
}

// ProtonDeviceWoke tells the backend that the phone was just woken up. It never
// blocks, so Android can call it from a broadcast receiver.
func ProtonDeviceWoke() { requestProtonRecheck() }

// protonOffline reports whether Android has no physical network at all.
func (b *backend) protonOffline() bool {
	return b.protonUnderlayStarted && b.protonUnderlayKey == ""
}

// resetProtonRecovery forgets the connection: the user disconnected, stopped
// the VPN, or chose another connection.
func (b *backend) resetProtonRecovery() {
	r := &b.protonRecovery
	b.endProtonReconnect()
	b.cancelProtonRefresh()
	stopProtonTimer(&r.healthTimer)
	r.established, r.country, r.route, r.certExpires = false, "", protonRoute{}, time.Time{}
}

func (b *backend) endProtonReconnect() {
	r := &b.protonRecovery
	stopProtonTimer(&r.retryTimer)
	b.abandonProtonAttempt()
	r.active, r.renewing, r.waiting = false, false, false
	r.attempts, r.tried, r.lostDevice = 0, nil, nil
	protonMgr.reconnecting = false
}

// abandonProtonAttempt makes sure a running attempt can no longer install a
// connection, and that its result is ignored.
func (b *backend) abandonProtonAttempt() {
	r := &b.protonRecovery
	if r.attempt != nil {
		r.attempt.cancel()
		protonConnections.finish(r.attempt)
		r.attempt = nil
	}
	r.running = false
	r.generation++
}

// protonInstalled records what a replacement needs to know about the connection
// that protonConnect just set up.
func (b *backend) protonInstalled(p protonConnectParams) {
	r := &b.protonRecovery
	r.country, r.route = p.country, p.route
	r.certExpires = p.certExpires
	// With a wrong phone clock a new certificate can look expired. Ignore the
	// expiry then, instead of renewing forever.
	if !r.certExpires.After(r.clock().Add(2 * protonCertRenewBefore)) {
		r.certExpires = time.Time{}
	}
}

// protonConnectionReady runs when a connection starts carrying traffic.
func (b *backend) protonConnectionReady() {
	r := &b.protonRecovery
	if r.active {
		log.Printf("proton: reconnected after %d attempt(s)", r.attempts)
	}
	b.endProtonReconnect()
	r.established = true
	if r.healthTimer == nil {
		r.healthTimer = time.NewTimer(protonHealthInterval)
	}
}

// handleProtonAgentEvents applies queued local-agent events to the connection.
func (b *backend) handleProtonAgentEvents() {
	r := &b.protonRecovery
	wasReady := protonMgr.ready.Load()
	protonMgr.handleAgentEvents(func() {
		if !b.appCtx.WaitForVPNNetworkReady(500) {
			log.Printf("proton: Android VPN validation wait timed out; using authenticated agent readiness")
		}
	})
	dev := protonMgr.currentDevice()
	switch {
	case protonMgr.ready.Load():
		b.cancelProtonReadyTimeout()
		if !wasReady || !r.established {
			b.protonConnectionReady()
		}
	case dev == nil || dev == r.lostDevice:
		// Already being replaced.
	case protonAgentGaveUp(protonMgr.agentState) && b.recoverProton(protonMgr.agentState):
	default:
		b.startProtonReadyTimeout(dev)
	}
}

// protonAgentGaveUp reports states after which the agent never retries.
func protonAgentGaveUp(state string) bool {
	c := agent.Constants()
	return state == c.StateClientCertificateExpiredError ||
		state == c.StateClientCertificateUnknownCA ||
		state == c.StateServerCertificateError
}

// recoverProton replaces an established connection that stopped working. It
// reports false when that is not possible and the caller must close it instead:
// the connection never worked, comes from a .conf file, or the user logged out.
func (b *backend) recoverProton(reason string) bool {
	r := &b.protonRecovery
	if !r.established || r.country == "" || !protonMgr.enabled.Load() || !protonAPIClient.loggedIn() {
		return false
	}
	log.Printf("proton: connection lost (%s); reconnecting", reason)
	protonMgr.ready.Store(false)
	b.cancelProtonReadyTimeout()
	b.cancelProtonRefresh()
	r.lostDevice = protonMgr.currentDevice()
	if r.tried == nil {
		r.tried = map[string]bool{}
	}
	// Proton runs many logical servers on one machine. Avoid the machine too.
	if id, _ := protonMgr.currentConn(); id != "" {
		r.tried[id] = true
	}
	if ip := protonMgr.currentEntryIP(); ip != "" {
		r.tried[ip] = true
	}
	protonMgr.reconnecting = true
	protonMgr.notifyState("Connecting")
	protonMgr.notifyError(0, "Proton connection lost; reconnecting automatically")

	first := !r.active || r.renewing
	if r.renewing {
		b.abandonProtonAttempt() // It prefers the server that just failed.
	}
	r.active, r.renewing = true, false
	switch {
	case r.running:
		// protonReconnectFinished continues from here.
	case first:
		r.attempts = 0
		b.startProtonReconnect()
	default:
		b.scheduleProtonReconnect()
	}
	return true
}

// renewProton replaces a working connection whose certificate is about to
// expire. The current one keeps carrying traffic until the new one is prepared.
func (b *backend) renewProton() {
	r := &b.protonRecovery
	if r.active || r.country == "" || !protonAPIClient.loggedIn() {
		return
	}
	log.Printf("proton: certificate expires soon; renewing the connection")
	r.active, r.renewing, r.attempts = true, true, 0
	b.startProtonReconnect()
}

func protonReconnectDelay(attempts int) time.Duration {
	return min(2*time.Second<<min(max(attempts-1, 0), 8), protonReconnectMaxDelay)
}

func (b *backend) scheduleProtonReconnect() {
	r := &b.protonRecovery
	stopProtonTimer(&r.retryTimer)
	r.waiting = true
	delay := protonReconnectDelay(r.attempts)
	log.Printf("proton: next reconnect attempt in %v", delay)
	r.retryTimer = time.NewTimer(delay)
}

// startProtonReconnect prepares a replacement off the backend loop. Its connect
// request comes back through onProtonConnect like any other.
func (b *backend) startProtonReconnect() {
	r := &b.protonRecovery
	stopProtonTimer(&r.retryTimer)
	if !r.active || r.running {
		return
	}
	if b.protonOffline() {
		r.waiting = true // protonNetworkChanged resumes this.
		return
	}
	attempt := protonConnections.beginRecovery(protonMgr.connectAttemptID)
	if attempt == nil {
		// The user is connecting or disconnecting. If that fails, carry on.
		b.scheduleProtonReconnect()
		return
	}
	r.attempts++
	r.generation++
	r.attempt, r.running, r.waiting, r.startedAt = attempt, true, false, r.clock()
	if !protonMgr.ready.Load() {
		protonMgr.notifyState("Connecting")
	}
	plan := protonReconnectPlan{country: r.country, route: r.route, avoid: maps.Clone(r.tried), refetch: r.attempts == 1}
	if r.renewing && r.attempts == 1 {
		plan.prefer, _ = protonMgr.currentConn()
	}
	generation := r.generation
	go func() {
		result := protonReconnect(attempt, plan)
		result.generation = generation
		protonConnections.finish(attempt)
		onProtonReconnect <- result
	}()
}

func (b *backend) protonReconnectFinished(result protonReconnectResult) {
	r := &b.protonRecovery
	if !r.running || result.generation != r.generation {
		return
	}
	cancelled := r.attempt.ctx.Err() != nil
	r.running, r.attempt = false, nil
	if result.exhausted {
		r.tried = nil // Every server was tried; start over.
	}
	if result.err == nil && protonMgr.currentDevice() != r.lostDevice {
		// Installed. The readiness deadline decides whether to try another.
		return
	}
	if r.renewing && protonMgr.currentDevice() == nil {
		// The old connection was already closed when installing the new one failed.
		r.renewing, protonMgr.reconnecting = false, true
	}
	if result.err != nil && !cancelled {
		log.Printf("proton: reconnect attempt %d failed: %v", r.attempts, result.err)
		if !r.renewing {
			protonMgr.notifyError(0, fmt.Sprintf("Reconnecting to Proton failed, retrying: %v", result.err))
		}
		if result.serverID != "" {
			if r.tried == nil {
				r.tried = map[string]bool{}
			}
			r.tried[result.serverID] = true
		}
	}
	b.scheduleProtonReconnect()
}

// recheckProton runs when the phone wakes up, when it changes networks, or when
// a connect action of the user failed and a reconnect should continue.
func (b *backend) recheckProton(networkChanged bool) {
	r := &b.protonRecovery
	if !protonMgr.enabled.Load() || !r.established {
		return
	}
	if r.running && (networkChanged || r.clock().Sub(r.startedAt) > protonAttemptStuck) {
		b.abandonProtonAttempt()
		r.waiting = true
	}
	if r.active && r.waiting {
		r.attempts = 0
		b.startProtonReconnect()
	}
	b.checkProtonHealth()
}

// protonNetworkChanged pauses every deadline while there is no network, and
// continues immediately when one appears.
func (b *backend) protonNetworkChanged(available bool) {
	r := &b.protonRecovery
	if !available {
		b.cancelProtonReadyTimeout()
		b.cancelProtonRefresh()
		return
	}
	if !protonMgr.enabled.Load() {
		return
	}
	if dev := protonMgr.currentDevice(); dev != nil && dev != r.lostDevice && !protonMgr.ready.Load() {
		b.startProtonReadyTimeout(dev)
	}
	b.recheckProton(true)
}

func (b *backend) protonHealthTick() {
	r := &b.protonRecovery
	r.healthTimer = time.NewTimer(protonHealthInterval)
	b.checkProtonHealth()
}

// checkProtonHealth renews an expiring certificate and refreshes a session that
// the server has forgotten. A healthy connection is left alone.
func (b *backend) checkProtonHealth() {
	r := &b.protonRecovery
	dev := protonMgr.currentDevice()
	if !r.established || !protonMgr.enabled.Load() || dev == nil || b.protonOffline() || r.refreshTimer != nil {
		return
	}
	if r.active && !r.renewing {
		return
	}
	now := r.clock()
	if !r.certExpires.IsZero() && now.After(r.certExpires.Add(-protonCertRenewBefore)) {
		b.renewProton()
	}
	last := dev.lastHandshake()
	if age := now.Sub(last); age >= 0 && age < protonStaleHandshake {
		return
	}
	log.Printf("proton: session is stale after sleep or network loss; renegotiating")
	r.refreshDevice, r.refreshStarted, r.refreshHandshake = dev, now, last
	dev.Refresh()
	if ag := protonMgr.currentAgent(); ag != nil {
		ag.SetConnectivity(true) // Skips the agent's retry delay, if it is in one.
	}
	r.refreshTimer = time.NewTimer(protonRefreshTimeout)
}

func (b *backend) cancelProtonRefresh() {
	r := &b.protonRecovery
	stopProtonTimer(&r.refreshTimer)
	r.refreshDevice, r.refreshStarted, r.refreshHandshake = nil, time.Time{}, time.Time{}
}

func (b *backend) protonRefreshTimedOut() {
	r := &b.protonRecovery
	dev, started, before := r.refreshDevice, r.refreshStarted, r.refreshHandshake
	b.cancelProtonRefresh()
	if dev == nil || dev != protonMgr.currentDevice() || !protonMgr.enabled.Load() || b.protonOffline() {
		return
	}
	if !dev.lastHandshake().Equal(before) {
		log.Printf("proton: session renegotiated")
		return
	}
	if r.sleptSince(started, protonRefreshTimeout) {
		b.checkProtonHealth()
		return
	}
	b.recoverProton("no answer from the server")
}

// sleptSince reports whether a timer of length d took much longer than that in
// real time. The phone was asleep, so the server never got a fair chance.
func (r *protonRecovery) sleptSince(started time.Time, d time.Duration) bool {
	return !started.IsZero() && r.clock().Sub(started) > 2*d
}

type protonReconnectPlan struct {
	country string
	route   protonRoute
	prefer  string          // logical ID to keep if it is still online
	avoid   map[string]bool // logical IDs and entry IPs
	refetch bool            // the cached server list can predate a long sleep
}

type protonReconnectResult struct {
	generation uint64
	serverID   string
	exhausted  bool // no server was left that had not been tried
	err        error
}

// protonReconnect connects with a new key and certificate, to a different
// server in the same country where possible. It never trades Secure Core or Tor
// for a normal server.
func protonReconnect(attempt *protonConnectAttempt, plan protonReconnectPlan) (result protonReconnectResult) {
	// Idle API connections do not survive sleep. Reusing one costs a full
	// request timeout before the first real try.
	if protonAPIClient.http != nil {
		protonAPIClient.http.CloseIdleConnections()
	}
	if plan.refetch {
		protonAPIClient.logicals.invalidate()
	}
	logicals, maxTier, err := protonLogicals()
	if err != nil {
		result.err = err
		return result
	}
	ls, dom, exhausted := pickReconnectServer(logicals, maxTier, plan)
	result.exhausted = exhausted
	if dom == nil {
		result.err = errors.New("no available server in " + plan.country)
		return result
	}
	result.serverID = ls.ID
	log.Printf("proton: reconnecting to %s", ls.Name)
	result.err = connectToLogical(attempt, ls, dom)
	return result
}

func pickReconnectServer(logicals *logicalsResp, maxTier int, plan protonReconnectPlan) (ls *logicalServer, dom *connectingDomain, exhausted bool) {
	pick := func(accept func(*logicalServer, *connectingDomain) bool) (*logicalServer, *connectingDomain) {
		return pickBest(logicals, maxTier, func(l *logicalServer) bool {
			d := pickDomain(l)
			return l.ExitCountry == plan.country && l.route().sameKind(plan.route) && d != nil && d.Domain != "" && d.entryIP() != "" && accept(l, d)
		})
	}
	if plan.prefer != "" {
		if ls, dom = pick(func(l *logicalServer, _ *connectingDomain) bool { return l.ID == plan.prefer }); dom != nil {
			return ls, dom, false
		}
	}
	untried := func(l *logicalServer, d *connectingDomain) bool { return !plan.avoid[l.ID] && !plan.avoid[d.entryIP()] }
	if ls, dom = pick(func(l *logicalServer, d *connectingDomain) bool { return untried(l, d) && l.route() == plan.route }); dom != nil {
		return ls, dom, false
	}
	// Secure Core: another entry country.
	if ls, dom = pick(untried); dom != nil {
		return ls, dom, false
	}
	ls, dom = pick(func(*logicalServer, *connectingDomain) bool { return true })
	return ls, dom, true
}
