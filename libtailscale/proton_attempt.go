// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package libtailscale

import (
	"context"
	"sync"
)

// A connect action owns its preparation, certificate and eventual backend
// request. A newer action or Stop retires it even while HTTP is still running.
type protonConnectAttempt struct {
	id       uint64
	ctx      context.Context
	cancel   context.CancelFunc
	recovery bool // started by the backend to replace a lost connection
}

type protonConnectionControl struct {
	mu         sync.Mutex
	next       uint64
	current    *protonConnectAttempt
	lastStopID uint64
}

func (c *protonConnectionControl) begin() *protonConnectAttempt {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != nil {
		c.current.cancel()
	}
	return c.startLocked()
}

// beginRecovery starts an automatic attempt to replace the connection installed
// by activeAttemptID. An action of the user always wins: it returns nil while
// one is in progress, or when a stop for that connection is still pending.
func (c *protonConnectionControl) beginRecovery(activeAttemptID uint64) *protonConnectAttempt {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != nil || activeAttemptID < c.lastStopID {
		return nil
	}
	a := c.startLocked()
	a.recovery = true
	return a
}

// finish records that an attempt is done, whatever its result.
func (c *protonConnectionControl) finish(a *protonConnectAttempt) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == a {
		c.current = nil
	}
}

func (c *protonConnectionControl) startLocked() *protonConnectAttempt {
	c.next++
	ctx, cancel := context.WithCancel(context.Background())
	a := &protonConnectAttempt{id: c.next, ctx: ctx, cancel: cancel}
	c.current = a
	return a
}

func (c *protonConnectionControl) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != nil {
		c.current.cancel()
		c.current = nil
	}
	c.next++
	c.lastStopID = c.next
}

// A delayed stop must close the older active device, but never a device
// installed by a connect action that began after that stop.
func (c *protonConnectionControl) shouldStop(activeAttemptID uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return activeAttemptID < c.lastStopID
}

var protonConnections = &protonConnectionControl{}

func runProtonConnect(connect func(*protonConnectAttempt) error) error {
	a := protonConnections.begin()
	err := connect(a)
	cancelled := a.ctx.Err() != nil
	protonConnections.finish(a)
	// Cancellation is an intentional newer action. Returning an error here
	// would let an old Kotlin caller overwrite the new connection's UI state.
	if cancelled {
		return nil
	}
	if err != nil {
		requestProtonRecheck()
	}
	return err
}

var onProtonRecheck = make(chan struct{}, 1)

// requestProtonRecheck asks the backend loop to look at the connection now
// instead of at its next timer. It never blocks.
func requestProtonRecheck() {
	select {
	case onProtonRecheck <- struct{}{}:
	default:
	}
}
