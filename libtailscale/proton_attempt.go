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
	id     uint64
	ctx    context.Context
	cancel context.CancelFunc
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
	// Cancellation is an intentional newer action. Returning an error here
	// would let an old Kotlin caller overwrite the new connection's UI state.
	if a.ctx.Err() != nil {
		return nil
	}
	return err
}
