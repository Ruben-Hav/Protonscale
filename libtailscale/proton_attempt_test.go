// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package libtailscale

import (
	"sync"
	"testing"
)

func TestProtonAttemptsRetireOlderActions(t *testing.T) {
	c := &protonConnectionControl{}
	first := c.begin()
	second := c.begin()
	if first.ctx.Err() == nil || second.ctx.Err() != nil {
		t.Fatal("new connect did not retire only the older preparation")
	}
	c.stop()
	if second.ctx.Err() == nil || !c.shouldStop(first.id) || !c.shouldStop(second.id) {
		t.Fatal("disconnect did not cancel preparation and retire the older device")
	}
	third := c.begin()
	if third.ctx.Err() != nil || c.shouldStop(third.id) {
		t.Fatal("delayed disconnect would tear down the subsequent connection")
	}
	c.stop()
	if !c.shouldStop(third.id) {
		t.Fatal("second disconnect was lost")
	}
}

func TestProtonAttemptsConcurrentCancellation(t *testing.T) {
	c := &protonConnectionControl{}
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { c.begin(); c.stop() })
	}
	wg.Wait()
	last := c.begin()
	if last.ctx.Err() != nil || c.shouldStop(last.id) {
		t.Fatal("latest connect was retired by an earlier stop")
	}
	c.stop()
	if last.ctx.Err() == nil {
		t.Fatal("latest connection survived stop")
	}
}
