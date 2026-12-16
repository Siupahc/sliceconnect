package ui

import (
	"context"
	"sync"
)

type connState int

const (
	stateDisconnected connState = iota
	stateAuthenticating
	stateConnecting
	stateConnected
	stateDisconnecting
)

type tunnelStopper interface {
	Stop() bool
}

// connTracker guards connection lifecycle transitions with a monotonic generation ID
// so callbacks from an older cancelled or closed session can never affect a newer one.
type connTracker struct {
	mu           sync.Mutex
	gen          uint64
	state        connState
	wasConnected bool
	cancel       context.CancelFunc
	session      tunnelStopper
	doneCh       chan struct{}
}

func (t *connTracker) currentState() connState {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state
}

func (t *connTracker) isCurrent(gen uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.gen == gen && t.state != stateDisconnected && t.state != stateDisconnecting
}

func (t *connTracker) begin() (uint64, context.Context, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.state != stateDisconnected {
		return 0, nil, false
	}
	t.gen++
	ctx, cancel := context.WithCancel(context.Background())
	t.state = stateAuthenticating
	t.wasConnected = false
	t.cancel = cancel
	t.session = nil
	t.doneCh = make(chan struct{})
	return t.gen, ctx, true
}

func (t *connTracker) setState(gen uint64, st connState) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gen != gen || t.state == stateDisconnected || t.state == stateDisconnecting {
		return false
	}
	t.state = st
	if st == stateConnected {
		t.wasConnected = true
	}
	return true
}

// attachSession binds sess to generation gen. Returns false if gen is no longer active
// or is already disconnecting (caller must stop sess synchronously before finishing).
func (t *connTracker) attachSession(gen uint64, sess tunnelStopper) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gen != gen || t.state == stateDisconnected || t.state == stateDisconnecting {
		return false
	}
	t.session = sess
	return true
}

// requestStop transitions an active connection into stateDisconnecting and detaches its
// cancel/session. If already disconnecting, initiated is false and done can still be awaited.
func (t *connTracker) requestStop(onlyGen uint64) (gen uint64, cancel context.CancelFunc, sess tunnelStopper, done <-chan struct{}, initiated bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.state == stateDisconnected {
		return 0, nil, nil, nil, false
	}
	if onlyGen != 0 && t.gen != onlyGen {
		return 0, nil, nil, nil, false
	}
	if t.state == stateDisconnecting {
		return t.gen, nil, nil, t.doneCh, false
	}
	t.state = stateDisconnecting
	gen = t.gen
	cancel = t.cancel
	sess = t.session
	done = t.doneCh
	t.cancel = nil
	t.session = nil
	return gen, cancel, sess, done, true
}

// finish transitions generation gen back to stateDisconnected and closes doneCh.
// Returns (ok, wasStopping, wasConnected) on the first finish call for gen.
func (t *connTracker) finish(gen uint64) (bool, bool, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gen != gen || t.state == stateDisconnected {
		return false, false, false
	}
	wasStopping := t.state == stateDisconnecting
	wasConnected := t.wasConnected
	if t.cancel != nil {
		t.cancel()
		t.cancel = nil
	}
	t.session = nil
	t.state = stateDisconnected
	t.wasConnected = false
	if t.doneCh != nil {
		close(t.doneCh)
		t.doneCh = nil
	}
	return true, wasStopping, wasConnected
}
