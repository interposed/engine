package enforcer

import (
	"context"
	"sync"
	"time"
)

// Noop is a non-enforcing Enforcer. It records what it was asked to do and
// delivers any events pushed through Inject. It exists so the composition layer
// can be instantiated and tested on any platform (including darwin, where there
// is no kernel gate) and so unit tests can drive the portable paths without a
// kernel. It is NOT a security boundary: every action is allowed.
type Noop struct {
	mu       sync.Mutex
	ch       chan<- *Event
	preauths []PreAuth
	watched  map[uint32]bool
	egress   map[uint32]bool
	denied   map[string]bool
	allowed  map[FileID]bool
	observe  bool
	stopProt bool
	closed   bool
}

// NewNoop returns a ready Noop enforcer.
func NewNoop() *Noop {
	return &Noop{
		watched: map[uint32]bool{},
		egress:  map[uint32]bool{},
		denied:  map[string]bool{},
		allowed: map[FileID]bool{},
	}
}

func (n *Noop) Start(ctx context.Context, ch chan<- *Event) error {
	n.mu.Lock()
	n.ch = ch
	n.mu.Unlock()
	go func() {
		<-ctx.Done()
		_ = n.Close()
	}()
	return nil
}

// Inject delivers ev to the channel registered in Start, for tests. It is a
// no-op before Start or after Close.
func (n *Noop) Inject(ev *Event) {
	n.mu.Lock()
	ch, closed := n.ch, n.closed
	n.mu.Unlock()
	if ch == nil || closed {
		return
	}
	ch <- ev
}

func (n *Noop) PreAuthorize(p PreAuth) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.preauths = append(n.preauths, p)
	return nil
}

// PreAuths returns a copy of the pre-authorizations recorded, for tests.
func (n *Noop) PreAuths() []PreAuth {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]PreAuth, len(n.preauths))
	copy(out, n.preauths)
	return out
}

func (n *Noop) Watch(pid uint32) error   { n.set(n.watched, pid, true); return nil }
func (n *Noop) Unwatch(pid uint32) error { n.set(n.watched, pid, false); return nil }
func (n *Noop) WatchEgress(pid uint32) error {
	n.set(n.egress, pid, true)
	return nil
}
func (n *Noop) UnwatchEgress(pid uint32) error { n.set(n.egress, pid, false); return nil }

// Watched reports whether pid is currently watched, for tests.
func (n *Noop) Watched(pid uint32) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.watched[pid]
}

func (n *Noop) SetObserveMode(observe bool) error {
	n.mu.Lock()
	n.observe = observe
	n.mu.Unlock()
	return nil
}
func (n *Noop) SetStopProtect(on bool) error {
	n.mu.Lock()
	n.stopProt = on
	n.mu.Unlock()
	return nil
}
func (n *Noop) Unlock(time.Duration) error { return nil }

// AllowExec records an inode as exec-allowed. On the real loader this promotes a
// quarantined binary to allowed; here it only records the grant so the runner's
// approval loop can be driven in tests without a kernel.
func (n *Noop) AllowExec(id FileID) error {
	n.mu.Lock()
	n.allowed[id] = true
	n.mu.Unlock()
	return nil
}

// Allowed reports whether an inode was allowed to exec, for tests.
func (n *Noop) Allowed(id FileID) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.allowed[id]
}

func (n *Noop) DenyBinary(path string) error {
	n.mu.Lock()
	n.denied[path] = true
	n.mu.Unlock()
	return nil
}
func (n *Noop) UndenyBinary(path string) error {
	n.mu.Lock()
	delete(n.denied, path)
	n.mu.Unlock()
	return nil
}

func (n *Noop) Close() error {
	n.mu.Lock()
	n.closed = true
	n.mu.Unlock()
	return nil
}

func (n *Noop) set(m map[uint32]bool, pid uint32, v bool) {
	n.mu.Lock()
	if v {
		m[pid] = true
	} else {
		delete(m, pid)
	}
	n.mu.Unlock()
}

// compile-time assertion that Noop satisfies the contract.
var _ Enforcer = (*Noop)(nil)
