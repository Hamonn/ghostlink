package daemon

import (
	"sync"

	"github.com/hamonn/ghostlink/internal/ipc"
)

// subscriberBuffer bounds queued events per subscriber. A subscriber that
// falls this far behind is disconnected rather than stalling the daemon.
const subscriberBuffer = 64

// hub fans events out to subscribers without ever blocking the publisher.
type hub struct {
	mu     sync.Mutex
	subs   map[chan ipc.Event]struct{}
	closed bool
}

func newHub() *hub { return &hub{subs: make(map[chan ipc.Event]struct{})} }

// subscribe registers a subscriber. The channel is closed by cancel, by
// close, or when the subscriber is too slow.
func (h *hub) subscribe() (<-chan ipc.Event, func()) {
	ch := make(chan ipc.Event, subscriberBuffer)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		close(ch)
		return ch, func() {}
	}
	h.subs[ch] = struct{}{}
	return ch, func() { h.remove(ch) }
}

func (h *hub) remove(ch chan ipc.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[ch]; ok {
		delete(h.subs, ch)
		close(ch)
	}
}

func (h *hub) publish(ev ipc.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
			delete(h.subs, ch)
			close(ch)
		}
	}
}

func (h *hub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for ch := range h.subs {
		delete(h.subs, ch)
		close(ch)
	}
}
