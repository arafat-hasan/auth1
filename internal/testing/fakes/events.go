package fakes

import (
	"context"
	"sync"

	"github.com/arafat-hasan/auth1/internal/app"
)

var _ app.EventPublisher = (*EventPublisher)(nil)

// EventPublisher records the events it is asked to publish. It starts connected; Disconnect makes
// Publish fail with app.ErrBrokerUnavailable and Connected false. It is safe for concurrent use.
type EventPublisher struct {
	mu        sync.Mutex
	published []app.EventRow
	versions  []int
	connected bool
	fail      []error
	block     chan struct{} // non-nil: Publish waits for it to close
	entered   chan struct{} // signalled when a blocked Publish starts waiting; holds 64
}

// NewEventPublisher returns a connected publisher that has published nothing.
func NewEventPublisher() *EventPublisher {
	return &EventPublisher{connected: true, entered: make(chan struct{}, 64)}
}

// Publish implements app.EventPublisher. A blocked publisher waits for the release or ctx.
func (p *EventPublisher) Publish(ctx context.Context, row app.EventRow, dataVersion int) error {
	p.mu.Lock()
	block := p.block
	p.mu.Unlock()
	if block != nil {
		select {
		case p.entered <- struct{}{}:
		default:
		}
		select {
		case <-block:
		case <-ctx.Done():
			// As the real publisher: no confirm in time is an outage.
			return app.ErrBrokerUnavailable
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.connected {
		return app.ErrBrokerUnavailable
	}
	if len(p.fail) > 0 {
		err := p.fail[0]
		p.fail = p.fail[1:]
		return err
	}
	p.published = append(p.published, row)
	p.versions = append(p.versions, dataVersion)
	return nil
}

// Connected implements app.EventPublisher.
func (p *EventPublisher) Connected() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.connected
}

// Disconnect makes the publisher report no connection and refuse every Publish.
func (p *EventPublisher) Disconnect() { p.setConnected(false) }

// Connect undoes Disconnect.
func (p *EventPublisher) Connect() { p.setConnected(true) }

func (p *EventPublisher) setConnected(c bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.connected = c
}

// FailNext makes the next Publish return err; calls queue.
func (p *EventPublisher) FailNext(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fail = append(p.fail, err)
}

// Block holds every later Publish until the returned release is called (once) or its ctx ends.
// Entered is signalled as each blocked Publish starts waiting.
func (p *EventPublisher) Block() (release func()) {
	ch := make(chan struct{})
	p.mu.Lock()
	p.block = ch
	p.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			p.block = nil
			p.mu.Unlock()
			close(ch)
		})
	}
}

// Entered is signalled when a blocked Publish starts waiting. It holds 64 signals; later ones are
// dropped until it is read.
func (p *EventPublisher) Entered() <-chan struct{} { return p.entered }

// Published returns the rows published, in order, with the data version of each.
func (p *EventPublisher) Published() ([]app.EventRow, []int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]app.EventRow(nil), p.published...), append([]int(nil), p.versions...)
}
