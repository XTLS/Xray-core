package stats

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common/errors"
)

const RoutingChannelName = "routing"

// routingChannel fans out immutable routing events. A full subscriber queue
// discards its oldest event without blocking the router or starting a goroutine.
type routingChannel struct {
	mu          sync.RWMutex
	running     bool
	subscribers map[chan interface{}]struct{}
}

func (c *routingChannel) Start() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.running {
		c.subscribers = make(map[chan interface{}]struct{})
		c.running = true
	}
	return nil
}

func (c *routingChannel) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for sub := range c.subscribers {
		close(sub)
	}
	c.subscribers = nil
	c.running = false
	return nil
}

func (c *routingChannel) Publish(ctx context.Context, event interface{}) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for sub := range c.subscribers {
		select {
		case sub <- event:
			continue
		default:
		}
		select {
		case <-sub:
		default:
		}
		select {
		case sub <- event:
		default:
		}
	}
}

func (c *routingChannel) Subscribe() (chan interface{}, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.running {
		return nil, errors.New("routing channel is closed")
	}
	sub := make(chan interface{}, 128)
	c.subscribers[sub] = struct{}{}
	return sub, nil
}

func (c *routingChannel) Unsubscribe(sub chan interface{}) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.subscribers, sub)
	return nil
}

func (c *routingChannel) Subscribers() []chan interface{} {
	c.mu.RLock()
	defer c.mu.RUnlock()
	result := make([]chan interface{}, 0, len(c.subscribers))
	for sub := range c.subscribers {
		result = append(result, sub)
	}
	return result
}
