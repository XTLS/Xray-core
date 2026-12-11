package usersession

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

var ErrUserBlocked = errors.New("user sessions are temporarily blocked")

// UserSessions belongs to one core instance. It never uses network addresses as
// identity, and does not change the inbound's authentication database.
// The zero value is ready to use.
type UserSessions struct {
	mu     sync.Mutex
	users  map[string]map[*userSession]struct{}
	blocks map[string]*userBlock
	closed bool
}

type userSession struct {
	once sync.Once
	stop func() error
	err  error
}

func (s *userSession) close() (bool, error) {
	first := false
	s.once.Do(func() { first = true; s.err = s.stop() })
	return first, s.err
}

type userBlock struct {
	until time.Time
	timer *time.Timer
}

// Track registers an authenticated, user-owned stream (not a shared listener or
// an IP socket selected by address). The returned cleanup must run when the
// stream ends. Admission and Block are serialized, including in-flight handshakes.
func (r *UserSessions) Track(email string, stop func() error) (func(), error) {
	email = strings.ToLower(email)
	if email == "" {
		return func() {}, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errors.New("user session registry is closed")
	}
	if b := r.blocks[email]; b != nil && time.Now().Before(b.until) {
		return nil, ErrUserBlocked
	}
	if r.users == nil {
		r.users = make(map[string]map[*userSession]struct{})
	}
	if r.users[email] == nil {
		r.users[email] = make(map[*userSession]struct{})
	}
	s := &userSession{stop: stop}
	r.users[email][s] = struct{}{}
	return func() {
		r.mu.Lock()
		delete(r.users[email], s)
		if len(r.users[email]) == 0 {
			delete(r.users, email)
		}
		r.mu.Unlock()
	}, nil
}

// Block prevents new sessions until the absolute deadline and synchronously
// revokes existing sessions. Repeating the same deadline does not extend it.
// A close error leaves the admission block in force and is reported to the caller.
func (r *UserSessions) Block(email string, until time.Time) (int, error) {
	email = strings.ToLower(email)
	now := time.Now()
	if email == "" || !until.After(now) || until.Sub(now) > 24*time.Hour {
		return 0, errors.New("email and a future deadline within 24 hours are required")
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return 0, errors.New("user session registry is closed")
	}
	if r.blocks == nil {
		r.blocks = make(map[string]*userBlock)
	}
	if old := r.blocks[email]; old != nil {
		old.timer.Stop()
	}
	b := &userBlock{until: until}
	r.blocks[email] = b
	b.timer = time.AfterFunc(time.Until(until), func() {
		r.mu.Lock()
		if r.blocks[email] == b {
			delete(r.blocks, email)
		}
		r.mu.Unlock()
	})
	sessions := make([]*userSession, 0, len(r.users[email]))
	for s := range r.users[email] {
		sessions = append(sessions, s)
	}
	r.mu.Unlock()
	var err error
	revoked := 0
	for _, s := range sessions {
		first, closeErr := s.close()
		if first {
			revoked++
		}
		err = errors.Join(err, closeErr)
	}
	return revoked, err
}

// Unblock changes admission only. It never recreates users or resurrects streams.
func (r *UserSessions) Unblock(email string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	email = strings.ToLower(email)
	if b := r.blocks[email]; b != nil {
		b.timer.Stop()
		delete(r.blocks, email)
	}
}

func (r *UserSessions) Close() error {
	r.mu.Lock()
	r.closed = true
	for _, b := range r.blocks {
		b.timer.Stop()
	}
	r.blocks = nil
	var sessions []*userSession
	for _, user := range r.users {
		for s := range user {
			sessions = append(sessions, s)
		}
	}
	r.mu.Unlock()
	var err error
	for _, s := range sessions {
		_, closeErr := s.close()
		err = errors.Join(err, closeErr)
	}
	return err
}

// TrackConnection is called after authentication, before processing user data.
// Closing the protocol-owned stream also interrupts Vision's splice path.
func (r *UserSessions) TrackConnection(ctx context.Context, email string, conn io.Closer) (context.Context, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	cleanup, err := r.Track(email, func() error {
		cancel()
		err := conn.Close()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	})
	if err != nil {
		cancel()
		return nil, nil, err
	}
	return ctx, func() { cleanup(); cancel() }, nil
}
