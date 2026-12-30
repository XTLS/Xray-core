package xdrive

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const (
	sessionsDir         = "sessions"
	streamsDir          = "streams"
	uplinkDir           = "c2s"
	downlinkDir         = "s2c"
	cleanupRetryDelay   = 2 * time.Second
	cleanupSessionPause = time.Second
)

func newSessionID() string {
	var id [16]byte
	rand.Read(id[:]) // crypto/rand.Read fills the buffer or terminates the process.
	return hex.EncodeToString(id[:])
}

func announceName(session string, at time.Time) string {
	return fmt.Sprintf("%s/%d-%s", sessionsDir, at.UnixNano(), session)
}

func announceParts(entry string) (string, bool) {
	stamp, session, ok := strings.Cut(entry, "-")
	_, err := strconv.ParseInt(stamp, 10, 64)
	return session, ok && session != "" && err == nil
}

// Session IDs become object names. Reject traversal, flattened separators,
// and reserved file names.
func safeSessionID(name string) bool {
	if name == "" || len(name) > 255 || name[0] == '.' || name[len(name)-1] == '.' {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return false
		}
	}
	base, _, _ := strings.Cut(name, ".")
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL":
		return false
	}
	return !(len(base) == 4 && base[3] >= '1' && base[3] <= '9' &&
		(strings.EqualFold(base[:3], "COM") || strings.EqualFold(base[:3], "LPT")))
}

func isSessionRoot(name string) bool {
	id, ok := strings.CutPrefix(name, streamsDir+"/")
	return ok && !strings.Contains(id, "/")
}

func sessionPrefix(session string) string {
	return streamsDir + "/" + session
}

func uplinkPrefix(session string) string {
	return sessionPrefix(session) + "/" + uplinkDir
}

func downlinkPrefix(session string) string {
	return sessionPrefix(session) + "/" + downlinkDir
}

func streamConfig(streamSettings *internet.MemoryStreamConfig) (*Config, error) {
	if streamSettings == nil {
		return nil, errors.New("missing stream settings")
	}
	config, ok := streamSettings.ProtocolSettings.(*Config)
	if !ok || config == nil {
		return nil, errors.New("invalid protocol settings")
	}
	return config, nil
}

func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	config, err := streamConfig(streamSettings)
	if err = cmp.Or(ctx.Err(), err); err != nil {
		return nil, err
	}

	// Template requests use the host from each URL unless a front is configured.
	if config.Service != "template" && streamSettings.Destination == nil && dest.Address != nil {
		streamSettings = new(*streamSettings)
		streamSettings.Destination = new(net.TCPDestination(dest.Address, dest.Port))
	}

	root, err := newStorage(streamSettings, config)
	if err != nil {
		return nil, err
	}
	session := newSessionID()
	storage, release, err := root.session(session)
	root.release("")
	if err != nil {
		return nil, err
	}
	p := paramsForStorage(config, storage)
	if slots, ok := storage.(*driveStorage); ok {
		depth := slotDepth
		ids, err := slots.takeIDs(ctx, depth)
		if err != nil {
			release()
			return nil, err
		}
		r := lazyRing(session, depth, ids)
		errors.LogInfo(ctx, "opened session ", session, " in ", depth, " slots")
		first := make(chan []byte, 1) // Slot zero can arrive after the announcement deadline.
		connCtx, cancelConn := xctx.ContextWithParents(context.WithoutCancel(ctx), streamSettings.FinalMask.OwnerCtx)
		conn := newSlotConn(connCtx, slots, r.Up, r.Down, p, nil, first, func() {
			cancelConn()
			release()
		})
		conn.wg.Go(func() {
			announce, _ := json.Marshal(r)
			file := driveFile{}
			if len(announce) <= driveInlineLimit {
				select {
				case r.First = <-first:
					if withFirst, _ := json.Marshal(r); len(withFirst) <= driveInlineLimit {
						announce = withFirst
					}
				case <-time.After(25 * time.Millisecond):
				case <-conn.ctx.Done():
					return
				}
				file.Description, announce = base64.StdEncoding.EncodeToString(announce), nil
			}
			publish, cancel := context.WithTimeout(conn.ctx, driveAnnouncementTimeout)
			defer cancel()
			if err := slots.createSessionFile(publish, ids[len(ids)-1], announceName(session, time.Now()), file, announce); err != nil {
				conn.fail(errors.New("failed to announce session ", session).Base(err))
			}
		})
		return conn, nil
	}

	wal := storage.(Storage)
	if err := wal.Put(ctx, announceName(session, time.Now()), nil); err != nil {
		release()
		return nil, errors.New("failed to announce session ", session).Base(err)
	}
	errors.LogInfo(ctx, "opened session ", session)
	connCtx, cancelConn := xctx.ContextWithParents(context.WithoutCancel(ctx), streamSettings.FinalMask.OwnerCtx)
	return newWALConn(connCtx, wal, uplinkPrefix(session), downlinkPrefix(session), p, false, func() {
		cancelConn()
		release()
	}), nil
}

type Listener struct {
	ctx     context.Context
	cancel  context.CancelFunc
	storage *storageOwner
	addConn internet.ConnHandler
	params

	handled       map[string]time.Time
	announcements map[string]*seenAnnouncement
	claimant      string // Stable for retries of an ambiguous Drive claim in this listener.
	nextPrune     time.Time
	cleaning      sync.Mutex // One announcement list can be draining at a time.
	idle          sync.Map   // Session ID to last stream sweep; a claim invalidates the mark.
	finished      sync.Map   // Exact Drive cleanup plans from this listener's closed connections.
	loopWG        sync.WaitGroup
	closeOnce     sync.Once
	closeErr      error
}

// The accept loop owns observation fields. Cleanup receives only admitted
// records and reads their immutable name and Drive ID.
type seenAnnouncement struct {
	name                string
	first, last         time.Time
	warned              bool
	acceptedID          string
	deleted             atomic.Bool
	incompatibleMediaID string
}

func Serve(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, addConn internet.ConnHandler) (internet.Listener, error) {
	config, err := streamConfig(streamSettings)
	if err != nil {
		return nil, err
	}

	storage, err := newStorage(streamSettings, config)
	if err != nil {
		return nil, err
	}

	listenerCtx, cancel := context.WithCancel(ctx)
	listener := &Listener{
		ctx:           listenerCtx,
		cancel:        cancel,
		storage:       storage,
		addConn:       addConn,
		params:        paramsForStorage(config, storage.backend),
		handled:       make(map[string]time.Time),
		announcements: make(map[string]*seenAnnouncement),
		claimant:      newSessionID(),
	}

	listener.loopWG.Go(func() { listener.acceptLoop(ctx) })
	listener.loopWG.Go(func() { listener.collectLoop(ctx) })

	return listener, nil
}

func (l *Listener) acceptLoop(logCtx context.Context) {
	delay := l.minPollInterval
	active := time.Now()
	for {
		accepted, err := l.acceptPending(logCtx)
		if err != nil && !isAuthError(err) {
			errors.LogWarningInner(logCtx, err, "failed to list sessions")
		}
		if accepted {
			active = time.Now()
		}
		delay = l.nextPollDelay(delay, time.Since(active) < l.eagerWindow)

		if sleepContext(l.ctx, delay) != nil {
			return
		}
	}
}

func (l *Listener) acceptPending(logCtx context.Context) (bool, error) {
	drive, _ := l.storage.backend.(*driveStorage)
	var sessions []Entry
	var err error
	var omitted string
	if drive != nil {
		omitted = l.heldAnnouncement(time.Now())
		sessions, err = drive.listAnnouncements(l.ctx, omitted)
	} else {
		sessions, err = l.storage.backend.(Storage).List(l.ctx, sessionsDir)
	}
	if err != nil {
		return false, err
	}
	now := time.Now()
	accepted := false
	var discard []*seenAnnouncement
	for _, listed := range sessions {
		id, ok := announceParts(listed.Name)
		if !ok || !safeSessionID(id) {
			continue
		}
		a := l.announcements[listed.Name]
		if a == nil {
			a = &seenAnnouncement{name: listed.Name}
			l.announcements[listed.Name] = a
		}
		a.first, a.last = cmp.Or(a.first, listed.created, now), now
		expires := a.first.Add(l.sessionTTL)
		_, handled := l.handled[id]
		mediaAnnouncement := listed.driveID != "" && listed.driveDescription == ""
		if !handled && time.Now().Before(expires) && (!mediaAnnouncement || listed.driveID != a.incompatibleMediaID) {
			conn, err := l.accept(logCtx, id, listed, expires)
			if conn == nil && err != errAnnouncementClaimed {
				if mediaAnnouncement && err == errIncompatibleDriveAnnouncement {
					a.incompatibleMediaID = listed.driveID
				}
				if err != nil && !a.warned {
					errors.LogWarningInner(logCtx, err, "failed to accept the announcement of session ", id)
					a.warned = true
				}
				if _, refused := err.(refusedPayload); !refused {
					continue // Retry this announcement on the next successful poll.
				}
			}
			handled = true
			if conn != nil {
				a.acceptedID = listed.driveID
				accepted = true
				l.addConn(l.ctx, conn)
			}
		}
		if handled {
			l.handled[id] = now
		}
		// Keep Drive announcements readable while the publisher may be verifying a lost reply.
		// This also applies to expired announcements when the admission TTL is shorter.
		if drive == nil || a.canDelete(listed.driveID, time.Now()) {
			discard = append(discard, a)
		}
	}
	l.drop(logCtx, discard)
	if !now.Before(l.nextPrune) {
		l.nextPrune = now.Add(l.sessionTTL)
		cutoff := now.Add(-2 * l.sessionTTL)
		// This poll could not observe the omitted file, even if it took longer than the TTL.
		omittedID, _ := announceParts(omitted)
		maps.DeleteFunc(l.announcements, func(name string, a *seenAnnouncement) bool { return name != omitted && a.last.Before(cutoff) })
		sharedMu.Lock()
		maps.DeleteFunc(l.handled, func(id string, last time.Time) bool {
			return id != omittedID && last.Before(cutoff) && l.storage.sessions[id] == 0
		})
		sharedMu.Unlock()
	}
	return accepted, nil
}

// Omit at most one already admitted name to bound the query length. Poll it
// again before its observation expires or it becomes eligible for deletion.
func (l *Listener) heldAnnouncement(now time.Time) string {
	for name, a := range l.announcements {
		if a.acceptedID != "" && now.Before(a.first.Add(driveAnnouncementTimeout)) && now.Before(a.last.Add(l.sessionTTL)) {
			return name
		}
	}
	return ""
}

func (a *seenAnnouncement) canDelete(id string, now time.Time) bool {
	return id != "" && a.acceptedID == id && !a.deleted.Load() && !now.Before(a.first.Add(driveAnnouncementTimeout))
}

func (l *Listener) accept(logCtx context.Context, id string, listed Entry, expires time.Time) (*Conn, error) {
	storage, release, err := l.storage.session(id)
	if err != nil {
		return nil, nil // Another listener owns the cleanup lease.
	}
	l.idle.Delete(id)
	admit, cancel := context.WithDeadline(l.ctx, expires)
	defer cancel()
	if slots, drive := storage.(*driveStorage); drive {
		var r *ring
		r, err = slots.readRing(admit, id, listed)
		if r != nil && err == nil {
			err = slots.claimAnnouncement(admit, &r.Down, l.claimant)
		}
		if r != nil && err == nil && admit.Err() == nil && time.Now().Before(expires) {
			errors.LogInfo(logCtx, "accepted session ", id, " in ", len(r.Down.Slots), " slots")
			var conn *Conn
			conn = newSlotConn(l.ctx, slots, r.Down, r.Up, l.params, r.First, nil, func() {
				// Conn.closeOrdered joins the slot writer before calling onClose.
				writer := conn.writer.(*slotWriter)
				if conn.graceful.Load() {
					l.finished.Store(id, &closedDriveSlots{
						folder: slots.boundFolder, up: r.Up, down: r.Down,
						upTerminal: conn.reader.(*slotReader).terminal.Load(), downTerminal: writer.nextWriteGeneration - 1,
						downPayload: writer.issuedBytes,
						expires:     time.Now().Add(2*l.sessionTTL + slotStallTimeout),
					})
				}
				release()
			})
			return conn, nil
		}
	} else if admit.Err() == nil && time.Now().Before(expires) {
		errors.LogInfo(logCtx, "accepted session ", id)
		return newWALConn(l.ctx, storage.(Storage), downlinkPrefix(id), uplinkPrefix(id), l.params, true, release), nil
	}
	release()
	return nil, err
}

func (l *Listener) drop(logCtx context.Context, entries []*seenAnnouncement) {
	if len(entries) == 0 || !l.cleaning.TryLock() {
		return // A later complete list will rediscover anything still present.
	}
	l.loopWG.Go(func() {
		defer l.cleaning.Unlock()
		var backoff time.Duration
		drive, _ := l.storage.backend.(*driveStorage)
		for _, entry := range entries {
			if l.ctx.Err() != nil {
				return
			}
			name := sessionsDir + "/" + entry.name
			var err error
			if drive != nil {
				if entry.deleted.Load() {
					continue
				}
				err = drive.deleteFile(l.ctx, entry.acceptedID)
				if err == nil {
					entry.deleted.Store(true)
				}
			} else {
				err = l.storage.backend.(Storage).Delete(l.ctx, name)
			}
			if err != nil {
				errors.LogDebug(logCtx, "failed to drop ", name, ": ", err)
				backoff = cleanupRetryDelay + jitter(cleanupRetryDelay)
				if drive != nil && drive.cooling() {
					break
				}
			}
		}
		sleepContext(l.ctx, backoff) // Retry remaining names from a fresh listing.
	})
}

func (l *Listener) collectLoop(logCtx context.Context) {
	if drive, ok := l.storage.backend.(*driveStorage); ok {
		l.collectClosedDrive(logCtx, drive)
		return
	}
	wal := l.storage.backend.(Storage)
	for sleepContext(l.ctx, l.sessionTTL) == nil {
		sessions, err := wal.List(l.ctx, streamsDir)
		if err != nil {
			errors.LogWarningInner(logCtx, err, "failed to collect abandoned sessions")
			continue
		}
		sweep := time.Now()
		for _, listed := range sessions {
			id := listed.Name
			if !safeSessionID(id) {
				continue
			}
			if !l.storage.hold(id, -1) {
				l.idle.Delete(id)
				continue
			}
			last, seen := l.idle.Swap(id, sweep)
			expired := seen && last != sweep // Idle on two consecutive, TTL-spaced sweeps.
			if expired {
				if err := wal.Delete(l.ctx, sessionPrefix(id)); err != nil {
					errors.LogWarningInner(logCtx, err, "failed to collect ", id)
				} else {
					l.idle.Delete(id)
				}
			}
			l.storage.release(id)
			if expired && sleepContext(l.ctx, cleanupSessionPause) != nil {
				return
			}
		}
		l.idle.Range(func(id, last any) bool {
			if last != sweep {
				l.idle.Delete(id)
			}
			return true
		})
	}
}

func (l *Listener) collectClosedDrive(logCtx context.Context, drive *driveStorage) {
	// LIST age and an in-process lease cannot fence a peer running elsewhere.
	// Only consider sessions with a local close and the peer's exact END proof.
	for sleepContext(l.ctx, l.sessionTTL) == nil {
		l.finished.Range(func(key, value any) bool {
			id := key.(string)
			group := value.(*closedDriveSlots)
			if !time.Now().Before(group.expires) {
				l.finished.Delete(id)
				return true
			}
			if drive.cooling() || !l.storage.hold(id, -1) {
				return true
			}
			done, err := drive.collectClosedSlots(l.ctx, group)
			l.storage.release(id)
			if err != nil && l.ctx.Err() == nil {
				errors.LogWarningInner(logCtx, err, "failed to reclaim closed Drive session ", id)
			}
			if done {
				l.finished.Delete(id)
			}
			return l.ctx.Err() == nil
		})
	}
}

func (l *Listener) Addr() net.Addr {
	return placeholderAddr
}

func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		l.cancel()
		l.loopWG.Wait()
		l.closeErr = l.storage.release("")
	})
	return l.closeErr
}

// The admitting listener knows its own generations. Disconnection without
// both terminal observations leaves the namespace untouched by this collector.
type closedDriveSlots struct {
	folder                   string
	up, down                 slotTable
	upTerminal, downTerminal int64
	downPayload              uint64
	expires                  time.Time
	nextStep                 int // Zero checks peer END; subsequent steps delete exact files.
}

func (s *driveStorage) collectClosedSlots(ctx context.Context, group *closedDriveSlots) (bool, error) {
	if group.nextStep == 0 {
		id, name := group.down.watermark(0)
		file, err := s.readScopedFile(ctx, id, name, group.folder, ",description")
		if err == errNotFound {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		report, ok := decodeWatermarkReceipt(file.Description)
		// An ordered END can only be confirmed after the earlier frames have
		// entered custody. A selective END with a preceding hole is not closure.
		if !ok || report.firstMissingGeneration != group.downTerminal+1 || report.acceptedBytes != group.downPayload {
			return false, nil
		}
		group.nextStep++
	}
	upUsed := int(min(int64(len(group.up.Slots)), group.upTerminal+1))
	// Keep the admission fence even when it carried a published frame.
	downUsed := int(min(int64(len(group.down.Slots))-1, group.downTerminal+1))
	for group.nextStep <= upUsed+downUsed+4 {
		index := group.nextStep - 1
		table, used := group.up, upUsed
		if index >= upUsed+2 {
			index -= upUsed + 2
			table, used = group.down, downUsed
		}
		var id, name string
		if index < used {
			id, name = table.Slots[index], table.slotName(index)
		} else {
			id, name = table.watermark(index - used)
		}
		_, err := s.readScopedFile(ctx, id, name, group.folder, "")
		if err == nil {
			err = s.deleteFile(ctx, id)
		}
		if err != nil && err != errNotFound {
			return false, err
		}
		group.nextStep++
	}
	return true, nil
}
