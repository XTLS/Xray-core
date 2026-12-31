package tunnel

import (
	"slices"
	"time"

	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

const (
	guardKept = 1024                   // how many SOURCEs are kept, in each direction
	guardKeep = 400 * time.Millisecond // older datagrams are not worth repairing

	// Datagrams are sent in rounds. A round ends guardRound after its first datagram, or when it has guardMost
	// of them. Then as many repairs follow as are needed to rebuild all losses of the round with
	// guardConfidence. A repair also covers datagrams of the last guardBack, at most guardReach in total, so
	// that it can help with earlier losses. If losses are independent of each other, this leaves at most about
	// 4 in 1000 datagrams that have to be requested.
	guardRound      = 8 * time.Millisecond
	guardMost       = 32
	guardBack       = 60 * time.Millisecond
	guardReach      = 2 * guardMost
	guardConfidence = 0.995

	// A missing datagram is requested after guardWait, or later if datagrams have recently been late without
	// being lost. A request is for at most maxLot datagrams within lotReach numbers. Each datagram is
	// requested up to maxAsked times.
	guardWait  = 12 * time.Millisecond
	guardAgain = 5 * time.Millisecond // a request is sent again after this, in case it was lost
	maxLot     = 16
	lotReach   = 256
	maxAsked   = 3
	maxGaps    = 256
	maxAnswer  = 64 // repairs for a request
)

// guard protects the stream datagrams of a session from loss, if both ends support that (section 5.12). It
// numbers outgoing datagrams and adds repairs, as many as the packet loss of the path requires. Lost incoming
// datagrams are rebuilt with the peer's repairs, or requested if these are not sufficient. The lock of the
// session guards the fields.
type guard struct {
	// Sending.
	sent        uint64
	kept        []keptSource // each at its number modulo the length; nil until something is sent
	oldest      uint64       // number of the first one that is kept
	roundStart  uint64       // number of the first SOURCE of this round
	owed        []owedRepairs
	repairIndex int
	answered    []uint16 // recent requests of the peer

	// Receiving.
	window    *encoding.Window // nil until something is received
	checkedTo uint64           // below this number all missing SOURCEs are in gaps
	gaps      []gap            // in the order of their numbers
	lateness  time.Duration    // how late datagrams have recently been without being lost
	marks     []mark
	request   uint16
	resend    []encoding.Request
	resendAt  time.Time

	tickAt time.Time // when tick has to be called
}

type keptSource struct {
	frame []byte
	at    time.Time
}

// owedRepairs are scheduled repairs of the reach SOURCEs up to last.
type owedRepairs struct {
	last  uint64
	reach int
	count int
	at    time.Time
}

// gap is a missing SOURCE.
type gap struct {
	number uint64
	since  time.Time
	asked  int
	at     time.Time // when it was last requested
}

// mark says that all SOURCEs below number had been sent by that time.
type mark struct {
	number uint64
	at     time.Time
}

// addSource records the frame that is sent in the next SOURCE.
func (g *guard) addSource(frame []byte, now time.Time) {
	if g.kept == nil {
		g.kept = make([]keptSource, guardKept)
	}
	g.forget(now)
	k := &g.kept[g.sent%guardKept]
	k.frame, k.at = append(k.frame[:0], frame...), now
	g.sent++
	g.oldest = max(g.oldest, g.sent-min(g.sent, guardKept))
	g.tickAt = earlier(g.tickAt, now.Add(guardKeep))
}

// repairAt returns when the current round ends.
func (g *guard) repairAt() time.Time {
	if g.roundStart == g.sent {
		return time.Time{}
	}
	return g.kept[g.roundStart%guardKept].at.Add(guardRound)
}

// repair appends the next REPAIR, if one is due.
func (g *guard) repair(b []byte, loss float64, now time.Time) []byte {
	if n := int(g.sent - g.roundStart); n >= guardMost || n > 0 && !now.Before(g.repairAt()) {
		g.roundStart = g.sent
		if count := sendCount(n, loss, guardConfidence) - n; count > 0 {
			for n < guardReach && uint64(n) < g.sent-g.oldest && now.Sub(g.kept[(g.sent-1-uint64(n))%guardKept].at) < guardBack {
				n++
			}
			g.scheduleRepairs(g.sent-1, n, count, now)
		}
	}
	for len(g.owed) > 0 {
		o := &g.owed[0]
		if o.count == 0 || now.Sub(o.at) > guardBack || o.last+1 < g.oldest+uint64(o.reach) {
			g.owed = g.owed[1:]
			continue
		}
		o.count--
		sources := make([][]byte, o.reach)
		for d := range sources {
			sources[d] = g.kept[(o.last-uint64(d))%guardKept].frame
		}
		g.repairIndex++
		return encoding.AppendWindowRepair(b, o.last, g.repairIndex, sources)
	}
	return b
}

func (g *guard) scheduleRepairs(last uint64, n, count int, now time.Time) {
	if last < g.oldest || last >= g.sent {
		return
	}
	reach := encoding.Reach(n, int(min(last+1-g.oldest, encoding.MaxReach)))
	g.owed = append(g.owed, owedRepairs{last: last, reach: reach, count: count, at: now})
}

// answer schedules the repairs that the peer requests. It gets every request twice.
func (g *guard) answer(requests []encoding.Request, loss float64, now time.Time) {
	for _, r := range requests {
		if slices.Contains(g.answered, r.ID) {
			continue
		}
		if len(g.answered) >= 2*maxAnswer {
			g.answered = slices.Delete(g.answered, 0, maxAnswer)
		}
		g.answered = append(g.answered, r.ID)
		g.scheduleRepairs(r.LastOf(max(g.sent, 1)-1), r.Reach, sendCount(min(r.Missing, maxAnswer), loss, guardConfidence), now)
	}
}

// receive handles a SOURCE or a REPAIR. It returns the frames that have become known by it.
func (g *guard) receive(f *encoding.Frame, now time.Time) (known [][]byte) {
	if g.window == nil {
		g.window = new(encoding.Window)
	}
	if f.Type == encoding.FrameSource {
		known = g.window.AddSource(f.Number, f.Data)
	} else {
		known = g.window.AddRepair(f.Number, f.How, f.Data)
	}
	if len(g.gaps) > 0 {
		g.gaps = slices.DeleteFunc(g.gaps, func(p gap) bool {
			here := g.window.Has(p.number)
			if here && p.asked == 0 {
				g.lateness = min(max(g.lateness-g.lateness/16, now.Sub(p.since)), guardBack)
			}
			return here
		})
	}
	next := g.window.Next()
	for g.checkedTo = max(g.checkedTo, next-min(next, guardKept)); g.checkedTo < next; g.checkedTo++ {
		if !g.window.Has(g.checkedTo) && len(g.gaps) < maxGaps {
			g.gaps = append(g.gaps, gap{number: g.checkedTo, since: now})
			g.tickAt = earlier(g.tickAt, now.Add(g.wait()))
		}
	}
	if len(g.marks) == 0 || now.Sub(g.marks[len(g.marks)-1].at) > guardKeep/8 {
		g.marks = append(g.marks, mark{next, now})
		g.tickAt = earlier(g.tickAt, now.Add(guardKeep))
	}
	g.forget(now)
	return known
}

// wait returns after what time a missing datagram is requested.
func (g *guard) wait() time.Duration { return max(guardWait, g.lateness+g.lateness/4) }

// forget releases what is too old.
func (g *guard) forget(now time.Time) {
	for ; g.oldest < g.roundStart && now.Sub(g.kept[g.oldest%guardKept].at) > guardKeep; g.oldest++ {
		g.kept[g.oldest%guardKept].frame = nil
	}
	for len(g.marks) > 0 && now.Sub(g.marks[0].at) > guardKeep {
		g.window.Forget(g.marks[0].number)
		g.marks = g.marks[1:]
	}
}

// tick handles what is due, and returns the requests to be sent.
func (g *guard) tick(rtt time.Duration, now time.Time) (requests []encoding.Request) {
	if g.tickAt.IsZero() || now.Before(g.tickAt) {
		return nil
	}
	g.tickAt = time.Time{}
	g.forget(now)
	if !g.resendAt.IsZero() && !now.Before(g.resendAt) {
		requests, g.resend, g.resendAt = g.resend, nil, time.Time{}
	}
	if asked := g.requestMissing(rtt, now); len(asked) > 0 {
		requests = append(requests, asked...)
		g.resend, g.resendAt = append(g.resend, asked...), later(g.resendAt, now.Add(guardAgain))
	}
	g.tickAt = earlier(g.tickAt, g.resendAt)
	if g.oldest < g.sent || len(g.marks) > 0 {
		g.tickAt = earlier(g.tickAt, now.Add(guardKeep))
	}
	return requests
}

// requestMissing returns requests for what has been missing for long enough.
func (g *guard) requestMissing(rtt time.Duration, now time.Time) (requests []encoding.Request) {
	due := func(p *gap) time.Time {
		if p.asked > 0 {
			return p.at.Add(rtt + g.wait())
		}
		return p.since.Add(g.wait())
	}
	g.gaps = slices.DeleteFunc(g.gaps, func(p gap) bool {
		return now.Sub(p.since) > guardKeep || p.asked >= maxAsked && !now.Before(due(&p)) || g.window.Has(p.number)
	})
	for i := 0; i < len(g.gaps); i++ {
		if at := due(&g.gaps[i]); now.Before(at) {
			g.tickAt = earlier(g.tickAt, at)
			continue
		}
		first := g.gaps[i].number
		last := first
		for n := 0; i < len(g.gaps) && n < maxLot && g.gaps[i].number < first+lotReach && !now.Before(due(&g.gaps[i])); n++ {
			last = g.gaps[i].number
			g.gaps[i].asked, g.gaps[i].at = g.gaps[i].asked+1, now
			g.tickAt = earlier(g.tickAt, due(&g.gaps[i]))
			i++
		}
		i--
		reach := encoding.Reach(int(last-first)+1, int(min(last+1, encoding.MaxReach)))
		g.request++
		requests = append(requests, encoding.Request{ID: g.request, Last: uint16(last), Reach: reach, Missing: g.window.CountMissing(last, reach)})
	}
	return requests
}
