package tunnel

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

// guarded simulates datagrams from one guard to another, over a path that delays packets and loses some of
// them, individually or in a row.
type guarded struct {
	rate  int // datagrams per second
	loss  float64
	row   int // number of consecutive packets lost
	delay time.Duration
}

// run returns the number of repairs per datagram, and the shares of datagrams that arrive more than 15 ms late
// or never.
func (g guarded) run(t *testing.T, count int) (repairs, late, never float64) {
	type flying struct {
		b  []byte
		at time.Time
	}
	r := rand.New(rand.NewPCG(uint64(g.rate), uint64(g.loss*1000)))
	epoch := time.Unix(1_000_000, 0)
	var (
		a, b   guard
		now    = epoch
		path   []flying
		sentAt []time.Time
		took   []time.Duration
		rows   [2]int // for each direction, how many more packets of a row will be lost
	)
	send := func(b []byte, way int) {
		if rows[way] == 0 && r.Float64() < g.loss/float64(g.row) {
			rows[way] = g.row
		}
		if rows[way] > 0 {
			rows[way]--
			return
		}
		path = append(path, flying{b, now.Add(g.delay)})
	}
	const step = 500 * time.Microsecond
	end := epoch.Add(time.Duration(count) * time.Second / time.Duration(g.rate)).Add(time.Second)
	for ; now.Before(end); now = now.Add(step) {
		for len(sentAt) < count && int64(now.Sub(epoch))*int64(g.rate) >= int64(len(sentAt))*int64(time.Second) {
			frame := binary.BigEndian.AppendUint32(nil, uint32(len(sentAt)))
			frame = append(frame, make([]byte, r.IntN(100))...)
			send(append(encoding.AppendSource(nil, a.sent), frame...), 0)
			a.addSource(frame, now)
			sentAt, took = append(sentAt, now), append(took, -1)
		}
		for repair := a.repair(nil, g.loss, now); repair != nil; repair = a.repair(nil, g.loss, now) {
			repairs += 1 / float64(count)
			send(repair, 0)
		}
		if requests := b.tick(2*g.delay, now); len(requests) > 0 {
			send(encoding.AppendRequests(nil, requests), 1)
		}
		for len(path) > 0 && !path[0].at.After(now) {
			f, err := encoding.ParseFrame(path[0].b)
			if err != nil {
				t.Fatal(err)
			}
			path = path[1:]
			if f.Type == encoding.FrameNack {
				a.answer(f.Requests, g.loss, now)
				continue
			}
			for _, frame := range b.receive(&f, now) {
				n := binary.BigEndian.Uint32(frame)
				if took[n] >= 0 || !bytes.Equal(frame[4:], make([]byte, len(frame)-4)) {
					t.Fatal("a datagram is corrupted or a duplicate")
				}
				took[n] = now.Sub(sentAt[n]) - g.delay
			}
		}
	}
	for _, d := range took {
		if d < 0 {
			never += 1 / float64(count)
		} else if d > 15*time.Millisecond {
			late += 1 / float64(count)
		}
	}
	return repairs, late, never
}

func TestGuard(t *testing.T) {
	for _, test := range []struct {
		guarded
		repairs, late, never float64 // upper limits
	}{
		// Without loss there must be no repairs. With little loss there are few, because requests are
		// sufficient.
		{guarded{rate: 1000, loss: 0, row: 1}, 0, 0, 0},
		{guarded{rate: 50, loss: 0.004, row: 1}, 0.02, 0.01, 0},
		{guarded{rate: 5000, loss: 0.005, row: 1}, 0.08, 0.001, 0},
		{guarded{rate: 50, loss: 0.05, row: 1}, 1.1, 0.004, 0},
		{guarded{rate: 1000, loss: 0.02, row: 1}, 0.3, 0.002, 0},
		{guarded{rate: 5000, loss: 0.02, row: 3}, 0.15, 0.002, 0},
		{guarded{rate: 1000, loss: 0.1, row: 1}, 0.6, 0.002, 0},
		{guarded{rate: 1000, loss: 0.1, row: 3}, 0.6, 0.015, 0},
		{guarded{rate: 50, loss: 0.3, row: 1}, 4.2, 0.005, 0.001},
		{guarded{rate: 5000, loss: 0.3, row: 3}, 1, 0.002, 0.001},
	} {
		test.delay = 50 * time.Millisecond
		t.Run(fmt.Sprintf("%d a second, %v%% lost, %d at a time", test.rate, test.loss*100, test.row), func(t *testing.T) {
			t.Parallel()
			repairs, late, never := test.run(t, 10000)
			t.Logf("%.3f repairs for each, %.3f%% late, %.3f%% never", repairs, 100*late, 100*never)
			if repairs > test.repairs || late > test.late || never > test.never {
				t.Error("too many")
			}
		})
	}
}
