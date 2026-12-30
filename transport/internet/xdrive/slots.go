package xdrive

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	stdErrors "errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/signal"
)

const (
	slotMagic                  = "XDRVSL25"
	slotVersion                = 25
	slotDepth                  = 128
	slotDescriptorLen          = 8 + 1 + 4 // sequence, mode, payload length
	slotReceiptOffset          = len(slotMagic) + slotDescriptorLen
	slotHeaderLen              = slotReceiptOffset + receiptWireSize
	maxDescriptionPayloadBytes = 16 << 10
	slotDescription            = 1
	slotEnd                    = 3
	slotMultipart              = 5
	slotStallTimeout           = time.Minute

	mediaGenerationTagBytes   = 8 // Per-block generation tag rejects older laps.
	mediaTagBlockPayloadBytes = 256 << 10
	mediaReadChunkBytes       = 32 << 10          // Payload delivery granularity.
	maxTaggedBodyBytes        = 6 * (1 << 20) / 5 // 1.2 MiB including the per-block sequence tags.
	maxFramePayloadBytes      = maxTaggedBodyBytes - (maxTaggedBodyBytes+mediaTagBlockPayloadBytes-1)/mediaTagBlockPayloadBytes*mediaGenerationTagBytes
	slotPollAhead             = 4 // Empty positions polled beyond the observed frontier.
	slotPollInterval          = 40 * time.Millisecond
)

var (
	errWriteStopped                  = errors.New("write stopped")
	errIncompatibleDriveAnnouncement = errors.New("incompatible Drive announcement")
)

type slotFrame struct {
	generation   int64
	mode         byte
	payloadBytes int
	receipt      custodyReceipt
	data         []byte
}

func (f slotFrame) wireBytes() []byte {
	b := append(make([]byte, 0, slotHeaderLen+len(f.data)), slotMagic...)
	b = binary.BigEndian.AppendUint64(b, uint64(f.generation))
	b = binary.BigEndian.AppendUint32(append(b, f.mode), uint32(f.payloadBytes))
	return append(appendReceipt(b, f.receipt), f.data...)
}

func decodeSlot(description string) (slotFrame, bool) {
	limit := base64.StdEncoding.EncodedLen(slotHeaderLen + maxDescriptionPayloadBytes)
	if len(description) > limit {
		return slotFrame{}, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(description)
	if err != nil || len(b) < slotHeaderLen || string(b[:len(slotMagic)]) != slotMagic {
		return slotFrame{}, false
	}
	d := b[len(slotMagic):slotReceiptOffset]
	generation, mode, size := int64(binary.BigEndian.Uint64(d)), d[8], int(binary.BigEndian.Uint32(d[9:]))
	if generation < 0 || generation == math.MaxInt64 {
		return slotFrame{}, false
	}
	body := b[slotHeaderLen:]
	switch mode {
	case slotDescription:
		if size <= 0 || size > maxDescriptionPayloadBytes || len(body) != size {
			return slotFrame{}, false
		}
	case slotMultipart:
		if size <= maxDescriptionPayloadBytes || size > maxFramePayloadBytes || len(body) != 0 {
			return slotFrame{}, false
		}
	case slotEnd:
		if size != 0 || len(body) != 0 {
			return slotFrame{}, false
		}
	default:
		return slotFrame{}, false
	}
	report, ok := decodeReceipt(b[slotReceiptOffset:slotHeaderLen])
	if !ok {
		return slotFrame{}, false
	}
	return slotFrame{generation: generation, mode: mode, payloadBytes: size, receipt: report, data: body}, true
}

// Slot and watermark IDs travel in the announcement. The name is local.
type slotTable struct {
	Slots              []string `json:"s"`
	Watermark          string   `json:"w"`
	AlternateWatermark string   `json:"a"`
	name               string
	claimed            bool // The server already created the last slot during admission.
}

func (t slotTable) slotName(index int) string {
	return t.name + "/s" + strconv.Itoa(index)
}

func (t slotTable) watermark(index int) (id, name string) {
	if index == 0 {
		return t.Watermark, t.name + "/w0"
	}
	return t.AlternateWatermark, t.name + "/w1"
}

func slotRingIDCount(depth int) int {
	return 2*(depth+2) + 1 // Two slot tables, two watermarks per direction, and the announcement.
}

// Up and Down are relative to the client. Lazy slots are created on first write.
type ring struct {
	Up      slotTable `json:"u"`
	Down    slotTable `json:"d"`
	First   []byte    `json:"first,omitempty"`
	Version int       `json:"v"`
}

var slotIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// The session owns unchecked exclusively until admission succeeds.
func decodeRing(b []byte, session string, depth int, unchecked *sync.Map) (*ring, error) {
	var announcement struct {
		ring
		Lazy bool `json:"lazy"`
	}
	if json.Unmarshal(b, &announcement) != nil {
		return nil, nil
	}
	r := &announcement.ring
	// Pre-versioned Drive announcements use a lazy ring with one watermark per direction.
	if r.Version <= 0 && (!announcement.Lazy || len(r.Up.Slots) == 0 || len(r.Down.Slots) == 0) {
		return nil, nil
	}
	if r.Version != slotVersion || len(r.Up.Slots) != depth || len(r.Down.Slots) != depth || len(r.First) > maxDescriptionPayloadBytes {
		return nil, errIncompatibleDriveAnnouncement
	}
	bind := func(id, name string) bool {
		if !slotIDPattern.MatchString(id) {
			return false
		}
		_, duplicate := unchecked.LoadOrStore(id, flatten(name))
		return !duplicate
	}
	r.Up.name, r.Down.name = uplinkPrefix(session), downlinkPrefix(session)
	for _, t := range []*slotTable{&r.Up, &r.Down} {
		for index := range 2 {
			id, name := t.watermark(index)
			if !bind(id, name) {
				return nil, errIncompatibleDriveAnnouncement
			}
		}
		for i, id := range t.Slots {
			if !bind(id, t.slotName(i)) {
				return nil, errIncompatibleDriveAnnouncement
			}
		}
	}
	return r, nil
}

func lazyRing(session string, depth int, ids []string) ring {
	table := func(name string, batch []string) slotTable {
		return slotTable{Slots: batch[:depth:depth], Watermark: batch[depth], AlternateWatermark: batch[depth+1], name: name}
	}
	return ring{Version: slotVersion, Up: table(uplinkPrefix(session), ids), Down: table(downlinkPrefix(session), ids[depth+2:])}
}

type slotDirection struct {
	*Conn
	store *driveStorage
	table slotTable
	params
}

type custodyReceipt struct {
	revision               uint64
	firstMissingGeneration int64
	acceptedBytes          uint64
	receiveBytesPerSec     uint64 // Observed useful GET service. Zero means unavailable.
	discoveredBytes        uint64 // Unique exact descriptor payload at that same byte sample.
}

const (
	receiptWireSize = 5 * 8
	watermarkMagic  = "XDRVWM25"
)

func appendReceipt(dst []byte, f custodyReceipt) []byte {
	dst = binary.BigEndian.AppendUint64(dst, uint64(f.firstMissingGeneration))
	dst = binary.BigEndian.AppendUint64(dst, f.acceptedBytes)
	dst = binary.BigEndian.AppendUint64(dst, f.revision)
	dst = binary.BigEndian.AppendUint64(dst, f.receiveBytesPerSec)
	return binary.BigEndian.AppendUint64(dst, f.discoveredBytes)
}

func decodeReceipt(raw []byte) (custodyReceipt, bool) {
	if len(raw) != receiptWireSize {
		return custodyReceipt{}, false
	}
	f := custodyReceipt{
		firstMissingGeneration: int64(binary.BigEndian.Uint64(raw[:8])), acceptedBytes: binary.BigEndian.Uint64(raw[8:16]),
		revision:           binary.BigEndian.Uint64(raw[16:24]),
		receiveBytesPerSec: binary.BigEndian.Uint64(raw[24:32]),
		discoveredBytes:    binary.BigEndian.Uint64(raw[32:40]),
	}
	return f, f.firstMissingGeneration >= 0 &&
		(f.revision != 0 || f.firstMissingGeneration == 0 && f.acceptedBytes == 0)
}

func encodeWatermarkReceipt(f custodyReceipt) string {
	return base64.StdEncoding.EncodeToString(appendReceipt([]byte(watermarkMagic), f))
}

func decodeWatermarkReceipt(description string) (custodyReceipt, bool) {
	size := len(watermarkMagic) + receiptWireSize
	if len(description) != base64.StdEncoding.EncodedLen(size) {
		return custodyReceipt{}, false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(description)
	if err != nil || len(raw) != size || string(raw[:len(watermarkMagic)]) != watermarkMagic {
		return custodyReceipt{}, false
	}
	return decodeReceipt(raw[len(watermarkMagic):])
}

// Reader: discover, receive and deliver ordered frames.

// Workers discover descriptions and advance custody. run delivers the stream in order.
type slotReader struct {
	slotDirection
	writer *slotWriter
	ch     chan readChunk

	receiveMu                              sync.Mutex
	reservedHeadBytes, borrowedSharedBytes int64 // Protected by the shared receive pool lock.
	receiveRate                            slotReceiveRate
	discoveredBytes                        uint64      // Exact descriptors, counted once before receiving payload.
	readJobs                               []*readSlot // Registered until the contiguous tail passes.
	localReceipt                           atomic.Pointer[custodyReceipt]
	localReceiptChanged                    *signal.Notifier
	terminal                               atomic.Int64 // END reached ordered delivery.

	discover                    *signal.Notifier
	wake                        *signal.Notifier
	highestDescribedGeneration  atomic.Int64
	lastInboundActivityUnixNano atomic.Int64
	lastLocalWriteUnixNano      atomic.Int64
}

type readSlot struct {
	generation      int64
	headPromotion   context.Context // Promotion selects reserved head memory and HTTP capacity.
	promote         context.CancelFunc
	bodyReady       chan struct{}
	body            chan []byte // Allocated only after receiving the description and reserving memory.
	frontierReached chan struct{}
	verified        bool // Under the reader's receiveMu.
	headBytes       int64
	err             error
	payloadBytes    int
}

func newSlotReader(dir slotDirection, first []byte, writer *slotWriter) *slotReader {
	r := &slotReader{
		slotDirection: dir,
		ch:            make(chan readChunk, 2), wake: signal.NewNotifier(),
		writer:              writer,
		localReceiptChanged: signal.NewNotifier(),
		readJobs:            make([]*readSlot, len(dir.table.Slots)), discover: signal.NewNotifier(),
	}
	initialReceipt := custodyReceipt{}
	r.terminal.Store(-1)
	r.lastInboundActivityUnixNano.Store(time.Now().UnixNano())
	if len(first) != 0 {
		r.discoveredBytes = uint64(len(first))
		initialReceipt = custodyReceipt{revision: 1, firstMissingGeneration: 1, acceptedBytes: uint64(len(first)), discoveredBytes: r.discoveredBytes}
		r.reservedHeadBytes = int64(len(first))
		r.ch <- readChunk{data: first, frameBytes: int64(len(first)), headBytes: int64(len(first))}
	}
	r.localReceipt.Store(&initialReceipt)
	r.highestDescribedGeneration.Store(initialReceipt.firstMissingGeneration - 1) // Establish frame zero before eagerly probing successors.
	return r
}

func (r *slotReader) chunks() <-chan readChunk { return r.ch }
func (r *slotReader) firstMissingGeneration() int64 {
	return r.localReceipt.Load().firstMissingGeneration
}
func (r *slotReader) wait()      { r.wg.Wait() }
func (r *slotReader) Err() error { return cmp.Or(context.Cause(r.ctx), io.EOF) }

func (r *slotReader) Wake() {
	r.lastLocalWriteUnixNano.Store(time.Now().UnixNano())
	r.wake.Signal()
}

func advance(counter *atomic.Int64, n int64) {
	for old := counter.Load(); old < n && !counter.CompareAndSwap(old, n); old = counter.Load() {
	}
}

// Wake only delayed lookups that the observed frontier actually reached.
func (r *slotReader) noteDescribedGeneration(generation int64, payloadBytes int) {
	r.receiveMu.Lock()
	defer r.receiveMu.Unlock()
	r.discoveredBytes += uint64(payloadBytes)
	if old := r.highestDescribedGeneration.Load(); old < generation {
		r.highestDescribedGeneration.Store(generation)
		depth := int64(len(r.readJobs))
		first := max(old+1, generation-depth+1)
		for offset := range generation - first + 1 {
			if j := r.readJobs[(first+offset)%depth]; j != nil && old < j.generation && j.generation <= generation {
				close(j.frontierReached)
			}
		}
		r.discover.Signal()
	}
	if generation > 0 && generation-1 == r.firstMissingGeneration() {
		r.wake.Signal()
	}
}

func waitSlotPoll(ctx context.Context, delay time.Duration, wake, reached <-chan struct{}) {
	select {
	case <-ctx.Done():
	case <-time.After(delay):
	case <-wake:
	case <-reached:
	}
}

func (r *slotReader) readFrame(ctx context.Context, j *readSlot, f slotFrame, get *receiveGET) error {
	if f.mode == slotEnd {
		return nil
	}
	if f.mode == slotDescription {
		defer get.finish()
	}
	headBytes, err := r.reserveReadBuffer(ctx, j.headPromotion.Done(), int64(f.payloadBytes))
	if err != nil {
		return err
	}
	j.payloadBytes, j.headBytes = f.payloadBytes, headBytes
	j.body = make(chan []byte, f.payloadBytes/mediaReadChunkBytes+2) // First 4 KiB and final partial chunk.
	close(j.bodyReady)
	if f.mode == slotDescription {
		j.body <- f.data
		r.acceptPayload(get, len(f.data), j)
		return nil
	}
	return r.readMultipartPayload(ctx, j)
}

const slotSparseProbeInterval = 5 * time.Second

func (r *slotReader) fetch(ctx context.Context, j *readSlot) (err error) {
	defer func() {
		j.err = err
		if j.body == nil {
			close(j.bodyReady)
		} else {
			close(j.body)
		}
	}()
	generation := j.generation
	depth := int64(len(r.table.Slots))
	rescueHead := func() bool {
		return generation == r.firstMissingGeneration() && !r.store.cooling()
	}
	// Promotion interrupts admission, not an exact GET already in progress.
	search := context.WithValue(ctx, spanRescueKey{}, spanRescue{j.headPromotion, rescueHead})
	priority := context.WithValue(ctx, headKey{}, priorityMetadata)
	priority = context.WithValue(priority, spanRescueKey{}, spanRescue{eligible: rescueHead})
	// Let the first publication arrive before spending the cold scan's nearest probe.
	probeAt := time.Unix(0, r.lastInboundActivityUnixNano.Load()).Add(r.maxPollInterval)
	var offset int64
	var gapSince time.Time
	retriedMetadata := false
	useAlternate := false
	delay, wake := r.maxPollInterval, j.headPromotion.Done()
	var reached <-chan struct{}
	for ; ctx.Err() == nil; waitSlotPoll(ctx, delay, wake, reached) {
		head, frontier := r.firstMissingGeneration(), r.highestDescribedGeneration.Load()
		incoming := time.Since(time.Unix(0, r.lastInboundActivityUnixNano.Load())) < r.eagerWindow
		readCtx, target := search, generation
		wake, delay, reached = j.headPromotion.Done(), slotPollInterval, nil
		if !incoming {
			delay = r.maxPollInterval
		}
		if generation == head {
			readCtx, wake = priority, r.wake.Wait()
			if incoming || time.Since(time.Unix(0, r.lastLocalWriteUnixNano.Load())) < r.eagerWindow {
				delay = 25 * time.Millisecond
			}
		} else if generation > frontier && (!incoming || frontier < 0) {
			// While inbound activity is absent, only the first successor
			// may scan the ring. Local writes only accelerate the head.
			reached = j.frontierReached
			if generation != head+1 || frontier >= head {
				continue
			}
			delay = r.maxPollInterval
			if time.Now().Before(probeAt) || r.store.cooling() {
				continue
			}
			// Recheck our own slot after the cold sweep and each distant probe.
			// Otherwise a late publication can wait an entire ring rotation.
			if depth == 2 || probeAt.IsZero() && (frontier >= 0 || offset >= min(depth-1, slotPollAhead)) {
				probeAt = time.Now().Add(slotSparseProbeInterval)
			} else {
				if offset > 0 {
					target += 1 + (offset-1)%(depth-2) // Rotate beyond the nearest slot.
				}
				offset++
				probeAt = time.Time{}
			}
		}
		ownTarget := target == generation
		id := r.table.Slots[target%depth]
		var cancelRead context.CancelFunc
		if retriedMetadata {
			readCtx = context.WithValue(readCtx, spanRescueKey{}, spanRescue{})
			if useAlternate {
				useAlternate = false
				readCtx = context.WithValue(readCtx, headKey{}, alternateMetadata)
				readCtx, cancelRead = context.WithTimeout(readCtx, driveSpanRescueInterval)
			}
		}
		if !ownTarget {
			// A rotating probe cannot supply this job's body.
			readCtx = context.WithValue(j.headPromotion, spanRescueKey{}, spanRescue{})
		}
		get := receiveGET{reader: r}
		if ownTarget {
			readCtx = context.WithValue(readCtx, receiveGETKey{}, &get)
		}
		// Only the slot's own description authorizes its body.
		file, err := r.store.readFile(readCtx, id, "description")
		f, ok := decodeSlot(file.Description)
		exactTarget := err == nil && ok && f.generation == target
		if !ownTarget || !exactTarget || f.mode != slotDescription {
			get.finish()
		}
		if cancelRead != nil {
			cancelRead()
		}
		if !retriedMetadata && head == generation && err == errStalled && rescueHead() {
			retriedMetadata, useAlternate = true, true
		}
		if exactTarget {
			// A probe can advance discovery and offer a receipt. Only
			// the worker for the exact generation takes its payload.
			advance(&r.lastInboundActivityUnixNano, time.Now().UnixNano())
			r.writer.offerPeerReceipt(f.receipt)
			if !ownTarget {
				r.noteDescribedGeneration(target, 0)
				continue
			}
			r.noteDescribedGeneration(generation, f.payloadBytes)
			return r.readFrame(ctx, j, f, &get)
		}
		if err == errDriveScope || isAuthError(err) {
			return err
		}
		if !ownTarget {
			continue
		}
		sameSlot := err == nil && ok && f.generation%depth == target%depth
		if sameSlot && f.generation > generation {
			return errors.New("Drive slot ", generation, " was overwritten by sequence ", f.generation)
		}
		// First-lap files are created at first publication. An empty or older
		// descriptor in the right slot is also a normal wait for publication.
		notYetPublished := err == errNotFound && target < depth ||
			err == nil && (file.Description == "" || sameSlot)
		if notYetPublished && generation > head && frontier < generation {
			delay, reached = max(delay, r.maxPollInterval), j.frontierReached
		}
		// A later frame can be visible while this PUT is still in flight.
		if head != generation || notYetPublished {
			gapSince = time.Time{}
		} else if gapSince.IsZero() {
			gapSince = time.Now()
		} else if time.Since(gapSince) >= slotStallTimeout {
			return errors.New("Drive slot ", generation, " did not become readable").Base(err)
		}
	}
	return ctx.Err()
}

var (
	errSlotReadAbandoned = stdErrors.New("XDrive connection closed with unread data")
	errMediaGeneration   = stdErrors.New("unexpected Drive media generation")
)

// A Description supplies bytes and completion together. Multipart chunks
// supply bytes immediately, while only the exact EOF completes the frame.
func (r *slotReader) acceptPayload(get *receiveGET, n int, complete *readSlot) {
	r.receiveMu.Lock()
	defer r.receiveMu.Unlock()
	before := r.localReceipt.Load()
	next := *before
	if complete != nil {
		complete.verified = true
		for next.firstMissingGeneration < math.MaxInt64 {
			index := next.firstMissingGeneration % int64(len(r.readJobs))
			job := r.readJobs[index]
			if job == nil || !job.verified {
				break
			}
			r.readJobs[index] = nil
			next.firstMissingGeneration++
		}
	}
	advanced := next.firstMissingGeneration != before.firstMissingGeneration
	if n > 0 {
		next.acceptedBytes += uint64(n)
		next.discoveredBytes = r.discoveredBytes
		meter := &r.receiveRate
		light := next.discoveredBytes-next.acceptedBytes < serviceSampleBytes
		if light && next.discoveredBytes-before.acceptedBytes >= serviceSampleBytes {
			// Every open GET spans the point where the known supply ran low.
			for _, active := range meter.active {
				active.underfed = true
			}
		}
		if light || get.underfed {
			meter.lastUnderfedByte = next.acceptedBytes
		}
		get.underfed = light
		next.receiveBytesPerSec = meter.retain(get, n)
		// When backlog appears, only a sample entirely served under load
		// can identify a reader bottleneck. C and D remain current.
		if !light && meter.lastUnderfedByte != 0 {
			if meter.bytes >= serviceSampleBytes && next.acceptedBytes-meter.bytes >= meter.lastUnderfedByte &&
				meter.occupied() > meter.reported {
				meter.lastUnderfedByte = 0
			} else {
				next.receiveBytesPerSec = 0
			}
		}
	} else if !advanced {
		return
	}
	next.revision++
	r.localReceipt.Store(&next)
	r.localReceiptChanged.Signal()
	if advanced {
		if j := r.readJobs[next.firstMissingGeneration%int64(len(r.readJobs))]; j != nil {
			j.promote()
		}
		r.discover.Signal()
	}
}

// Admit jobs in delivery order, within the proof horizon and the lookahead of
// the head or observed publications. Existing jobs have their own direct wakes.
func (r *slotReader) discoverSlots(ctx context.Context, first int64, jobs chan<- *readSlot) {
	defer close(jobs)
	depth := int64(len(r.table.Slots))
	for generation := first; ctx.Err() == nil && generation < math.MaxInt64; generation++ {
		for {
			head := r.firstMissingGeneration()
			if generation-head < depth && generation-max(head, r.highestDescribedGeneration.Load()) <= slotPollAhead {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-r.discover.Wait():
			}
		}
		j := &readSlot{generation: generation, bodyReady: make(chan struct{}), frontierReached: make(chan struct{})}
		j.headPromotion, j.promote = context.WithCancel(ctx)
		select {
		case jobs <- j:
		case <-ctx.Done():
			j.promote()
			return
		}
		slotIndex := generation % depth
		r.receiveMu.Lock()
		r.readJobs[slotIndex] = j
		if generation == r.firstMissingGeneration() {
			j.promote()
		}
		r.receiveMu.Unlock()
		r.wg.Go(func() {
			defer j.promote() // Release the child context even if this job finishes out of order.
			r.fetch(ctx, j)
		})
	}
}

func (r *slotReader) run() {
	ctx, stop := context.WithCancel(r.ctx)
	defer func() {
		close(r.ch)
		stop()
		if r.terminal.Load() >= 0 {
			waitFor(r.ctx, r.writer.receipts.terminalDone, nil)
		}
	}()
	jobs := make(chan *readSlot, len(r.table.Slots)-1)
	r.wg.Go(func() { r.discoverSlots(ctx, r.firstMissingGeneration(), jobs) })
	for j := range jobs {
		<-j.bodyReady
		if j.body != nil {
			remaining := j.payloadBytes
			for b := range j.body {
				chunk := readChunk{data: b}
				remaining -= len(b)
				if remaining == 0 {
					chunk.frameBytes, chunk.headBytes = int64(j.payloadBytes), j.headBytes
				}
				if err := sendUntil(ctx, r.ch, chunk, nil, r.closing); err != nil {
					if ctx.Err() == nil {
						r.fail(errSlotReadAbandoned)
					}
					return
				}
			}
		}
		if j.err != nil {
			r.fail(j.err)
			return
		}
		if j.body == nil {
			r.terminal.Store(j.generation)
			r.acceptPayload(nil, 0, j)
			return
		}
	}
}

// Each reader has room for one head. Only ahead-of-order storage and
// the part of a head exceeding its remaining allowance use this pool.
type slotReceivePool struct {
	mu              sync.Mutex
	freeSharedBytes int64
	changed         chan struct{}
}

func newSlotReceivePool(mediaPermits int) *slotReceivePool {
	frames := max(0, mediaPermits-1)
	return &slotReceivePool{freeSharedBytes: int64(frames) * maxFramePayloadBytes, changed: make(chan struct{})}
}

// Only the head can use this connection's reserve. Take any remainder
// from shared space in the same transaction, or wait without holding bytes.
func (r *slotReader) reserveReadBuffer(ctx context.Context, head <-chan struct{}, size int64) (int64, error) {
	p := r.store.receive
	p.mu.Lock()
	defer p.mu.Unlock()
	var reserved int64
	for ctx.Err() == nil {
		wake := head
		if isClosedChan(head) {
			reserved = min(size, maxFramePayloadBytes-r.reservedHeadBytes)
			wake = nil
		}
		if shared := size - reserved; shared <= p.freeSharedBytes {
			r.reservedHeadBytes += reserved
			r.borrowedSharedBytes += shared
			p.freeSharedBytes -= shared
			return reserved, nil
		}
		changed := p.changed
		p.mu.Unlock()
		waitFor(ctx, changed, wake)
		p.mu.Lock()
	}
	return 0, ctx.Err()
}

func (r *slotReader) releaseReadBuffer(size, reserved int64) {
	p := r.store.receive
	p.mu.Lock()
	defer p.mu.Unlock()
	r.reservedHeadBytes -= reserved
	r.borrowedSharedBytes -= size - reserved
	p.freeSharedBytes += size - reserved
	close(p.changed)
	p.changed = make(chan struct{})
}

type receiveGETKey struct{}

// The attempt starts at dispatch. Its last useful read can precede
// validation or admission of a Description into the receive buffer.
type receiveGET struct {
	reader               *slotReader
	start, end, retained time.Time
	underfed             bool
}

type receiveSpan struct {
	start, end time.Time
	bytes      uint64
}

type slotReceiveRate struct {
	bytes, rate      uint64
	lastUnderfedByte uint64
	busy, reported   time.Duration
	active           []*receiveGET // In dispatch order under receiveMu.
	spans            []receiveSpan // Disjoint useful intervals, oldest first.
}

func (g *receiveGET) begin() {
	r := g.reader
	r.receiveMu.Lock()
	g.start, g.end, g.retained = time.Now(), time.Time{}, time.Time{}
	g.underfed = r.discoveredBytes-r.localReceipt.Load().acceptedBytes < serviceSampleBytes
	r.receiveRate.active = append(r.receiveRate.active, g)
	r.receiveMu.Unlock()
}

func (g *receiveGET) finish() {
	if g.start.IsZero() {
		return
	}
	g.reader.receiveMu.Lock()
	defer g.reader.receiveMu.Unlock()
	r := &g.reader.receiveRate
	i := slices.Index(r.active, g)
	r.active = slices.Delete(r.active, i, i+1)
	g.start = time.Time{}
	// A still-empty GET can later bridge completed intervals.
	keep := 0
	for keep+1 < len(r.spans) && (len(r.active) == 0 || r.spans[keep].end.Before(r.active[0].start)) {
		keep++
	}
	for _, span := range r.spans[:keep] {
		r.busy += span.end.Sub(span.start)
	}
	r.spans = slices.Delete(r.spans, 0, keep)
}

// Pruned intervals and the live union share a single busy clock.
func (r *slotReceiveRate) occupied() time.Duration {
	d := r.busy
	for _, span := range r.spans {
		d += span.end.Sub(span.start)
	}
	return d
}

// Only new bytes are added. A later chunk extends the same GET interval,
// and a late Description can connect several previously separate intervals.
func (r *slotReceiveRate) retain(g *receiveGET, n int) uint64 {
	// A late Description brings its own interval, even if its read ended
	// before another GET closed the last sample. A streaming GET contributes
	// only the interval since its previous retained chunk.
	span := receiveSpan{start: cmp.Or(g.retained, g.start), end: g.end, bytes: uint64(n)}
	g.retained = g.end
	// Close the cohort on the next distinct timestamp so concurrent
	// completions at the boundary contribute to the same occupied time.
	if r.bytes >= serviceSampleBytes && !g.end.Equal(r.spans[len(r.spans)-1].end) {
		if total := r.occupied(); total > r.reported {
			r.bytes, r.reported = 0, total
		}
	}
	r.bytes += uint64(n)
	right := len(r.spans)
	for right > 0 && r.spans[right-1].start.After(span.end) {
		right--
	}
	left := right
	for left > 0 && !r.spans[left-1].end.Before(span.start) {
		left--
		previous := r.spans[left]
		span.bytes += previous.bytes
		if previous.start.Before(span.start) {
			span.start = previous.start
		}
		if previous.end.After(span.end) {
			span.end = previous.end
		}
	}
	r.spans = slices.Replace(r.spans, left, right, span)
	latest := r.spans[len(r.spans)-1]
	if r.bytes >= serviceSampleBytes {
		if active := r.occupied() - r.reported; active > 0 {
			r.rate = windowScale(r.bytes, uint64(time.Second), uint64(active))
		}
	}
	if r.rate > 0 {
		return r.rate
	}
	if elapsed := latest.end.Sub(latest.start); elapsed > 0 {
		return windowScale(latest.bytes, uint64(time.Second), uint64(elapsed))
	}
	return 0
}

// Stream the entire body once. Resume an interrupted GET at the tagged block
// containing the next undelivered byte, even if Drive returns the whole file.
func (r *slotReader) readMultipartPayload(ctx context.Context, job *readSlot) error {
	s := r.store
	generation, size := job.generation, job.payloadBytes
	id := r.table.Slots[generation%int64(len(r.table.Slots))]
	head := job.headPromotion.Done()
	ctx = context.WithValue(ctx, spanRescueKey{}, spanRescue{job.headPromotion, func() bool {
		return isClosedChan(head) && !s.cooling()
	}})
	const blockBytes = mediaTagBlockPayloadBytes + mediaGenerationTagBytes
	blocks := (size + mediaTagBlockPayloadBytes - 1) / mediaTagBlockPayloadBytes
	taggedBytes := size + blocks*mediaGenerationTagBytes
	nextPayloadOffset := 0 // Payload offset of the next undelivered chunk.
	read := &mediaRead{generation: generation, head: head}
	measurement := receiveGET{reader: r}
	ctx = context.WithValue(ctx, mediaReadKey{}, read)
	ctx = context.WithValue(ctx, receiveGETKey{}, &measurement)
	var readAttemptAt, headersAt time.Time
	var readErr error
	var requestedBlock int // Last block when only EOF is missing.
	read.consume = func(resp *http.Response) error {
		headersAt = time.Now()
		from := requestedBlock
		switch resp.StatusCode {
		case http.StatusOK:
			from = 0
		case http.StatusPartialContent:
			if resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", from*blockBytes, taggedBytes-1, taggedBytes) {
				return errDriveRange
			}
		default:
			return fmt.Errorf("unexpected Drive media response: HTTP %d", resp.StatusCode)
		}
		expectedTaggedBytes := taggedBytes - from*blockBytes
		if resp.ContentLength >= 0 && resp.ContentLength != int64(expectedTaggedBytes) {
			return errDriveRange
		}
		var tag [mediaGenerationTagBytes]byte
		for block, payloadOffset := from, from*mediaTagBlockPayloadBytes; block < blocks; block++ {
			if _, readErr = io.ReadFull(resp.Body, tag[:]); readErr != nil {
				return readErr
			}
			if seq := int64(binary.BigEndian.Uint64(tag[:])); seq != generation {
				if block == from && seq >= 0 && seq < generation {
					return errDriveRange
				}
				return fmt.Errorf("%w: block %d carries %d, expected %d", errMediaGeneration, block, seq, generation)
			}
			end := min(payloadOffset+mediaTagBlockPayloadBytes, size)
			if skip := min(end, nextPayloadOffset) - payloadOffset; skip > 0 {
				if _, readErr = io.CopyN(io.Discard, resp.Body, int64(skip)); readErr != nil {
					return readErr
				}
				payloadOffset += skip
			}
			for payloadOffset < end {
				chunkSize := mediaReadChunkBytes
				if payloadOffset == 0 { // Expose the earliest bytes without waiting for 32 KiB.
					chunkSize = 4 << 10
				}
				b := make([]byte, min(chunkSize, end-payloadOffset))
				if _, readErr = io.ReadFull(resp.Body, b); readErr != nil {
					return readErr
				}
				n := len(b)
				measurement.end = time.Now()
				job.body <- b
				nextPayloadOffset += n
				advance(&r.lastInboundActivityUnixNano, measurement.end.UnixNano())
				r.acceptPayload(&measurement, n, nil)
				payloadOffset += n
			}
		}
		if _, readErr = io.ReadFull(resp.Body, tag[:1]); readErr != io.EOF {
			return errors.New("Drive media did not end at the declared length").Base(readErr)
		}
		r.acceptPayload(nil, 0, job)
		errors.LogDebug(ctx, "xdrive span seq ", generation, " blocks ", from, "-", blocks, " status ", resp.StatusCode, " bytes ", expectedTaggedBytes, " headers ", headersAt.Sub(readAttemptAt), " body ", time.Since(headersAt))
		return nil
	}
	visibilityMisses, previousStart := 0, -1
	for {
		before := nextPayloadOffset
		readAttemptAt, headersAt, readErr = time.Now(), time.Time{}, nil
		requestedBlock = min(nextPayloadOffset/mediaTagBlockPayloadBytes, blocks-1)
		if requestedBlock != 0 {
			read.byteRange = fmt.Sprintf("bytes=%d-%d", requestedBlock*blockBytes, taggedBytes-1)
		}
		_, err := s.getMedia(ctx, id, 0)
		if err == nil || ctx.Err() != nil {
			return err
		}
		if nextPayloadOffset > before {
			visibilityMisses = 0
		}
		switch {
		case err == errDriveRange || err == errNotFound:
			// An older file may be shorter, or may not be visible at all.
			visibilityMisses++
			if visibilityMisses >= driveMediaVisibilityAttempts {
				return err
			}
		case readErr != nil || headersAt.IsZero() && err == errStalled:
			// One interruption may retry at a new offset. Visibility
			// misses do not spend that retry.
			if nextPayloadOffset <= previousStart {
				return err
			}
			previousStart = before
			ctx = context.WithValue(ctx, spanRescueKey{}, spanRescue{}) // Never shorten the resume.
		default:
			return err
		}
		errors.LogDebug(ctx, "xdrive span retry seq ", generation, " blocks ", requestedBlock, "-", blocks, " emitted ", nextPayloadOffset, " elapsed ", time.Since(readAttemptAt), " err ", err)
		if err := sleepContext(ctx, requestInitialBackoff); err != nil {
			return err
		}
	}
}

// Writer: plan, issue and settle frames.

const (
	maxLocalUnsettledBytes   = 8 << 20
	slotGatherDelay          = 2 * time.Millisecond
	baseWatermarkPollDelay   = 100 * time.Millisecond
	minMultipartPayloadBytes = maxDescriptionPayloadBytes + 1
)

type slotSend struct {
	startByteOffset uint64
	writeSettled    bool
}

// mu owns the queue, allocation, proof, and slot-generation lifetimes. It is
// never held while acquiring a Drive permit, writing an object, or waiting.
type slotWriter struct {
	dataStarts               [10]time.Time // Successful admission of distinct D/M generations, per direction.
	peerReceipt              custodyReceipt
	issuedBytes              uint64
	settledPayloadBytes      uint64
	packing                  slotPackingRate
	creditBlockedPrefixBytes int // Exact ready media prefix held by the byte gate at the next FIFO generation.
	slotDirection
	reader              *slotReader
	receipts            receiptPublisher
	watermarkDemand     watermarkReadDemand
	cancelWatermarkRead context.CancelFunc
	first               chan<- []byte
	done                chan struct{}
	stopped             chan struct{}
	writeToken          chan struct{}
	workers             sync.WaitGroup

	mu                    sync.Mutex
	changed               chan struct{}
	readyQueue            []byte
	readySince            time.Time
	shortPrefixBytes      int
	preparing             bool // The next FIFO generation has one admission owner.
	preferOrdinaryCarrier bool // A selected carrier has not had to queue for a Drive permit.
	localUnsettledJobs    int
	nextWriteGeneration   int64
	slots                 []slotSend
}

func newSlotWriter(dir slotDirection, first chan<- []byte) *slotWriter {
	w := &slotWriter{
		slotDirection: dir, first: first, done: make(chan struct{}), stopped: make(chan struct{}), changed: make(chan struct{}), writeToken: make(chan struct{}, 1),
		receipts: receiptPublisher{terminalDone: make(chan struct{})},
		slots:    make([]slotSend, len(dir.table.Slots)),
	}
	return w
}

func (w *slotWriter) wakeLocked() {
	close(w.changed)
	w.changed = make(chan struct{})
}

func (w *slotWriter) writeUntil(p []byte, deadline, closing <-chan struct{}) (int, error) {
	if err := sendUntil(w.ctx, w.writeToken, struct{}{}, deadline, closing); err != nil {
		return 0, err
	}
	defer func() { <-w.writeToken }()
	n := 0
	for n < len(p) {
		w.mu.Lock()
		if w.ctx.Err() != nil || isClosedChan(deadline) || isClosedChan(closing) {
			w.mu.Unlock()
			return n, cmp.Or[error](context.Cause(w.ctx), errWriteStopped)
		}
		limit := w.frameLimit()
		if room := limit - len(w.readyQueue); room > 0 {
			size := min(room, len(p)-n)
			if len(w.readyQueue) == 0 {
				w.readySince = time.Now()
			}
			// A short write before a large one can carry a response header.
			// Consecutive short writes during an upload are one bulk stream.
			if n == 0 && len(w.readyQueue) == w.shortPrefixBytes && len(p) <= maxDescriptionPayloadBytes {
				if end := w.shortPrefixBytes + size; end <= maxDescriptionPayloadBytes {
					w.shortPrefixBytes = end
				} else if w.preparing || w.localUnsettledJobs != 0 {
					w.shortPrefixBytes = 0
				}
			}
			if need := len(w.readyQueue) + size; need > cap(w.readyQueue) {
				queued := make([]byte, len(w.readyQueue), min(limit, max(need, 2*cap(w.readyQueue))))
				copy(queued, w.readyQueue)
				w.readyQueue = queued
			}
			w.readyQueue = append(w.readyQueue, p[n:n+size]...)
			n += size
			w.wakeLocked()
			w.mu.Unlock()
			continue
		}
		ready := w.changed
		w.mu.Unlock()
		select {
		case <-ready:
		case <-w.ctx.Done():
		case <-deadline:
		case <-closing:
		}
	}
	return n, nil
}

func (w *slotWriter) Close() error {
	<-w.done // Conn.Close owns the shutdown deadline.
	return context.Cause(w.ctx)
}

// Sequential issue installs exactly one record per generation. Before the
// next write, its cell still holds the preceding lap's local PUT result.
func (w *slotWriter) ringReuseAdmission() (ready bool, requiredReadTail int64) {
	nextWriteGeneration := w.nextWriteGeneration
	depth := int64(len(w.slots))
	if nextWriteGeneration < depth {
		return true, 0
	}
	// The previous lap owns this cell until T has passed it and its PUT settled.
	if !w.slots[nextWriteGeneration%depth].writeSettled {
		return false, 0
	}
	tail := nextWriteGeneration - depth + 1
	if w.peerReceipt.firstMissingGeneration < tail {
		return false, tail
	}
	return true, 0
}

func (w *slotWriter) takeReadyPrefixLocked(size int) []byte {
	if size == 0 {
		return nil
	}
	// The FIFO advances by slicing; future appends cannot overwrite this prefix.
	queue := w.readyQueue
	w.readyQueue = queue[size:]
	w.shortPrefixBytes = max(0, w.shortPrefixBytes-size)
	if len(w.readyQueue) == 0 {
		w.readyQueue = nil
	}
	if limit := w.frameLimit(); len(queue) >= limit && len(w.readyQueue) < limit {
		w.wakeLocked() // The FIFO has space before the HTTP handoff.
	}
	return queue[:size:size]
}

func (w *slotWriter) begin(plan slotWritePlan) {
	generation, size, mode := w.nextWriteGeneration, plan.payloadBytes, plan.mode
	depth := int64(len(w.slots))
	slotIndex := generation % depth
	short := mode == slotDescription && size <= w.shortPrefixBytes
	w.preparing = true
	w.preferOrdinaryCarrier = true
	w.workers.Go(func() {
		id := w.table.Slots[slotIndex]
		name := ""
		if generation < depth && !(w.table.claimed && generation == depth-1) {
			name = w.table.slotName(int(slotIndex))
		}
		var firstPayload []byte
		var receipt custodyReceipt
		ctx := context.WithValue(w.ctx, onOrdinaryPermitQueuedKey{}, func() {
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.nextWriteGeneration == generation && w.preferOrdinaryCarrier {
				w.preferOrdinaryCarrier = false
				w.wakeLocked()
			}
		})
		// Data may be waiting for earlier uploads to release the shared lane.
		// Close bounds draining; END has its own admission deadline.
		admit := ctx
		if mode == slotEnd {
			var cancel context.CancelFunc
			admit, cancel = context.WithTimeout(ctx, slotStallTimeout)
			defer cancel()
		}
		err := w.store.writeFile(ctx, admit, id, name, mode == slotMultipart, func(file *driveFile) ([]byte, []byte, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.ctx.Err() != nil {
				return nil, nil, context.Cause(w.ctx)
			}
			// Queue, settled PUTs and credit can advance during admission.
			// The permit owner now holds the original prefix. An earlier
			// unpaid request cannot hide a larger payable one at replan.
			w.creditBlockedPrefixBytes = 0
			if mode == slotMultipart && size < w.segmentBytes {
				if ready := w.nextWritePlan(); ready.payloadBytes > size && ready.requiredAcceptedBytes == 0 {
					plan, size = ready, ready.payloadBytes
				}
			}
			data := w.takeReadyPrefixLocked(size)
			receipt = *w.reader.localReceipt.Load()
			f := slotFrame{generation: generation, mode: mode, payloadBytes: size, receipt: receipt, data: data}
			var payload []byte
			if mode == slotMultipart {
				payload, f.data = data, nil
			}
			wire := f.wireBytes()
			var tag []byte
			if mode == slotMultipart {
				tag = wire[len(slotMagic) : len(slotMagic)+mediaGenerationTagBytes]
			} else if generation == 0 && mode == slotDescription {
				firstPayload = wire[slotHeaderLen:]
			}
			file.Description = base64.StdEncoding.EncodeToString(wire)
			return payload, tag, nil
		}, func(admit context.Context) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			if err := admit.Err(); err != nil {
				return err
			}
			w.slots[slotIndex] = slotSend{startByteOffset: w.issuedBytes}
			w.nextWriteGeneration++
			w.localUnsettledJobs++
			if mode != slotEnd {
				now := time.Now()
				w.dataStarts[generation%int64(len(w.dataStarts))] = now
				w.observePayloadIssue(now)
				rate := cmp.Or(w.packing.rate, uint64(seedPayloadRate))
				due := now
				if short && w.packing.nextDataAt.After(now) {
					// An immediately usable short prefix still pays for its bytes.
					due = w.packing.nextDataAt
				}
				w.packing.nextDataAt = due.Add(time.Duration(windowScale(uint64(size), uint64(time.Second), rate)))
			}
			w.issuedBytes += uint64(size)
			if firstPayload != nil && w.first != nil {
				w.first <- firstPayload
				w.first = nil
			}
			firstPayload = nil
			if receipt.revision > w.receipts.lastDispatchedRevision() {
				w.receipts.failedSince = time.Time{}
			}
			w.receipts.ordinaryRevision = receipt.revision
			if mode != slotMultipart {
				w.receipts.coalescedRevision = receipt.revision
			}
			w.preparing = false
			w.preferOrdinaryCarrier = false
			w.wakeLocked()
			return nil
		})
		w.mu.Lock()
		defer w.mu.Unlock()
		if err != nil {
			w.fail(err) // A possibly applied mutation permanently stops reuse.
			return
		}
		// A Multipart descriptor is not available until the upload commits.
		w.receipts.coalescedRevision = max(w.receipts.coalescedRevision, receipt.revision)
		w.slots[slotIndex].writeSettled = true
		w.localUnsettledJobs--
		w.settlePayload(size, time.Now())
		w.resetIdlePacking()
		w.markProgress()
		if mode == slotEnd {
			close(w.done)
		}
		w.wakeLocked()
	})
}

func (w *slotWriter) run() {
	defer func() {
		w.workers.Wait()
		if !isClosedChan(w.done) {
			close(w.done)
		}
		close(w.stopped)
	}()
	for {
		w.mu.Lock()
		if w.ctx.Err() != nil {
			w.mu.Unlock()
			return
		}
		closing := isClosedChan(w.closing)
		var gather, pace time.Duration
		if !isClosedChan(w.done) {
			gather, pace = w.scheduleDataLocked(closing)
		}
		delay := w.scheduleWatermarkLocked(gather)
		if pace > 0 && (delay <= 0 || pace < delay) {
			delay = pace
		}
		ready := w.changed
		w.mu.Unlock()
		var tick <-chan time.Time
		if delay > 0 {
			tick = time.After(delay)
		}
		stop := w.closing
		if closing {
			stop = nil
		}
		select {
		case <-w.ctx.Done():
		case <-stop:
		case <-ready:
		case <-w.reader.localReceiptChanged.Wait():
		case <-tick:
		}
	}
}

func (w *slotWriter) scheduleDataLocked(closing bool) (gather, pace time.Duration) {
	if w.nextWriteGeneration == math.MaxInt64 {
		w.fail(stdErrors.New("Drive slot sequence exhausted"))
		return 0, 0
	}
	if w.preparing {
		return 0, 0
	}
	// Only a blocked slot or payload leaves a poll target after this decision.
	var demand watermarkReadDemand
	defer func() {
		if w.watermarkDemand != demand {
			w.watermarkDemand = demand
			w.wakeLocked()
		}
		w.cancelSatisfiedReadLocked()
	}()
	w.updatePackingRate()
	if len(w.readyQueue) == 0 {
		if !closing || w.localUnsettledJobs != 0 {
			return 0, 0
		}
	}
	if ready, tail := w.ringReuseAdmission(); !ready {
		demand.firstMissingGeneration = tail
		return 0, 0
	}
	if len(w.readyQueue) == 0 {
		w.begin(slotWritePlan{mode: slotEnd})
		return 0, 0
	}
	p := w.nextWritePlan()
	if p.payloadBytes == 0 {
		return p.gatherDelay, 0
	}
	if p.requiredAcceptedBytes > w.peerReceipt.acceptedBytes {
		if p.mode == slotMultipart {
			w.creditBlockedPrefixBytes = p.payloadBytes
		}
		demand.acceptedBytes = p.requiredAcceptedBytes
		return 0, 0
	}
	oldest := w.dataStarts[w.nextWriteGeneration%int64(len(w.dataStarts))]
	due := oldest.Add(time.Second)
	short := p.mode == slotDescription && p.payloadBytes <= w.shortPrefixBytes
	if !short && w.packing.nextDataAt.After(due) {
		due = w.packing.nextDataAt
	}
	if wait := time.Until(due); wait > 0 {
		return 0, wait
	}
	w.begin(p)
	return 0, 0
}

type slotWritePlan struct {
	payloadBytes          int
	mode                  byte
	gatherDelay           time.Duration
	requiredAcceptedBytes uint64
}

func (w *slotWriter) unsettledBytes() int {
	return int(w.issuedBytes - w.settledPayloadBytes)
}

func (w *slotWriter) nextWritePlan() slotWritePlan {
	queued, frameLimit := len(w.readyQueue), w.frameLimit()
	if queued == 0 {
		return slotWritePlan{}
	}
	flight := w.unsettledBytes()
	room := maxLocalUnsettledBytes - flight
	available := min(room, w.availableCredit())
	size, mode := min(queued, frameLimit), byte(slotDescription)
	// A short burst can finish in two inline writes. With mixed service,
	// use an inline opportunity for partial data, never split a full paid M.
	inlineOpportunity := size < frameLimit && size <= room && (queued+flight <= 4*maxDescriptionPayloadBytes || w.mixedService() && size > available)
	if inlineOpportunity && size > maxDescriptionPayloadBytes && available >= maxDescriptionPayloadBytes &&
		w.creditBlockedPrefixBytes == 0 &&
		len(w.store.permits[metadataLane]) < cap(w.store.permits[metadataLane]) {
		size = maxDescriptionPayloadBytes
	} else if short := w.shortPrefixBytes; short != 0 && queued-short > maxDescriptionPayloadBytes {
		size = min(short, frameLimit)
	} else {
		inline := size <= maxDescriptionPayloadBytes
		fullInline := inline && size == frameLimit
		continuing := !w.preparing && w.localUnsettledJobs != 0 && size < frameLimit &&
			w.creditBlockedPrefixBytes == 0
		if (inline || w.shortPrefixBytes != 0 || continuing) && !fullInline && !isClosedChan(w.closing) {
			if due := time.Until(w.readySince.Add(slotGatherDelay)); due > 0 {
				return slotWritePlan{gatherDelay: due}
			}
		}
		if inline {
			size = min(size, room)
		} else {
			mode = slotMultipart
		}
	}
	minimum := 1
	if mode == slotMultipart {
		minimum = minMultipartPayloadBytes
	}
	if available >= minimum {
		return slotWritePlan{payloadBytes: min(size, available), mode: mode}
	}
	if size > room {
		return slotWritePlan{}
	}
	// Both C and D can free room. Recheck on the next byte receipt.
	plan := slotWritePlan{payloadBytes: size, mode: mode, requiredAcceptedBytes: w.peerReceipt.acceptedBytes + 1}
	return plan
}

func (w *slotWriter) observePayloadIssue(now time.Time) {
	a := &w.packing
	if a.putStart.IsZero() {
		a.putStart = now
		if a.putGoal == 0 {
			// Measure all completions during the interval. Older pending
			// bytes alone cannot satisfy the new work requirement.
			a.putFrom = w.settledPayloadBytes
			a.putGoal = w.issuedBytes + serviceSampleBytes
			a.putUnderfed = false
		}
	} else if w.unsettledBytes() < serviceSampleBytes {
		// Include a thin opening wave even before its first settlement.
		a.putUnderfed = true
	}
}

// Count each successful payload once over the union of occupied PUT intervals.
// Freeze the volume at the first settlement, not after every concurrent issue.
func (w *slotWriter) settlePayload(size int, now time.Time) {
	if size == 0 {
		return
	}
	a := &w.packing
	if w.settledPayloadBytes == a.putFrom && !a.putStart.IsZero() {
		a.putGoal = max(a.putGoal, w.issuedBytes)
	}
	w.settledPayloadBytes += uint64(size)
	if w.settledPayloadBytes >= a.putGoal && !a.putStart.IsZero() && now.After(a.putStart) {
		a.putRate = windowScale(w.settledPayloadBytes-a.putFrom, uint64(time.Second), uint64(a.putBusy+now.Sub(a.putStart)))
		// Associate the pressure with the measured PUTs, not a later refill.
		a.suppliedPUT = a.putBusy == 0 && !a.putUnderfed
		a.putStart, a.putBusy, a.putGoal = time.Time{}, 0, 0
	} else if !a.putStart.IsZero() && w.unsettledBytes() < serviceSampleBytes {
		// Later refills do not make the earlier service interval saturated.
		a.putUnderfed = true
	}
	if a.suppliedPUT && !a.putStart.IsZero() {
		// A pending wave can already contradict the older sample before
		// all the work present at its first completion has settled.
		if done := w.settledPayloadBytes - a.putFrom; done >= serviceSampleBytes &&
			done > windowScale(a.putRate, uint64(now.Sub(a.putStart)), uint64(time.Second)) {
			a.suppliedPUT = false
		}
	}
	if a.suppliedPUT {
		// Stop using this sample as a bottleneck once the backlog has
		// cleared. A full local lane cannot hold more than its byte limit.
		work := uint64(w.unsettledBytes())
		cycleBytes := windowScale(a.putRate, uint64(rateEvidenceHorizon), uint64(time.Second))
		a.suppliedPUT = work > min(cycleBytes, uint64(maxLocalUnsettledBytes-w.frameLimit()))
	}
	if w.issuedBytes == w.settledPayloadBytes && !a.putStart.IsZero() {
		a.putBusy += now.Sub(a.putStart)
		a.putStart = time.Time{}
	}
}

// SAS: publish and accept cumulative custody receipts.

type watermarkFile struct {
	committed          custodyReceipt
	dispatchedRevision uint64
	writing            bool
	retired            error
}

type receiptPublisher struct {
	ordinaryRevision  uint64 // Latest ordinary issue, including an unfinished Multipart.
	coalescedRevision uint64 // Latest ordinary receipt that needs no separate Watermark.
	files             [2]watermarkFile
	failedSince       time.Time
	terminalDone      chan struct{}
}

var errWatermarkSuperseded = stdErrors.New("watermark superseded before publication")

func (p *receiptPublisher) lastDispatchedRevision() uint64 {
	return max(p.ordinaryRevision, p.coveredRevision())
}

func (p *receiptPublisher) coveredRevision() uint64 {
	revision := p.coalescedRevision
	for _, file := range p.files {
		revision = max(revision, file.committed.revision, file.dispatchedRevision)
	}
	return revision
}

func (w *slotWriter) watermarkDue(stamp custodyReceipt) bool {
	p := &w.receipts
	if stamp.revision <= p.coveredRevision() {
		return false
	}
	a, b := &p.files[0], &p.files[1]
	if a.dispatchedRevision == 0 && b.dispatchedRevision == 0 {
		return true
	}
	// Keep the spare file free through the first chunks. A stalled write
	// may still be invisible, so measure from the latest successful write.
	last := a.committed
	if b.committed.revision > last.revision {
		last = b.committed
	}
	return stamp.firstMissingGeneration > last.firstMissingGeneration ||
		stamp.acceptedBytes == stamp.discoveredBytes ||
		stamp.acceptedBytes-last.acceptedBytes >= uint64(min(w.segmentBytes, mediaTagBlockPayloadBytes))
}

func (w *slotWriter) scheduleWatermarkLocked(gather time.Duration) time.Duration {
	p := &w.receipts
	if isClosedChan(p.terminalDone) {
		return gather
	}
	primary, secondary := &p.files[0], &p.files[1]
	stamp := *w.reader.localReceipt.Load()
	if terminal := w.reader.terminal.Load(); terminal >= 0 {
		if primary.writing || secondary.writing {
			return gather
		}
		// An uncertain CREATE could still create a file after cleanup.
		if primary.retired != nil || secondary.retired != nil && secondary.committed.revision == 0 {
			close(p.terminalDone)
		} else if stamp.firstMissingGeneration > terminal {
			w.beginWatermarkLocked(0, true)
		}
		return gather
	}
	// A short payload already gathering can carry the receipt.
	if gather > 0 || w.preferOrdinaryCarrier || !w.watermarkDue(stamp) {
		return gather
	}
	if primary.retired != nil && secondary.retired != nil {
		// A pending Multipart is still a fallback when neither file is safe.
		if stamp.revision <= p.ordinaryRevision {
			return 0
		}
		if p.failedSince.IsZero() {
			p.failedSince = time.Now()
		}
		remaining := slotStallTimeout - time.Since(p.failedSince)
		if remaining <= 0 {
			w.fail(primary.retired)
		}
		return remaining
	}
	idle := -1
	for i, file := range p.files {
		if file.writing && file.dispatchedRevision == 0 {
			return 0 // This worker can still take the latest snapshot.
		}
		if !file.writing && file.retired == nil && (idle < 0 || file.committed.revision > p.files[idle].committed.revision) {
			idle = i
		}
	}
	if idle >= 0 {
		w.beginWatermarkLocked(idle, false)
	}
	return 0
}

func (w *slotWriter) beginWatermarkLocked(index int, terminal bool) {
	file := &w.receipts.files[index]
	file.writing = true
	id, expectedName := w.reader.table.watermark(index)
	name := expectedName
	if file.committed.revision != 0 {
		name = ""
	}
	w.workers.Go(func() {
		ctx := context.WithValue(w.ctx, headKey{}, priorityMetadata)
		var stamp custodyReceipt
		var description string
		// A nonterminal receipt can wait for the same provider cooldown as data.
		admit := ctx
		if terminal {
			var cancel context.CancelFunc
			admit, cancel = context.WithTimeout(ctx, slotStallTimeout)
			defer cancel()
		}
		err := w.store.writeFile(ctx, admit, id, name, false, func(file *driveFile) ([]byte, []byte, error) {
			stamp = *w.reader.localReceipt.Load()
			description = encodeWatermarkReceipt(stamp)
			file.Description = description
			return nil, nil, nil
		}, func(admit context.Context) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			if err := admit.Err(); err != nil {
				return err
			}
			if !terminal && (w.reader.terminal.Load() >= 0 || !w.watermarkDue(stamp)) {
				return errWatermarkSuperseded
			}
			file.dispatchedRevision = stamp.revision
			w.wakeLocked()
			return nil
		})
		_, uncertain := err.(driveMutationUncertain)
		if uncertain && ctx.Err() == nil {
			probe, cancel := context.WithTimeout(ctx, driveSpanRescueInterval)
			committed := w.store.watermarkCommitted(probe, id, expectedName, description)
			cancel()
			if committed {
				err = nil
			}
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		file.writing = false
		file.dispatchedRevision = 0
		if err == nil {
			file.committed = stamp
			if terminal {
				close(w.receipts.terminalDone)
			}
			if isClosedChan(w.done) {
				w.markProgress()
			}
		} else if uncertain {
			file.retired = err
		} else if terminal {
			close(w.receipts.terminalDone)
		} else if err != errWatermarkSuperseded && w.reader.terminal.Load() < 0 {
			if w.reader.localReceipt.Load().revision > w.receipts.lastDispatchedRevision() {
				w.fail(err)
			}
			// A definite refusal must not loop while the same receipt is in flight.
			w.receipts.coalescedRevision = w.receipts.ordinaryRevision
		}
		w.wakeLocked()
	})
}

const unchangedWatermarkPollDelay = time.Second // Preserve bounded polling during an application-sized pause.

type watermarkReadDemand struct {
	acceptedBytes          uint64
	firstMissingGeneration int64
}

func (w *slotWriter) needsWatermarkLocked() bool {
	stamp, d := w.peerReceipt, w.watermarkDemand
	// A full queue can use receipts for settled uploads even while the
	// next PUT waits for local room. This does not grant admission credit.
	return stamp.acceptedBytes < d.acceptedBytes || stamp.firstMissingGeneration < d.firstMissingGeneration ||
		len(w.readyQueue) != 0 && stamp.acceptedBytes < w.settledPayloadBytes
}

func (w *slotWriter) cancelSatisfiedReadLocked() {
	// A pending GET can still supply credit for the next prefix.
	if w.watermarkDemand == (watermarkReadDemand{}) && len(w.readyQueue) != 0 {
		return
	}
	if cancel := w.cancelWatermarkRead; cancel != nil && !w.needsWatermarkLocked() {
		cancel()
	}
}

func (r *slotReader) readWatermark(ctx context.Context, index int) (bool, error) {
	ctx = context.WithValue(ctx, headKey{}, watermarkPoll)
	id, _ := r.writer.table.watermark(index)
	file, err := r.store.readFile(ctx, id, "description")
	if err != nil || file.Description == "" {
		return false, err
	}
	stamp, ok := decodeWatermarkReceipt(file.Description)
	if !ok {
		return false, errInvalidReceipt
	}
	return r.writer.offerPeerReceipt(stamp), nil
}

// This control reader outlives the incoming data reader's END. It stops when
// the local outgoing direction has settled its END, or the session is canceled.
func (r *slotReader) readPeerWatermarks() {
	w := r.writer
	preferred := 0
	backoff := baseWatermarkPollDelay
	w.mu.Lock()
	defer w.mu.Unlock()
nextRound:
	for r.ctx.Err() == nil && !isClosedChan(w.done) {
		wait := backoff
		backoff = baseWatermarkPollDelay
		if !w.needsWatermarkLocked() {
			changed := w.changed
			w.mu.Unlock()
			waitFor(r.ctx, w.done, changed)
			w.mu.Lock()
			continue
		}
		revision := w.peerReceipt.revision
		var demand watermarkReadDemand
		for _, index := range [2]int{preferred, preferred ^ 1} {
			demand = w.watermarkDemand
			ctx, cancel := context.WithTimeout(r.ctx, slotStallTimeout)
			w.cancelWatermarkRead = cancel
			w.mu.Unlock()
			valid, err := r.readWatermark(ctx, index)
			w.mu.Lock()
			w.cancelWatermarkRead = nil
			if valid {
				preferred = index
			}
			status := ctx.Err()
			cancel()
			if status == nil && (err == errInvalidReceipt || err == errDriveScope || isAuthError(err)) {
				r.fail(err)
				return
			}
			if status == context.Canceled || r.ctx.Err() != nil || isClosedChan(w.done) || !w.needsWatermarkLocked() {
				continue nextRound
			}
		}
		// A single stale pair can precede a publication already in flight.
		// Only successive unchanged byte polls back off to the pause limit.
		unchanged := revision == w.peerReceipt.revision && demand.firstMissingGeneration == 0
		if !unchanged {
			wait = baseWatermarkPollDelay
		}
		retry := time.After(wait)
		// Unrelated queue events cannot restart the timer or cause another GET.
		revision = w.peerReceipt.revision
		for w.needsWatermarkLocked() && w.peerReceipt.revision == revision &&
			(w.watermarkDemand.firstMissingGeneration == 0 || demand.firstMissingGeneration != 0) {
			changed := w.changed
			w.mu.Unlock()
			select {
			case <-r.ctx.Done():
			case <-w.done:
			case <-retry:
			case <-changed:
				w.mu.Lock()
				continue
			}
			w.mu.Lock()
			if unchanged && w.peerReceipt.revision == revision {
				backoff = min(2*wait, unchangedWatermarkPollDelay)
			}
			continue nextRound
		}
	}
}

func (w *slotWriter) offerPeerReceipt(stamp custodyReceipt) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	revision, firstMissingGeneration, acceptedBytes := stamp.revision, stamp.firstMissingGeneration, stamp.acceptedBytes
	previous := w.peerReceipt
	if revision <= previous.revision {
		return revision == previous.revision && firstMissingGeneration == previous.firstMissingGeneration && acceptedBytes == previous.acceptedBytes
	}
	if firstMissingGeneration < previous.firstMissingGeneration || firstMissingGeneration > w.nextWriteGeneration ||
		acceptedBytes < previous.acceptedBytes || acceptedBytes > w.issuedBytes ||
		(firstMissingGeneration == previous.firstMissingGeneration && acceptedBytes == previous.acceptedBytes) {
		return false
	}
	if firstMissingGeneration > previous.firstMissingGeneration {
		minimum := w.issuedBytes
		if firstMissingGeneration < w.nextWriteGeneration {
			// The tail only moves forward within the unretired lap.
			minimum = w.slots[firstMissingGeneration%int64(len(w.slots))].startByteOffset
		}
		if acceptedBytes < minimum {
			return false
		}
	}
	if acceptedBytes == previous.acceptedBytes {
		stamp.receiveBytesPerSec = previous.receiveBytesPerSec
		stamp.discoveredBytes = previous.discoveredBytes
	} else if stamp.discoveredBytes < acceptedBytes || stamp.discoveredBytes > w.issuedBytes || stamp.discoveredBytes < previous.discoveredBytes {
		// C proves these bytes were already discovered. Invalid D cannot
		// revoke older proof or qualify the accompanying rate.
		stamp.discoveredBytes = max(acceptedBytes, previous.discoveredBytes)
		stamp.receiveBytesPerSec = 0
	}
	w.peerReceipt = stamp
	// Confirmed progress can start the next turn early when at most a
	// frame remains in the pipeline. A duplicate cannot earn another start.
	if acceptedBytes > previous.acceptedBytes && w.issuedBytes-acceptedBytes <= uint64(w.frameLimit()) {
		w.packing.nextDataAt = time.Time{}
	}
	w.resetIdlePacking()
	w.cancelSatisfiedReadLocked()
	w.wakeLocked()
	w.markProgress()
	return true
}

const (
	seedPayloadRate     = 8_000_000 / 8
	serviceSampleBytes  = 1_000_000
	rateEvidenceHorizon = 5 * time.Second
	maxCustodyBytes     = 24 << 20
)

type slotPackingRate struct {
	nextDataAt                time.Time
	putStart                  time.Time
	putBusy                   time.Duration
	putFrom, putGoal, putRate uint64
	suppliedPUT, putUnderfed  bool
	rate                      uint64
}

// Discovery frees a position in the write/discovery pipeline.
// Only acceptance frees end-to-end custody.
func (w *slotWriter) availableCredit() int {
	c := w.peerReceipt.acceptedBytes
	d := max(c, w.peerReceipt.discoveredBytes)
	// Leave room for PUTs and discovery before the first receipt.
	routeRoom := maxLocalUnsettledBytes - int(w.issuedBytes-d)
	custodyRoom := maxCustodyBytes - int(w.issuedBytes-c)
	return max(0, min(routeRoom, custodyRoom))
}

func (w *slotWriter) mixedService() bool {
	r := w.packing.rate
	return r > 1_000_000/8 && r < 5_000_000/8
}

func (w *slotWriter) frameLimit() int {
	rate := cmp.Or(w.packing.rate, uint64(seedPayloadRate))
	if rate <= 1_000_000/8 {
		return min(w.segmentBytes, maxDescriptionPayloadBytes)
	}
	return int(min(uint64(w.segmentBytes), max(uint64(minMultipartPayloadBytes), rate/4)))
}

// A supplied stage can lower the packing rate. The service estimates
// influence payload size without increasing admissible outstanding bytes.
func (w *slotWriter) updatePackingRate() {
	a, peer := &w.packing, w.peerReceipt
	rate := cmp.Or(a.rate, uint64(seedPayloadRate))
	oldFrame := w.frameLimit()
	// Faster evidence from both legs can raise the pace. A lower estimate
	// can slow it only when the corresponding leg supplied the sample.
	rate = max(rate, min(a.putRate, peer.receiveBytesPerSec))
	if peer.acceptedBytes >= serviceSampleBytes &&
		peer.discoveredBytes >= peer.acceptedBytes+serviceSampleBytes && peer.receiveBytesPerSec != 0 {
		rate = min(rate, peer.receiveBytesPerSec)
	}
	if a.suppliedPUT && a.putRate != 0 {
		rate = min(rate, a.putRate)
	}
	a.rate = rate
	if len(w.readyQueue) >= oldFrame && len(w.readyQueue) < w.frameLimit() {
		w.wakeLocked()
	}
}

func (w *slotWriter) resetIdlePacking() {
	if !w.preparing && w.localUnsettledJobs == 0 && len(w.readyQueue) == 0 && w.issuedBytes == w.peerReceipt.acceptedBytes {
		w.packing = slotPackingRate{}
	}
}

func windowScale(value, numerator, denominator uint64) uint64 {
	hi, lo := bits.Mul64(value, numerator)
	if hi >= denominator {
		return ^uint64(0)
	}
	q, _ := bits.Div64(hi, lo, denominator)
	return q
}
