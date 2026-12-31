package xdrive

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"math"
	"math/bits"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/signal"
)

const (
	slotMagic         = "XDRVSL07"
	slotWideMagic     = "XDRVSL08"
	slotDescriptorLen = 8 + 1 + 4 // sequence, mode, payload length
	slotACKOffset     = len(slotMagic) + slotDescriptorLen
	slotHeaderLen     = slotACKOffset + 20
	slotInlineLimit   = 16 << 10
	slotInline        = 1
	slotEnd           = 3
	slotErr           = 4
	slotStream        = 5
	slotStallTimeout  = time.Minute

	slotBodyHeader      = 8 // Per-block sequence tag rejects older laps.
	slotTagBlock        = 256 << 10
	slotReadChunk       = 32 << 10          // Payload delivery granularity.
	slotMaxFrame        = 4 << 20           // Below Drive's 5 MB multipart upload limit.
	slotInitialFrameMax = 1 << 20           // Initial frame ceiling before the peer reports delivery.
	slotMaxMediaBody    = 6 * (1 << 20) / 5 // 1.2 MiB including the per-block sequence tags.
	slotMaxUploadFrame  = slotMaxMediaBody - (slotMaxMediaBody+slotTagBlock-1)/slotTagBlock*slotBodyHeader
	slotReadAhead       = 24
	slotPollAhead       = 4 // Empty positions polled beyond the observed frontier.
	slotPollInterval    = 40 * time.Millisecond
)

func slotBlocks(size int) int { return (size + slotTagBlock - 1) / slotTagBlock }

var (
	errWriteStopped = errors.New("write stopped")
	errSlotPeerEnd  = errors.New("ordered peer END")
)

// SACK masks exclude the delivery head. A writer's local mask can retain an
// already verified frame after it becomes the head, solely for byte accounting.
type slotMask [maxConcurrency / 32]uint32

func (m slotMask) has(offset int64) bool {
	return offset > 1 && offset <= maxConcurrency && m[(offset-1)/32]&(1<<((offset-1)%32)) != 0
}

func (m *slotMask) set(offset int64) {
	m[(offset-1)/32] |= 1 << ((offset - 1) % 32)
}

func (m slotMask) bounded(width int64) slotMask {
	for i := range m {
		n := min(32, max(0, width-int64(32*i)))
		m[i] &= (uint32(1) << n) - 1
	}
	return m
}

func (m slotMask) shifted(delta uint64) slotMask {
	var out slotMask
	if delta < maxConcurrency {
		words, shift := int(delta/32), delta%32
		for i := words; i < len(m); i++ {
			out[i-words] = m[i] >> shift
			if i+1 < len(m) {
				out[i-words] |= m[i+1] << (32 - shift)
			}
		}
	}
	return out
}

func (m slotMask) with(other slotMask) slotMask {
	for i := range m {
		m[i] |= other[i]
	}
	return m
}

func (m slotMask) extra() int {
	for i := len(m) - 1; i > 0; i-- {
		if m[i] != 0 {
			return i
		}
	}
	return 0
}

// Seq covers a contiguous prefix (-1 before frame zero). Mask confirms verified successors.
type slotCredit struct {
	Mask slotMask
	Seq  int64
	Rate int64 // Filtered verified payload bytes per second.
}

// Keep the low word in m. Extra words belong to the same cumulative sequence.
type slotWatermark struct {
	Mask  uint32   `json:"m"`
	Seq   int64    `json:"s"`
	Rate  int64    `json:"r"`
	Extra []uint32 `json:"x,omitempty"`
}

func (a slotCredit) watermark() slotWatermark {
	return slotWatermark{Mask: a.Mask[0], Seq: a.Seq, Rate: a.Rate, Extra: a.Mask[1 : 1+a.Mask.extra()]}
}

func (m slotWatermark) credit() slotCredit {
	credit := slotCredit{Mask: slotMask{m.Mask}, Seq: m.Seq, Rate: m.Rate}
	copy(credit.Mask[1:], m.Extra)
	return credit
}

type slotCreditPoll struct {
	seen   int64
	mask   slotMask
	cancel context.CancelFunc
}

func (a *slotCredit) boundAndValidate(last int64, depth int) bool {
	a.Mask = a.bounded(last, depth)
	a.Mask[0] &^= 1 // The wire cannot prove the head directly.
	if a.Seq == -1 {
		return a.Rate == 0 && a.Mask != (slotMask{})
	}
	return a.Seq >= 0 && a.Seq <= last && a.Rate >= 0 && a.Rate <= slotMaxFrame*maxConcurrency
}

func (a slotCredit) bounded(last int64, depth int) slotMask {
	if a.Seq < -1 || last <= a.Seq {
		return slotMask{}
	}
	return a.Mask.bounded(int64(min(uint64(last)-uint64(a.Seq), uint64(depth))))
}

func (a slotCredit) selectivelyConfirms(seq int64) bool {
	if seq <= a.Seq {
		return false
	}
	delta := uint64(seq) - uint64(a.Seq)
	return delta <= maxConcurrency && a.Mask.has(int64(delta))
}

type slotFrame struct {
	requestW1 bool
	seq       int64
	mode      byte
	size      int
	ack       slotCredit
	data      []byte
	previous  string // Metadata of the preceding data frame, captured before parallel publication.
}

type carriedCredit struct {
	first, last int64
	through     int64
}

func (f slotFrame) appendDescriptor(dst []byte) []byte {
	dst = binary.BigEndian.AppendUint64(dst, uint64(f.seq))
	return binary.BigEndian.AppendUint32(append(dst, f.mode), uint32(f.size))
}

// A reused slot may retain an older property. Bind the hint to the exact
// sequence and keep the W1 bit for peers that use the hint to read media.
const hintRequestW1 byte = 1 << 7

func (f slotFrame) hint() string {
	if f.requestW1 {
		f.mode |= hintRequestW1
	}
	var b [slotDescriptorLen]byte
	return base64.StdEncoding.EncodeToString(f.appendDescriptor(b[:0]))
}

func decodeDescriptor(b []byte) slotFrame {
	return slotFrame{seq: int64(binary.BigEndian.Uint64(b)), mode: b[8], size: int(binary.BigEndian.Uint32(b[9:]))}
}

func previousHint(value string, seq int64) *slotFrame {
	if seq <= 0 || len(value) != base64.StdEncoding.EncodedLen(slotDescriptorLen) {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(b) != slotDescriptorLen {
		return nil
	}
	f := decodeDescriptor(b)
	f.requestW1 = f.mode&hintRequestW1 != 0
	f.mode &^= hintRequestW1
	if f.seq != seq-1 || f.size <= 0 || f.size > slotMaxFrame || (f.mode != slotInline && f.mode != slotStream) || (f.mode == slotInline && f.size > slotInlineLimit) {
		return nil
	}
	f.ack.Seq = -1
	return &f
}

func (f slotFrame) wireBytes() []byte {
	words := f.ack.Mask.extra()
	magic := slotMagic
	header := slotHeaderLen
	if words > 0 {
		magic = slotWideMagic
		header += 1 + 4*words
	}
	b := append(make([]byte, 0, header+len(f.data)), magic...)
	b = f.appendDescriptor(b)
	b = binary.BigEndian.AppendUint64(b, uint64(f.ack.Seq))
	b = binary.BigEndian.AppendUint64(b, uint64(f.ack.Rate))
	// Bit zero never credits the head in this wire version.
	mask := f.ack.Mask[0] &^ 1
	if f.requestW1 {
		mask |= 1
	}
	b = binary.BigEndian.AppendUint32(b, mask)
	if words > 0 {
		b = append(b, byte(words))
		for _, word := range f.ack.Mask[1 : 1+words] {
			b = binary.BigEndian.AppendUint32(b, word)
		}
	}
	return append(b, f.data...)
}

func decodeSlot(description string) (slotFrame, bool) {
	b, err := base64.StdEncoding.DecodeString(description)
	if err != nil || len(b) < slotHeaderLen {
		return slotFrame{}, false
	}
	f := decodeDescriptor(b[len(slotMagic):slotACKOffset])
	f.ack = slotCredit{Mask: slotMask{binary.BigEndian.Uint32(b[slotACKOffset+16:])}, Seq: int64(binary.BigEndian.Uint64(b[slotACKOffset:])), Rate: int64(binary.BigEndian.Uint64(b[slotACKOffset+8:]))}
	f.requestW1 = f.ack.Mask[0]&1 != 0
	f.ack.Mask[0] &^= 1
	header := slotHeaderLen
	switch string(b[:len(slotMagic)]) {
	case slotMagic:
	case slotWideMagic:
		if len(b) <= header {
			return slotFrame{}, false
		}
		words := int(b[header])
		header++
		if words == 0 || words >= len(f.ack.Mask) || len(b) < header+4*words {
			return slotFrame{}, false
		}
		for i := 1; i <= words; i++ {
			f.ack.Mask[i] = binary.BigEndian.Uint32(b[header:])
			header += 4
		}
	default:
		return slotFrame{}, false
	}
	f.data = b[header:]
	n := len(f.data)
	inline := f.mode == slotInline && n > 0 && n == f.size
	stream := f.mode == slotStream && n == 0 && f.size > 0
	terminal := (f.mode == slotEnd || f.mode == slotErr) && n == 0 && f.size == 0
	return f, f.seq >= 0 && uint(f.size) <= maxSegmentBytes && n <= slotInlineLimit && (inline || stream || terminal)
}

// Slot and watermark IDs travel in the announcement. The name is local.
type slotTable struct {
	Slots     []string `json:"s"`
	Watermark string   `json:"w"`
	name      string
	claimed   bool // The server already created the last slot during admission.
}

// Up and Down are relative to the client. Lazy slots are created on first write.
type ring struct {
	Up    slotTable `json:"u"`
	Down  slotTable `json:"d"`
	First []byte    `json:"first,omitempty"`
	Lazy  bool      `json:"lazy,omitempty"`
}

var slotIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// The session owns unchecked exclusively until admission succeeds.
func decodeRing(b []byte, session string, unchecked *sync.Map) *ring {
	var r ring
	if json.Unmarshal(b, &r) != nil || !r.Lazy || len(r.First) > slotInlineLimit {
		return nil
	}
	bind := func(id, name string) bool {
		_, duplicate := unchecked.LoadOrStore(id, flatten(name))
		return !duplicate && slotIDPattern.MatchString(id)
	}
	r.Up.name, r.Down.name = uplinkPrefix(session), downlinkPrefix(session)
	for _, t := range []*slotTable{&r.Up, &r.Down} {
		if len(t.Slots) == 0 || len(t.Slots) > maxConcurrency || !bind(t.Watermark, t.name+"/w") {
			return nil
		}
		for i, id := range t.Slots {
			if !bind(id, t.name+"/s"+strconv.Itoa(i)) {
				return nil
			}
		}
	}
	return &r
}

func lazyRing(session string, depth int, ids []string) ring {
	table := func(name string, batch []string) slotTable {
		return slotTable{Slots: batch[:depth:depth], Watermark: batch[depth], name: name}
	}
	return ring{Lazy: true, Up: table(uplinkPrefix(session), ids), Down: table(downlinkPrefix(session), ids[depth+1:])}
}

// Request W1 near ring wrap or when half the media window is outstanding.
func needCredit(used, depth, queued, window int64) bool {
	return used >= max(1, depth*5/8) || queued*2 >= window
}

func (w *slotWriter) writeFrame(ctx context.Context, f slotFrame) error {
	depth := int64(len(w.table.Slots))
	id := w.table.Slots[f.seq%depth]
	var body []byte
	if f.mode == slotStream {
		body, f.data = f.data, nil
	}
	name := ""
	if f.seq < depth && !(w.table.claimed && f.seq == depth-1) {
		name = w.table.name + "/s" + strconv.FormatInt(f.seq, 10)
	}
	var checkACK *driveWriteCredit
	if f.seq > 0 && f.size > 0 { // The announcement can deliver zero without its slot.
		advance(&w.started, f.seq)
		bound := func() bool {
			_, pending := w.store.unchecked.Load(id)
			return !pending // Exact readback must bind a peer-selected slot to this session first.
		}
		confirms := func(ack slotCredit) bool {
			return ack.selectivelyConfirms(f.seq) || ack.Seq >= f.seq && ack.Seq-f.seq < depth // The cumulative fence excludes the next lap.
		}
		cached := func() bool {
			ack := slotCredit{Seq: w.acked.Load()}
			if latest := w.frameCredit.Load(); latest != nil && latest.Seq >= ack.Seq {
				ack = *latest
			}
			return confirms(ack)
		}
		checkACK = &driveWriteCredit{
			cached: func() bool { return bound() && cached() },
			poll: func(ctx context.Context) (bool, error) {
				if !bound() {
					return false, nil
				}
				if cached() {
					return true, nil
				}
				ack, err := w.readCredit(ctx)
				if err != nil {
					return false, err
				}
				w.offerFrameCredit(ack)
				return confirms(ack), nil
			},
		}
		if f.mode == slotStream {
			checkACK.timing = &w.putTiming
		}
	}
	f.ack = slotCredit{Seq: -1}
	if latest := w.localCredit.Load(); latest != nil {
		f.ack = w.localDelivery.sample(*latest)
	}
	// Frame zero can be acknowledged from the announcement without its header.
	if f.seq > 0 && f.size > 0 && f.ack.Seq >= 0 {
		w.rememberCarrier(f.seq, f.ack)
	}

	wire := f.wireBytes()
	file := driveFile{Description: base64.StdEncoding.EncodeToString(wire)}
	if f.previous != "" {
		file.Properties = map[string]string{"xdrivePrev": f.previous}
	}
	return w.store.writeFile(ctx, id, name, file, body, wire[8:16], checkACK) // Media blocks reuse the description's sequence tag.
}

type slotDirection struct {
	*Conn
	store *driveStorage
	table slotTable
	params
}

type slotWriter struct {
	// Only the writer reserves or releases a hole. Later writes still own their original slots.
	held    []heldFrame
	heldSeq atomic.Int64
	load    inputLoad

	lastService time.Time

	spacing time.Duration

	selective slotMask
	slotDirection
	flight                        *semaphore.Weighted
	limit                         int64
	input                         chan []byte
	first                         chan<- []byte
	writeToken, done              chan struct{}
	stored                        []chan struct{} // Per-slot completion, independent of cumulative receiver credit.
	through                       []int64         // Two laps plus the cumulative prefix used by the retained head.
	previous                      string
	frame                         int
	next                          int64
	acked, started                atomic.Int64 // Last credited sequence; highest ordinary sequence past its slot fence.
	localDelivery                 deliveryRate
	localCredit                   atomic.Pointer[slotCredit]    // Published by the local reader in delivery order.
	frameCredit                   atomic.Pointer[slotCredit]    // Latest validated peer credit.
	carried                       atomic.Pointer[carriedCredit] // Latest ordinary frame carrying cumulative credit.
	creditReady                   chan struct{}
	creditPoll                    atomic.Pointer[slotCreditPoll]
	mediaSent, mediaAcked, window int64
	appliedRate                   int64 // Last nonzero verified delivery rate used by this direction.
	peerRate                      int64 // Latest positive rate, including during cooldown.
	growth                        slotWindowProbe
	putTiming                     driveWriteTiming
	sizingRate                    int64
}

func newSlotWriter(dir slotDirection, first chan<- []byte) *slotWriter {
	limit := int64(len(dir.store.pools[mediaLane].lanes)) * slotMaxFrame
	w := &slotWriter{
		slotDirection: dir, flight: semaphore.NewWeighted(limit), limit: limit,

		through: make([]int64, 2*len(dir.table.Slots)+1),
		input:   make(chan []byte), first: first,
		writeToken: make(chan struct{}, 1), done: make(chan struct{}),
		creditReady: make(chan struct{}, 1),
		stored:      make([]chan struct{}, len(dir.table.Slots)),
	}
	w.acked.Store(-1)
	w.setRate(0)
	w.markProgress()
	go w.run()
	return w
}

func sendUntil[T any](ctx context.Context, dst chan<- T, value T, deadline, closing <-chan struct{}) error {
	if ctx.Err() == nil && !isClosedChan(deadline) && !isClosedChan(closing) {
		select {
		case dst <- value:
			return nil
		case <-ctx.Done():
		case <-deadline:
		case <-closing:
		}
	}
	return cmp.Or[error](context.Cause(ctx), errWriteStopped)
}

func (w *slotWriter) writeUntil(p []byte, deadline, closing <-chan struct{}) (int, error) {
	if err := sendUntil(w.ctx, w.writeToken, struct{}{}, deadline, closing); err != nil {
		return 0, err
	}
	defer func() { <-w.writeToken }()
	n := 0
	for chunk := range slices.Chunk(p, min(w.segmentBytes, slotMaxFrame)) {
		if err := sendUntil(w.ctx, w.input, bytes.Clone(chunk), deadline, closing); err != nil {
			return n, err
		}
		n += len(chunk)
	}
	return n, nil
}

func (c *Conn) markProgress() { c.progress.Store(new(time.Now())) }

// Count the writer's verified media beyond base, including the retained
// local head. Slot reuse uses has, which intentionally excludes the head.
func (w *slotWriter) selectiveBytes(base int64, selective slotMask) int64 {
	var saved int64
	span := int64(len(w.through))
	for word, mask := range selective {
		for ; mask != 0; mask &= mask - 1 {
			// The head bit is reserved, so the predecessor is also in the two-lap history.
			prev := base + int64(word*32+bits.TrailingZeros32(mask))
			saved += w.through[(prev+1)%span] - w.through[prev%span]
		}
	}
	return saved
}

// A later write may have started while an earlier frame is still reserved.
func (w *slotWriter) creditLimit() int64 {
	last := w.started.Load()
	if n := w.heldSeq.Load(); n != 0 {
		return min(last, n-1)
	}
	return last
}

func (a slotCredit) advances(seq int64, mask slotMask) bool {
	return a.Seq > seq || a.Seq == seq && mask.with(a.Mask) != mask
}

func (w *slotWriter) offerFrameCredit(ack slotCredit) {
	if !ack.boundAndValidate(w.creditLimit(), len(w.table.Slots)) || !ack.advances(w.acked.Load(), slotMask{}) {
		return
	}
	for {
		next := ack
		previous := w.frameCredit.Load()
		if previous != nil {
			if previous.Seq > ack.Seq {
				return
			}
			// Keep locally proven head bytes when two offers merge before the
			// writer can apply either one. Only the incoming wire mask is clipped.
			mask := ack.Mask.with(previous.Mask.shifted(uint64(ack.Seq) - uint64(previous.Seq)))
			if previous.Seq == ack.Seq {
				if previous.Mask == mask {
					return
				}
				next.Mask[0] |= previous.Mask[0] & 1
				if next.Mask != mask {
					next.Rate = previous.Rate // Merge proof from incomparable snapshots without replacing the sample.
				}
			}
			next.Mask = mask
		}
		if w.frameCredit.CompareAndSwap(previous, &next) {
			ack = next
			break
		}
	}
	select {
	case w.creditReady <- struct{}{}:
	default:
	}
	if poll := w.creditPoll.Load(); poll != nil && ack.advances(poll.seen, poll.mask) {
		poll.cancel()
	}
}

func (w *slotWriter) readCredit(ctx context.Context) (slotCredit, error) {
	errors.LogDebug(ctx, "xdrive watermark GET")
	f, err := w.store.readFile(ctx, w.table.Watermark, "description")
	m := slotWatermark{Seq: -1, Rate: -1}
	last := w.creditLimit()
	if err == nil && f.Description != "" {
		if json.Unmarshal([]byte(f.Description), &m) != nil || len(m.Extra) >= len(slotMask{}) {
			return slotCredit{}, errCredit
		}
		a := m.credit()
		if !a.boundAndValidate(last, len(w.table.Slots)) {
			return slotCredit{}, errCredit
		}
		return a, nil
	}
	return m.credit(), err
}

// Size the window for five seconds of delivery plus one frame at the current ceiling.
func (w *slotWriter) setRate(rate int64) {
	seed := int64(min(w.segmentBytes, slotInitialFrameMax))
	w.frame = int(min(slotMaxUploadFrame, max(slotTagBlock, cmp.Or(rate, seed))))
	w.window = min(24<<20, max(4<<20, 5*rate+int64(w.frame)))
	w.appliedRate = rate
}

func (w *slotWriter) applyRate() {
	if w.peerRate != w.appliedRate && !w.store.cooling() {
		w.setRate(w.peerRate)
	}
}

// Only the writer applies credit and updates its send window.
func (w *slotWriter) applyCredit(ack *slotCredit) bool {
	old := w.acked.Load()
	if ack == nil || ack.Seq < old || ack.Seq >= w.next || (len(w.held) != 0 && ack.Seq >= w.heldSeq.Load()) {
		w.applyRate()
		return false
	}
	// Preserve a previously verified successor when it becomes the local
	// head. The peer still cannot advertise or authorize reuse of the head.
	prev := w.selective.shifted(uint64(ack.Seq) - uint64(old))
	next := prev.with(ack.bounded(w.next-1, len(w.table.Slots)))
	mediaAcked := w.mediaAcked
	if ack.Seq > old {
		mediaAcked = w.through[ack.Seq%int64(len(w.through))]
	}
	paid := mediaAcked + w.selectiveBytes(ack.Seq, next)
	paidBefore := w.mediaAcked + w.selectiveBytes(old, w.selective)
	newMedia := paid > paidBefore
	// The first usable sample can follow an earlier media receipt with Rate 0.
	firstRate := w.peerRate == 0 && ack.Seq > old && paid > 0
	if ack.Rate > 0 && ack.Seq >= 0 && (newMedia || firstRate) {
		w.peerRate = ack.Rate
	}
	w.selective = next
	w.applyRate()
	if ack.Seq == old && prev == w.selective {
		return false
	}
	if len(w.held) > 0 {
		w.releaseHeld(ack.Seq)
	}
	if ack.Seq != old {
		w.acked.Store(ack.Seq)
		w.mediaAcked = mediaAcked
		w.markProgress()
		errors.LogDebug(w.ctx, "xdrive credit seq ", w.next, " ack ", ack.Seq, " frame ", w.frame)
	}
	if newMedia {
		w.observePaidMedia(time.Now(), paid)
	}
	return true
}

func (w *slotWriter) rememberCarrier(seq int64, credit slotCredit) {
	for {
		prior := w.carried.Load()
		next := carriedCredit{first: seq, last: seq, through: credit.Seq}
		if prior != nil {
			switch {
			case prior.through > credit.Seq:
				return
			case prior.through == credit.Seq:
				// Repeating the same cumulative credit must not replace a receipt
				// we already have, or hide the first carrier while it is in flight.
				if w.carrierReceived(prior) {
					return
				}
				next.first, next.last = min(prior.first, seq), max(prior.last, seq)
				if next == *prior {
					return
				}
			}
		}
		if w.carried.CompareAndSwap(prior, &next) {
			return
		}
	}
}

func (w *slotWriter) carrierReceived(carried *carriedCredit) bool {
	if w.acked.Load() >= carried.first {
		return true
	}
	peer := w.frameCredit.Load()
	return peer != nil && (peer.Seq >= carried.first || peer.selectivelyConfirms(carried.first) || peer.selectivelyConfirms(carried.last))
}

func (w *slotWriter) creditCarried(current slotCredit) bool {
	carried := w.carried.Load()
	// A receipt for the carrier does not show whether the peer clipped its selective bits.
	if carried == nil || current.Mask != (slotMask{}) || carried.through < current.Seq {
		return false
	}
	return w.carrierReceived(carried)
}

// Register before checking for a racing in-band receipt so it can cancel the GET.
func (w *slotWriter) beginPoll(acked int64, cancel context.CancelFunc) bool {
	w.creditPoll.Store(&slotCreditPoll{seen: acked, mask: w.selective, cancel: cancel})
	if latest := w.frameCredit.Load(); latest != nil && latest.advances(acked, w.selective) {
		w.creditPoll.Store(nil)
		cancel()
		return false
	}
	return true
}

// Estimate how long to wait between retries for the same blocked frame.
func (w *slotWriter) servicePause(changed bool) time.Duration {
	now := time.Now()
	if !changed {
		return 200 * time.Millisecond
	}
	if !w.lastService.IsZero() {
		gap := now.Sub(w.lastService)
		if gap > 0 && gap < 1500*time.Millisecond {
			if w.spacing == 0 {
				w.spacing = gap
			} else {
				w.spacing = (w.spacing*3 + gap) / 4
			}
		} else {
			w.spacing = 0
		}
	}
	w.lastService = now
	return max(100*time.Millisecond, min(425*time.Millisecond, w.spacing-300*time.Millisecond))
}

const maxHeldFrames = 4

type heldFrame struct {
	seq  int64
	gate chan struct{}
}

// Only reserve a run of holes if a verified slot follows it. Keep enough
// flight capacity for that write, even on a single media connection.
func (w *slotWriter) canHold(offset int64) bool {
	available := maxHeldFrames - len(w.held)
	charge := max(int64(slotMaxUploadFrame), w.limit/32)
	for holes := 0; available > 0 && holes <= available; holes++ {
		if w.selective.has(offset + int64(holes)) {
			return int64(len(w.held)+holes+1)*charge <= w.limit
		}
	}
	return false
}

func (w *slotWriter) releaseHeld(seq int64) {
	keep := w.held[:0]
	for _, h := range w.held {
		offset := h.seq - int64(len(w.stored)) - seq
		if offset <= 0 || w.selective.has(offset) {
			close(h.gate)
		} else {
			keep = append(keep, h)
		}
	}
	clear(w.held[len(keep):])
	w.held = keep
	if len(keep) == 0 {
		w.heldSeq.Store(0)
	} else {
		w.heldSeq.Store(keep[0].seq)
	}
}

func (w *slotWriter) waitCredit() bool {
	_, ok := w.admit(0, w.window, nil)
	return ok
}

type slotWindowProbe struct {
	paidAt, baselineAt, started, sampleAt  time.Time
	baselineBytes, baselineRate            int64
	before, sampleBytes, rate, initialRate int64
}

const slotProbeHorizon = 10 * time.Second

func (w *slotWriter) observePaidMedia(now time.Time, paid int64) {
	p := &w.growth
	if now.Sub(p.paidAt) >= slotProbeHorizon {
		*p = slotWindowProbe{}
	}
	p.paidAt = now
	if p.baselineAt.IsZero() {
		p.baselineAt, p.baselineBytes = now, paid
	} else if elapsed := now.Sub(p.baselineAt); elapsed >= 2*time.Second {
		p.baselineRate = int64(float64(paid-p.baselineBytes) / elapsed.Seconds())
		p.baselineAt, p.baselineBytes = now, paid
	}
	if p.started.IsZero() {
		return
	}
	if now.Sub(p.started) >= 2*slotProbeHorizon {
		p.started = time.Time{}
		return
	}
	if w.mediaAcked <= p.before {
		return // Pre-trial receipts cannot judge this frame, including a decline.
	}
	if w.appliedRate < p.initialRate-p.initialRate/8 {
		errors.LogDebug(w.ctx, "xdrive window trial stopped after rate fell to ", w.appliedRate)
		p.started = time.Time{}
		return
	}
	if p.sampleAt.IsZero() {
		p.sampleAt, p.sampleBytes = now, paid
		return
	}
	elapsed := now.Sub(p.sampleAt)
	if elapsed < 2*time.Second {
		return
	}
	turnover := float64(paid-p.sampleBytes) / elapsed.Seconds()
	gain := turnover > float64(p.rate+p.rate/16) && w.appliedRate >= p.initialRate
	errors.LogDebug(w.ctx, "xdrive window trial paid ", int64(turnover), " baseline ", p.rate, " gain ", gain)
	if gain {
		p.rate = 0 // A subsequent byte-limited round may try one more frame.
	}
	p.started = time.Time{}
}

// Borrow only the bytes needed to send this frame. The caller owns the
// immediately acquired flight permit and must publish without another wait.
func (w *slotWriter) tryWindowProbe(queued, size, charge int64, tail *[]byte) bool {
	now := time.Now()
	p := &w.growth
	if !p.started.IsZero() && now.Sub(p.started) >= 2*slotProbeHorizon {
		p.started = time.Time{}
	}
	// Require a measured baseline before probing. A startup filter still
	// climbing toward the paid rate cannot establish a useful comparison.
	rate := max(w.appliedRate, p.baselineRate)
	if !p.started.IsZero() || now.Sub(p.paidAt) > slotProbeHorizon/2 ||
		min(w.appliedRate, p.baselineRate) < rate-rate/4 ||
		rate <= p.rate+p.rate/8 || queued > w.window || queued+size > 24<<20 ||
		isClosedChan(w.closing) || w.store.cooling() || tail == nil || !w.hasTail(tail) || len(*tail) <= slotInlineLimit {
		return false
	}
	if !w.flight.TryAcquire(charge) {
		return false
	}
	p.started, p.before, p.rate, p.initialRate = now, w.mediaSent, rate, w.appliedRate
	p.sampleAt = time.Time{}
	errors.LogDebug(w.ctx, "xdrive window trial seq ", w.next, " extra ", queued+size-w.window, " rate ", p.rate)
	return true
}

func (w *slotWriter) queuedMedia() int64 {
	return w.mediaSent - w.mediaAcked - w.selectiveBytes(w.acked.Load(), w.selective)
}

func (w *slotWriter) takeInput(tail *[]byte, p []byte) {
	*tail = p
	w.load.add(time.Now(), len(p))
}

func (w *slotWriter) hasTail(tail *[]byte) bool {
	if len(*tail) != 0 {
		return true
	}
	select {
	case p := <-w.input:
		w.takeInput(tail, p)
		return true
	default:
		return false
	}
}

// An idle writer can accept one chunk while a reserved slot waits for W1.
// The writer owns credit state and joins the GET before admitting another frame.
func (w *slotWriter) readCreditOrInput(ctx context.Context, cancel context.CancelFunc, tail *[]byte) (slotCredit, error) {
	if tail == nil || isClosedChan(w.closing) {
		return w.readCredit(ctx)
	}
	type result struct {
		credit slotCredit
		err    error
	}
	reply := make(chan result, 1)
	go func() {
		credit, err := w.readCredit(ctx)
		reply <- result{credit, err}
	}()
	var r result
	select {
	case r = <-reply:
	case p := <-w.input:
		w.takeInput(tail, p)
		cancel()
		r = <-reply
	case <-w.closing:
		r = <-reply
	}
	return r.credit, r.err
}

type slotAdmission struct {
	queued, size int64
	reserved     bool
}

// A minimum charge bounds the worker count as well as the total unfinished bytes.
func (w *slotWriter) flightCharge(size int64) int64 {
	return max(size, w.limit/int64(min(len(w.stored), 32)))
}

func (w *slotWriter) admit(size, entryWindow int64, tail *[]byte) (slotAdmission, bool) {
	draining := size == 0 && len(w.held) != 0
	var idleTail *[]byte
	if draining {
		idleTail = tail
	}
	start := time.Now()
	depth, media := int64(len(w.stored)), size > slotInlineLimit
	// Retries are local to this frame, never inherited by its successor.
	var retryAt time.Time
	for w.ctx.Err() == nil {
		w.applyCredit(w.frameCredit.Load())
		queued := w.queuedMedia()
		acked := w.acked.Load()
		if draining && len(w.held) == 0 {
			return slotAdmission{queued: queued, size: size}, true
		}
		// Position i in this lap can only replace the same position in the previous lap.
		offset := w.next - acked - depth
		// The already formed frame retains its entry allowance during a drop.
		if !draining && (!media || queued+size <= max(w.window, entryWindow)) {
			eligible := offset <= 0
			if !eligible && size > 0 && depth >= 32 && offset <= depth {
				eligible = w.selective.has(offset)
				if !eligible && tail != nil && w.canHold(offset) && w.hasTail(tail) {
					if len(w.held) == 0 {
						w.heldSeq.Store(w.next)
					}
					w.held = append(w.held, heldFrame{w.next, make(chan struct{})})
					eligible = true
				}
			}
			if eligible {
				return slotAdmission{queued: queued, size: size}, true
			}
		} else if media && offset <= 0 && len(w.held) == 0 {
			prior := w.stored[w.next%depth]
			if prior == nil || isClosedChan(prior) {
				// Use remaining current credit before trying to borrow any.
				if room := w.window - queued; tail != nil && room > slotInlineLimit {
					return slotAdmission{queued: queued, size: room}, true
				}
				if w.tryWindowProbe(queued, size, w.flightCharge(size), tail) {
					return slotAdmission{queued: queued, size: size, reserved: true}, true
				}
			}
		}
		// A blocked frame can read W1 immediately. Only retries wait.
		if delay := time.Until(retryAt); delay > 0 {
			if idleTail != nil && !isClosedChan(w.closing) {
				select {
				case p := <-w.input:
					w.takeInput(idleTail, p)
					return slotAdmission{queued: queued, size: size}, true
				case <-w.closing:
				case <-w.ctx.Done():
				case <-time.After(delay):
				case <-w.creditReady:
				}
			} else {
				_ = waitFor(w.ctx, time.After(delay), w.creditReady)
			}
			continue
		}
		ctx, cancel := context.WithTimeout(context.WithValue(w.ctx, headKey{}, true), 15*time.Second)
		if !w.beginPoll(acked, cancel) {
			continue
		}
		ack, err := w.readCreditOrInput(ctx, cancel, idleTail)
		interrupted := err != nil && ctx.Err() == context.Canceled && w.ctx.Err() == nil
		w.creditPoll.Store(nil)
		cancel()
		if isAuthError(err) || err == errCredit || err == errDriveScope {
			w.fail(err)
			return slotAdmission{}, false
		}
		if err == nil {
			// Give lost-write recovery the same verified selective credit as the normal writer.
			w.offerFrameCredit(ack)
		}
		if idleTail != nil && len(*idleTail) != 0 {
			w.applyCredit(w.frameCredit.Load())
			return slotAdmission{queued: queued, size: size}, w.ctx.Err() == nil
		}
		if interrupted && w.applyCredit(w.frameCredit.Load()) {
			retryAt = time.Time{}
			continue
		}
		changed := w.applyCredit(w.frameCredit.Load())
		retryAt = time.Now().Add(w.servicePause(changed))
		if changed || w.applyCredit(w.frameCredit.Load()) {
			continue
		}
		if time.Since(start) > slotStallTimeout && time.Since(*w.progress.Load()) > slotStallTimeout {
			w.fail(errors.New("timed out waiting for receiver watermark").Base(err))
		}
	}
	return slotAdmission{}, false
}

func (w *slotWriter) publish(f slotFrame, credit time.Duration) {
	started := time.Now()
	if err := w.writeFrame(w.ctx, f); err != nil {
		if _, refused := err.(refusedPayload); refused && w.ctx.Err() == nil { // A lost reply cannot authorize an overwrite.
			ctx, cancel := context.WithTimeout(w.ctx, 2*time.Second)
			_ = w.writeFrame(ctx, slotFrame{seq: f.seq, mode: slotErr})
			cancel()
		}
		w.fail(err)
		return
	}
	if f.mode == slotStream {
		errors.LogDebug(w.ctx, "xdrive upload seq ", f.seq, " bytes ", f.size, " credit ", credit, " put ", time.Since(started))
	}
	w.markProgress()
}

func (w *slotWriter) submit(data []byte, entryWindow int64, tail *[]byte) {
	requested := int64(len(data))
	start := time.Now()
	var size, charge, queued int64
	for {
		admission, ok := w.admit(requested, entryWindow, tail)
		if !ok {
			return
		}
		size, queued = admission.size, admission.queued
		charge = w.flightCharge(size)
		if admission.reserved {
			break
		}
		if w.flight.Acquire(w.ctx, charge) != nil {
			return
		}
		// Recheck byte credit after waiting for a worker. A partial frame
		// uses only current credit, even if the earlier full frame had a grace allowance.
		w.applyCredit(w.frameCredit.Load())
		queued = w.queuedMedia()
		limit := w.window
		if size == requested {
			limit = max(limit, entryWindow)
		}
		held := len(w.held) != 0 && w.held[len(w.held)-1].seq == w.next
		if held || size <= slotInlineLimit || queued+size <= limit {
			break
		}
		w.flight.Release(charge)
	}
	if size < requested {
		*tail = append(bytes.Clone(data[size:]), (*tail)...)
		data = data[:size:size]
	}
	credit := time.Since(start)
	f := slotFrame{seq: w.next, mode: slotInline, data: data, size: len(data), previous: w.previous}
	switch {
	case size > slotInlineLimit:
		f.mode = slotStream
		w.mediaSent += size
		queued += size
	case w.next == 0 && w.first != nil:
		w.first <- data
		w.first = nil
	}
	f.requestW1 = needCredit(w.next-w.acked.Load(), int64(len(w.stored)), queued, w.window)
	w.previous, w.next = f.hint(), f.seq+1
	var gate <-chan struct{}
	if n := len(w.held); n > 0 && w.held[n-1].seq == f.seq {
		gate = w.held[n-1].gate
	}
	pos := f.seq % int64(len(w.through))
	slot := f.seq % int64(len(w.stored))
	prior, stored := w.stored[slot], make(chan struct{})
	w.stored[slot], w.through[pos] = stored, w.mediaSent
	go func() {
		defer close(stored)
		defer w.flight.Release(charge)
		if gate != nil {
			select {
			case <-gate:
			case <-w.ctx.Done():
				return
			}
		}
		if prior != nil {
			<-prior // Only this position waits for its previous mutation; other slots can publish.
		}
		if w.ctx.Err() == nil {
			w.publish(f, credit)
		}
	}()
}

const (
	shortFrames  = 4
	loadInterval = (time.Second + 8) / 9 // Load estimate only, never a write delay.
)

// Drain one inline payload per short interval. Idle time cannot bank a larger burst.
type inputLoad struct {
	drain, through time.Time
}

func (l *inputLoad) add(now time.Time, n int) {
	if l.drain.Before(now) {
		l.drain = now
	}
	l.drain = l.drain.Add(time.Duration(n) * loadInterval / slotInlineLimit)
	if l.drain.Sub(now) > shortFrames*loadInterval {
		l.drain = now.Add(shortFrames * loadInterval)
		l.through = now.Add(600 * time.Millisecond)
	}
}

func bulkRate(bytesPerSecond int64) float64 {
	const low, high = 340_000, 820_000
	return 9 - 5*float64(min(high, max(low, bytesPerSecond))-low)/(high-low)
}

// Refill the PUTs this direction can actually service. Delivery Rate remains
// the input to W; available credit can fund a larger body than Rate alone.
func (w *slotWriter) bulkFrame() int {
	sample := w.putTiming.sample.Load()
	if sample == nil || time.Since(sample.at) >= slotProbeHorizon ||
		w.appliedRate == 0 || time.Since(w.growth.paidAt) >= slotProbeHorizon {
		w.sizingRate = 0
		return w.frame
	}
	permits := w.store.permits[mediaLane]
	free := cap(permits) - len(permits)
	active := int(w.putTiming.active.Load())
	places := free + active
	if places == 0 {
		return w.frame
	}
	queued := w.queuedMedia()
	// Do not shrink because the local writer is full. When the byte window
	// instead fills with free PUT capacity, paid delivery can set a lower reference.
	if w.appliedRate > w.sizingRate || free > 0 && queued >= w.window {
		w.sizingRate = w.appliedRate
	}
	elapsed := sample.elapsed.Seconds()
	n := min(bulkRate(w.sizingRate), float64(places)/elapsed)
	floor := int(min(slotMaxUploadFrame, math.Ceil(float64(w.sizingRate)/n)))
	if free == 0 {
		return max(w.frame, floor)
	}
	parallel := max(1, int(math.Ceil(n*elapsed)))
	share := max(int64(0), w.window-queued) / int64(parallel)
	frame := max(int64(slotInlineLimit+1), int64(floor), share)
	return int(min(slotMaxUploadFrame, frame))
}

func (w *slotWriter) gather(buf []byte, submitted time.Time) ([]byte, []byte) {
	if len(buf) == 0 {
		select {
		case buf = <-w.input:
			w.load.add(time.Now(), len(buf))
		case <-w.ctx.Done():
			return nil, nil
		case <-w.closing:
			return nil, nil
		}
	}
	// Keep one description fast, but avoid splitting a burst while media is unconfirmed.
	if w.mediaSent > w.mediaAcked || w.peerRate != w.appliedRate {
		w.applyCredit(w.frameCredit.Load())
	}
	limit := w.bulkFrame()
	if len(buf) >= limit {
		return buf[:limit:limit], buf[limit:]
	}
	now := time.Now()
	high := now.Before(w.load.through) || w.queuedMedia() > 0
	// Before a media receipt, use the 10 Mbit/s estimate only for gathering.
	const startupRate = 10_000_000 / 8
	bulkGap := time.Duration(math.Ceil(float64(time.Second) / bulkRate(cmp.Or(w.appliedRate, startupRate))))
	bulkDue := submitted.Add(bulkGap)
	due := now.Add(2 * time.Millisecond)
	// A single description can use the short deadline during the bulk hold.
	if high && bulkDue.After(now) && (len(buf) > slotInlineLimit || bulkDue.Before(due)) {
		due = bulkDue
	}
	timer := time.NewTimer(time.Until(due))
	defer timer.Stop()
loop:
	for len(buf) < limit && time.Now().Before(due) {
		select {
		case p := <-w.input:
			at := time.Now()
			w.load.add(at, len(p))
			buf = append(buf, p...)
			high = high || at.Before(w.load.through)
			if high && len(buf) > slotInlineLimit && bulkDue.After(due) {
				due = bulkDue
				timer.Reset(time.Until(due))
			}
		case <-timer.C:
			break loop
		case <-w.closing:
			break loop
		case <-w.ctx.Done():
			return nil, nil
		}
	}
	n := min(len(buf), limit)
	if !high && len(buf) <= shortFrames*slotInlineLimit {
		n = min(n, slotInlineLimit)
	}
	return buf[:n:n], buf[n:]
}

func (w *slotWriter) run() {
	defer close(w.done)
	var submitted time.Time
	var tail []byte
	for w.ctx.Err() == nil {
		entryWindow := w.window
		var buf []byte
		buf, tail = w.gather(tail, submitted)
		if len(buf) == 0 || w.ctx.Err() != nil {
			break
		}
		w.submit(buf, entryWindow, &tail)
		submitted = time.Now()
		// Drive credit while idle, but let new data use an eligible slot.
		if len(w.held) != 0 && !w.hasTail(&tail) {
			if _, ok := w.admit(0, w.window, &tail); !ok {
				break
			}
		}
	}
	// A reserved write cannot complete until this writer applies its slot credit.
	if len(w.held) != 0 {
		w.waitCredit()
	}
	for _, done := range w.stored {
		if done != nil {
			<-done
		}
	}
	if w.waitCredit() {
		w.publish(slotFrame{seq: w.next, mode: slotEnd, previous: w.previous}, 0)
	}
}

func (w *slotWriter) Close() error {
	<-w.done // Conn.Close owns the watchdog for the entire shutdown.
	return context.Cause(w.ctx)
}

// Workers discover descriptions independently; only run delivers bytes and advances the head.
type slotReader struct {
	delivery       *deliveryRate
	requestThrough atomic.Int64 // highest requested frame plus one
	slotDirection
	writer                       *slotWriter
	budget                       *semaphore.Weighted
	hints                        []atomic.Pointer[slotFrame]
	ch                           chan []byte
	wake, ack                    *signal.Notifier
	credit                       *atomic.Pointer[slotCredit]
	delayedPolls                 []atomic.Pointer[slotPollWait]
	frontier, verified, activeAt atomic.Int64
	wg                           sync.WaitGroup
}

type readSlot struct {
	ahead   context.Context // Promotion releases speculative bytes and selects head HTTP capacity.
	promote context.CancelFunc
	stream  chan (<-chan []byte) // Open once the expected description has been read.
	end     bool
	err     error
}

type slotPollWait struct {
	through int64
	reached chan struct{}
}

func newSlotReader(dir slotDirection, first []byte, writer *slotWriter) *slotReader {
	r := &slotReader{
		budget:        semaphore.NewWeighted(int64(len(dir.store.pools[mediaLane].lanes)) * slotMaxFrame),
		slotDirection: dir, hints: make([]atomic.Pointer[slotFrame], len(dir.table.Slots)),
		delayedPolls: make([]atomic.Pointer[slotPollWait], len(dir.table.Slots)),
		ch:           make(chan []byte, 2), wake: signal.NewNotifier(), ack: signal.NewNotifier(),
		writer: writer, credit: &writer.localCredit, delivery: &writer.localDelivery,
	}
	credit := &slotCredit{Seq: -1}
	r.activeAt.Store(time.Now().UnixNano())
	if len(first) != 0 {
		r.delivery.observe(time.Now(), len(first))
		r.ch <- first
		credit.Seq = 0
		r.ack.Signal()
	}
	r.frontier.Store(credit.Seq) // Establish frame zero before eagerly probing successors.
	r.credit.Store(credit)
	r.wg.Go(func() { r.run(writer.done) })
	return r
}

func (r *slotReader) chunks() <-chan []byte { return r.ch }
func (r *slotReader) head() int64           { return r.credit.Load().Seq + 1 }
func (r *slotReader) wait()                 { r.wg.Wait() }
func (r *slotReader) Err() error            { return cmp.Or(context.Cause(r.ctx), io.EOF) }

func (r *slotReader) Wake() {
	r.activeAt.Store(time.Now().UnixNano())
	r.wake.Signal()
}

func advance(counter *atomic.Int64, n int64) {
	for old := counter.Load(); old < n && !counter.CompareAndSwap(old, n); old = counter.Load() {
	}
}

// Wake only delayed lookups that the observed frontier actually reached.
func (r *slotReader) advanceFrontier(seq int64) {
	for old := r.frontier.Load(); old < seq; old = r.frontier.Load() {
		if !r.frontier.CompareAndSwap(old, seq) {
			continue
		}
		depth := int64(len(r.delayedPolls))
		through := min(seq, math.MaxInt64-slotPollAhead) + slotPollAhead
		first := max(old+1, through-depth+1)
		for offset := range through - first + 1 {
			entry := &r.delayedPolls[(first+offset)%depth]
			if poll := entry.Load(); poll != nil && poll.through <= seq && entry.CompareAndSwap(poll, nil) {
				close(poll.reached)
			}
		}
		return
	}
}

func waitSlotPoll(ctx context.Context, delay time.Duration, wake, reached <-chan struct{}) {
	if delay == 0 {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(delay):
	case <-wake:
	case <-reached:
	}
}

func (r *slotReader) noteDemand(f slotFrame) {
	if f.requestW1 && f.seq < 1<<63-1 {
		advance(&r.requestThrough, f.seq+1)
		r.ack.Signal()
	}
}

func (r *slotReader) readFrame(ctx context.Context, j *readSlot, f slotFrame, start time.Time) error {
	switch {
	case f.mode == slotEnd:
		j.end = true
		return nil
	case f.mode == slotErr:
		return errors.New("peer could not store segment ", f.seq)
	case f.size > slotMaxFrame:
		return errDriveSize
	}
	found := time.Now()
	body := make(chan []byte, f.size/slotReadChunk+2) // First 4 KiB and final partial chunk.
	defer close(body)
	j.stream <- body
	if f.mode == slotInline {
		body <- f.data
		r.delivery.observe(time.Now(), len(f.data))
		r.confirmRead(f.seq)
		return nil
	}
	charge := int64(f.size)
	if r.budget.Acquire(j.ahead, charge) == nil {
		context.AfterFunc(j.ahead, func() { r.budget.Release(charge) }) // Promotion gives the head a separate allowance.
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	started := time.Now()
	ctx = context.WithValue(ctx, mediaHeadKey{}, j.ahead.Done())
	err := r.store.readFrameStream(ctx, r.table.Slots[f.seq%int64(len(r.table.Slots))], f, body, &r.verified, func(size int) {
		r.delivery.observe(time.Now(), size)
	})
	errors.LogDebug(ctx, "xdrive read seq ", f.seq, " bytes ", f.size, " find ", found.Sub(start), " budget ", started.Sub(found), " body ", time.Since(started), " err ", err)
	if err == nil {
		r.confirmRead(f.seq)
		advance(&r.verified, f.seq)
	}
	return err
}

func (r *slotReader) fetch(ctx context.Context, seq int64, j *readSlot) error {
	depth, start := int64(len(r.hints)), time.Now()
	hint := &r.hints[seq%depth]
	gap := func() bool {
		p := hint.Load()
		return p != nil && p.seq == seq && p.mode == slotStream && seq == r.head() && !r.store.cooling()
	}
	search := context.WithValue(ctx, spanRescueKey{}, spanRescue{j.ahead.Done(), gap})
	priority := context.WithValue(search, headKey{}, true)
	probeAt, offset := start.Add(slotStallTimeout), int64(0)
	initialProbeInterval := max(r.maxPollInterval, 250*time.Millisecond)
	initialProbeAt, initialOffset := start.Add(initialProbeInterval), int64(0)
	var gapSince time.Time
	retriedMetadata := false
	alternateMetadata := false
	delay, wake := r.maxPollInterval, j.ahead.Done()
	misses := 0
	var delayed *slotPollWait
	var reached <-chan struct{}
	for ; ctx.Err() == nil; waitSlotPoll(ctx, delay, wake, reached) {
		head, frontier := r.head(), r.frontier.Load()
		// Beyond the initial lookahead, park until Drive has shown nearby publications.
		if seq-head >= slotReadAhead && seq-slotPollAhead > frontier {
			poll := &slotPollWait{through: seq - slotPollAhead, reached: make(chan struct{})}
			entry := &r.delayedPolls[seq%depth]
			entry.Store(poll)
			if r.frontier.Load() < poll.through {
				select {
				case <-ctx.Done():
				case <-poll.reached:
				}
			}
			entry.CompareAndSwap(poll, nil)
			delay = 0
			continue
		}
		active := time.Since(time.Unix(0, r.activeAt.Load())) < r.eagerWindow
		readCtx, target := search, seq // A progressing lookup survives head promotion.
		wake, delay, reached = j.ahead.Done(), slotPollInterval, nil
		speculative := false
		if !active {
			delay = r.maxPollInterval
		}
		if seq == head {
			readCtx, wake = priority, r.wake.Wait()
			if active {
				delay = 25 * time.Millisecond
			}
		} else if seq == head+1 && frontier < head && time.Now().After(probeAt) && !r.store.cooling() {
			// The first successor rotates through the entire idle ring without delaying the head.
			target = seq + offset%(depth-1)
			offset++
			probeAt = time.Now().Add(slotStallTimeout / 12)
		} else if active && seq == head+1 && frontier < 0 && !time.Now().Before(initialProbeAt) && !r.store.cooling() {
			// An absent frame-zero description must not hide already published successors.
			target = seq + initialOffset%min(depth-1, slotPollAhead)
			initialOffset++
			initialProbeAt = time.Now().Add(initialProbeInterval)
		} else if !active || frontier < 0 || seq > max(frontier, head)+slotPollAhead {
			misses = 0
			continue
		} else if seq > frontier {
			speculative = true
		}
		id := r.table.Slots[target%depth]
		var cancelRead context.CancelFunc
		if retriedMetadata && target == seq {
			readCtx = context.WithValue(readCtx, spanRescueKey{}, spanRescue{})
			if alternateMetadata {
				alternateMetadata = false
				readCtx = context.WithValue(readCtx, alternateMetadataKey{}, true)
				readCtx, cancelRead = context.WithTimeout(readCtx, driveSpanRescueInterval)
			}
		}
		// A hint can wake metadata discovery. Only the slot's own description authorizes its body.
		file, err := r.store.readFile(readCtx, id, "description,properties(xdrivePrev)")
		if cancelRead != nil {
			cancelRead()
		}
		if !retriedMetadata && target == seq && errors.Cause(err) == errStalled {
			retriedMetadata = true
			// A promoted read already changes connections on the next poll.
			alternateMetadata = head == seq && gap()
		}
		f, ok := decodeSlot(file.Description)
		if err == nil && ok && f.seq >= target && f.seq%depth == target%depth {
			if f.seq == target {
				r.writer.offerFrameCredit(f.ack)
				r.noteDemand(f)
			}
			if p := previousHint(file.Properties["xdrivePrev"], f.seq); p != nil && p.seq >= r.head() {
				r.hints[p.seq%depth].Store(p)
				r.noteDemand(*p) // A hint can request W1, never grant credit.
				if p.seq == r.head() {
					r.wake.Signal()
				}
			}
			if f.mode == slotInline { // The entire frame is already verified, even before its media window opens.
				advance(&r.verified, f.seq)
			}
			r.advanceFrontier(f.seq)
			r.activeAt.Store(time.Now().UnixNano())
		}
		idle := err == errNotFound && seq < depth // First-lap files are created on first publication.
		stale := ok && f.seq < seq && f.seq%depth == seq%depth
		if speculative && r.frontier.Load() < seq && (idle || err == nil && (file.Description == "" || stale)) {
			misses = min(misses+1, 3)
			delay *= time.Duration(misses)
			if misses > 1 {
				if delayed == nil {
					delayed = &slotPollWait{through: seq, reached: make(chan struct{})}
					entry := &r.delayedPolls[seq%depth]
					entry.Store(delayed)
					defer entry.CompareAndSwap(delayed, nil)
				}
				reached = delayed.reached
				if r.frontier.Load() >= seq { // The frontier may have advanced before registration.
					delay = 0
				}
			}
		} else {
			misses = 0
		}
		switch {
		case target != seq: // The probe can offer credit. The frame's own worker reads its body.
			continue
		case err == errDriveScope || isAuthError(err):
			return err
		case err == nil && ok && f.seq > seq:
			return errors.New("Drive slot ", seq, " was overwritten by sequence ", f.seq)
		case err == nil && ok && f.seq == seq:
			return r.readFrame(ctx, j, f, start)
		}
		if head != seq || (err == nil || idle) && (file.Description == "" || ok) && r.frontier.Load() <= seq {
			gapSince = time.Time{}
		} else if gapSince.IsZero() {
			gapSince = time.Now()
		} else if time.Since(gapSince) >= slotStallTimeout {
			return errors.New("Drive slot ", seq, " did not become readable").Base(err)
		}
	}
	return ctx.Err()
}

// Apply one exponential filter to new verified payload bytes. Sampling adds
// no bytes and does not reset the age of the estimate.
type deliveryRate struct {
	mu          sync.Mutex
	first, last time.Time
	rate        float64 // bytes per second
}

func (d *deliveryRate) observe(now time.Time, size int) int64 {
	const tau = 2 * time.Second
	d.mu.Lock()
	defer d.mu.Unlock()
	// Concurrent readers may acquire the lock in a different order.
	if now.Before(d.last) {
		now = d.last
	}
	if d.last.IsZero() || now.Sub(d.last) >= 5*tau {
		if size > 0 {
			d.first, d.last, d.rate = now, now, float64(size)/tau.Seconds()
		}
		return 0
	}
	x := float64(now.Sub(d.last)) / float64(tau)
	rate := math.Exp(-x) * d.rate
	if size > 0 {
		rate += float64(size) / tau.Seconds()
		d.last, d.rate = now, rate
	}
	if now.Sub(d.first) < tau {
		return 0
	}
	return int64(min(rate, slotMaxFrame*maxConcurrency))
}

func (d *deliveryRate) sample(credit slotCredit) slotCredit {
	if credit.Seq >= 0 {
		credit.Rate = d.observe(time.Now(), 0)
	}
	return credit
}

func (r *slotReader) confirmRead(n int64) {
	for {
		prev := r.credit.Load()
		delta := n - prev.Seq
		if delta <= 1 || delta > int64(len(r.table.Slots)) {
			return
		}
		v := *prev
		v.Mask.set(delta)
		if v.Mask == prev.Mask {
			return
		}
		if r.credit.CompareAndSwap(prev, &v) {
			r.ack.Signal()
			return
		}
	}
}

// Ordered peer END arrives after the sender has obtained its last required credit.
func (r *slotReader) ackLoop(live context.Context, writerDone <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.WithValue(r.ctx, headKey{}, true))
	defer cancel()
	stop := context.AfterFunc(live, func() {
		if context.Cause(live) == errSlotPeerEnd {
			cancel()
		}
	})
	defer stop()
	sent := slotCredit{Seq: -1}
	name := r.table.name + "/w"
	for open := true; open && ctx.Err() == nil; {
		open = waitFor(live, r.ack.Wait(), nil) == nil
		if ctx.Err() != nil || context.Cause(live) == errSlotPeerEnd {
			return
		}
		current := *r.credit.Load()
		if !current.advances(sent.Seq, sent.Mask) {
			continue
		}
		demand := r.requestThrough.Load() - 1
		// Publish W1 on demand or after a full ring of progress to recover a missed request.
		if demand <= sent.Seq && current.Seq-sent.Seq < int64(len(r.table.Slots)) {
			continue
		}
		if r.writer.creditCarried(current) {
			continue
		}
		description, _ := json.Marshal(r.delivery.sample(current).watermark())
		errors.LogDebug(ctx, "xdrive watermark write seq ", current.Seq)
		err := r.store.writeFile(ctx, r.table.Watermark, name, driveFile{Description: string(description)}, nil, nil, nil)
		if context.Cause(live) == errSlotPeerEnd {
			return
		}
		if err != nil {
			r.fail(errors.New("cannot publish Drive watermark").Base(err))
			return
		}
		sent, name = current, ""
		if isClosedChan(writerDone) {
			r.markProgress()
		}
	}
}

func (r *slotReader) run(writerDone <-chan struct{}) {
	ctx, finish := context.WithCancelCause(r.ctx)
	defer finish(nil)
	defer close(r.ch)
	r.wg.Go(func() { r.ackLoop(ctx, writerDone) })
	width := len(r.table.Slots)
	jobs := make([]*readSlot, 0, width)
	for ctx.Err() == nil {
		if len(jobs) < width {
			seq := r.head() + int64(len(jobs))
			j := &readSlot{stream: make(chan (<-chan []byte), 1)}
			j.ahead, j.promote = context.WithCancel(ctx)
			jobs = append(jobs, j)
			r.wg.Go(func() {
				j.err = r.fetch(ctx, seq, j)
				close(j.stream)
			})
			continue
		}
		j := jobs[0]
		jobs = jobs[1:]
		j.promote()
		for body := range j.stream {
			for b := range body {
				// Close discards input but continues verification and credit; cancellation stops both.
				if err := sendUntil(ctx, r.ch, b, nil, r.closing); err != nil && ctx.Err() != nil {
					return
				}
				r.activeAt.Store(time.Now().UnixNano())
			}
		}
		if j.err != nil {
			r.fail(j.err) // A prior cancellation keeps its original cause.
		}
		if j.end {
			finish(errSlotPeerEnd)
			return
		}
		if ctx.Err() != nil {
			return
		}
		for {
			prev := r.credit.Load()
			credit := *prev
			credit.Mask = credit.Mask.shifted(1)
			credit.Mask[0] &^= 1
			credit.Seq++
			if r.credit.CompareAndSwap(prev, &credit) {
				break
			}
		}
		r.ack.Signal()
	}
}
