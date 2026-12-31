package encoding

import (
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	mrand "math/rand/v2"
	"slices"
)

// The post-quantum exchange (section 6). The initiator sends an ML-KEM-768 key, and the responder a
// ciphertext. Both are split into fragments, which are sent together with repairs, under the keys of the
// handshake.

const (
	kemHeader = 9
	pieceSize = 89

	kemKey          = 1 // fragment of the initiator's key
	kemKeyRepair    = 2
	kemCipher       = 3 // fragment of the ciphertext
	kemCipherRepair = 4
	kemHave         = 5 // how many fragments of the ciphertext the initiator has
)

// fragmentSender sends a message in fragments.
type fragmentSender struct {
	kind    byte // of a fragment; the kind of a repair is the next number
	sources [][]byte
	next    int
}

func newFragmentSender(b []byte, kind byte) *fragmentSender {
	p := &fragmentSender{kind: kind}
	b = append(slices.Clone(b), make([]byte, (pieceSize-len(b)%pieceSize)%pieceSize)...)
	p.sources = slices.Collect(slices.Chunk(b, pieceSize))
	return p
}

// take returns the next n frames: first the fragments, and then any number of repairs.
func (p *fragmentSender) take(n int) (frames [][]byte) {
	for range n {
		f := KEMFrame{Kind: p.kind, N: byte(len(p.sources))}
		if p.next < len(p.sources) {
			f.Index, f.Data = byte(p.next), p.sources[p.next]
		} else {
			f.Kind++
			f.Seed = RepairSeed(0, uint32(p.next-len(p.sources)))
			f.Data = AppendRepair(nil, p.sources, f.Seed, pieceCoefficients)
		}
		p.next++
		frames = append(frames, f.encode())
	}
	return frames
}

// first returns how many frames to send at first, which is enough for a path that loses half of them.
func (p *fragmentSender) first() int { return 2*len(p.sources) + mrand.IntN(5) }

// encode returns the frame, padded so that the packet has the size of a handshake message.
func (f *KEMFrame) encode() []byte {
	b := append(make([]byte, 0, maxHandshake), FrameKEM, f.Kind, f.N, f.Index)
	b = binary.BigEndian.AppendUint32(b, f.Seed)
	b = append(append(b, byte(len(f.Data))), f.Data...)
	return append(b, make([]byte, handshakeSize(PacketOverhead+len(b))-PacketOverhead-len(b))...)
}

// fragmentReceiver reassembles a message from fragments and repairs.
type fragmentReceiver struct {
	kind    byte
	size    int
	sources [][]byte
	repairs []Repair
}

func newFragmentReceiver(kind byte, size int) *fragmentReceiver {
	return &fragmentReceiver{kind: kind, size: size, sources: make([][]byte, (size+pieceSize-1)/pieceSize)}
}

// add handles a frame. It returns the message once it is complete.
func (p *fragmentReceiver) add(f *KEMFrame) []byte {
	if int(f.N) != len(p.sources) {
		return nil
	}
	switch {
	case f.Kind == p.kind && int(f.Index) < len(p.sources) && len(f.Data) == pieceSize:
		p.sources[f.Index] = slices.Clone(f.Data)
	case f.Kind == p.kind+1 && len(f.Data) == pieceSize+RepairOverhead && len(p.repairs) < 4*len(p.sources) &&
		!slices.ContainsFunc(p.repairs, func(r Repair) bool { return r.Seed == f.Seed }):
		p.repairs = append(p.repairs, Repair{Seed: f.Seed, Data: slices.Clone(f.Data)})
	}
	if !Rebuild(p.sources, p.repairs, pieceCoefficients) {
		return nil
	}
	return slices.Concat(p.sources...)[:p.size]
}

// have returns the number of fragments received. Repairs count too.
func (p *fragmentReceiver) have() int {
	n := len(p.repairs)
	for _, s := range p.sources {
		if s != nil {
			n++
		}
	}
	return min(n, len(p.sources)-1)
}

// Exchange is the state of the post-quantum exchange at one end.
type Exchange struct {
	session *Session
	private *mlkem.DecapsulationKey768 // of the initiator
	out     *fragmentSender
	in      *fragmentReceiver
	asks    byte
	done    map[byte]bool // at the responder: the requests it has answered
}

// NewExchange starts the exchange. It returns the frames that an initiator has to send first.
func NewExchange(s *Session) (e *Exchange, frames [][]byte, err error) {
	e = &Exchange{session: s, done: make(map[byte]bool)}
	if !s.initiator {
		e.in = newFragmentReceiver(kemKey, mlkem.EncapsulationKeySize768)
		return e, nil, nil
	}
	if e.private, err = mlkem.GenerateKey768(); err != nil {
		return nil, nil, err
	}
	e.in = newFragmentReceiver(kemCipher, mlkem.CiphertextSize768)
	e.out = newFragmentSender(e.private.EncapsulationKey().Bytes(), kemKey)
	return e, e.out.take(e.out.first()), nil
}

// Retry returns what an initiator sends after waiting in vain for more fragments.
func (e *Exchange) Retry() (frames [][]byte) {
	have := e.in.have()
	if have == 0 {
		frames = e.out.take((len(e.out.sources) + 1) / 2)
	}
	e.asks++
	f := KEMFrame{Kind: kemHave, N: byte(have), Index: e.asks}
	return append(frames, f.encode())
}

// Receive handles a frame of the other end, and returns the frames to answer with. The exchange is complete
// when the session is Ready.
func (e *Exchange) Receive(f *KEMFrame) (frames [][]byte, err error) {
	ready := e.session.Ready()
	switch {
	case e.session.initiator:
		if ready {
			return nil, nil
		}
		ciphertext := e.in.add(f)
		if ciphertext == nil {
			return nil, nil
		}
		shared, err := e.private.Decapsulate(ciphertext)
		if err != nil {
			return nil, err
		}
		e.session.upgrade(shared, sha256.Sum256(slices.Concat(e.private.EncapsulationKey().Bytes(), ciphertext)))
	case !ready:
		key := e.in.add(f)
		if key == nil {
			return nil, nil
		}
		public, err := mlkem.NewEncapsulationKey768(key)
		if err != nil {
			return nil, err
		}
		shared, ciphertext := public.Encapsulate()
		e.out = newFragmentSender(ciphertext, kemCipher)
		e.session.upgrade(shared, sha256.Sum256(slices.Concat(key, ciphertext)))
		return e.out.take(e.out.first()), nil
	case f.Kind == kemHave && !e.done[f.Index]:
		e.done[f.Index] = true
		return e.out.take(max(len(e.out.sources)-int(f.N), 0) + 2), nil
	}
	return nil, nil
}

// SealInitial creates a packet from a frame of the exchange, with headroom for a look.
func (s *Session) SealInitial(frame []byte, headroom int) []byte {
	b := make([]byte, headroom+HeaderSize, headroom+PacketOverhead+len(frame))
	b = append(b, frame...)
	return b[:headroom+len(s.Seal(b[headroom:], s.NextInitial()))]
}
