package encoding

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
)

func keyOf(name string) *Key {
	psk := sha256.Sum256([]byte(name))
	return newKey(psk[:])
}

var now = time.Unix(1_800_000_000, 0)

// TestPassword checks key derivation against the output of the reference implementation.
func TestPassword(t *testing.T) {
	for password, psk := range map[string]string{
		"interop":   "023211f3da40808e5bda1363a4284e447e4735fca0177bb7f71388cd4b53be95",
		"пароль 密码": "1ffde9450178e3d862a7c7747fa4225835d1c6841517501470a2066408b690c4",
	} {
		if got := hex.EncodeToString(NewKey(password).psk); got != psk {
			t.Errorf("%s: %s", password, got)
		}
	}
}

// TestRecorded replays answers of the reference implementation (release 314.03) to a client with fixed keys.
// With LookObfs these are a handshake and a packet of the post-quantum exchange, and with LookQUIC a handshake
// and the answer to a packet with a declaration.
func TestRecorded(t *testing.T) {
	recorded := make(map[string][][]byte)
	for line := range strings.Lines(string(common.Must2(os.ReadFile("testdata/recorded.txt")))) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		recorded[name] = append(recorded[name], common.Must2(hex.DecodeString(value)))
	}
	now := time.Unix(int64(binary.BigEndian.Uint32(recorded["now"][0])), 0)
	key := NewKey("interop")
	seed := sha256.Sum256([]byte("x25519"))
	private := common.Must2(ecdh.X25519().NewPrivateKey(seed[:]))

	open := func(look Look, s *Session, b []byte) Frame {
		t.Helper()
		packet, ok := key.Reveal(look, true, b)
		if !ok {
			t.Fatal("failed to unmask a packet")
		}
		plain, _, err := s.Open(packet)
		if err != nil {
			t.Fatal(err)
		}
		return parse(t, plain)
	}

	i := &Initiator{key: key, private: private}
	response, _ := key.RevealHandshake(recorded["response"][0])
	s, err := i.Finish(response, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Caps&(Required|CapKEM|CapDirect) != Required|CapKEM|CapDirect || s.Ready() {
		t.Errorf("capabilities %x", s.Caps)
	}
	if f := open(LookObfs, s, recorded["packet"][0]); f.Type != FrameKEM || f.KEM.Kind != kemCipher || f.KEM.N != 13 {
		t.Errorf("%+v", f)
	}

	l := &LookInitiator{
		key: key, private: private, dcid: seed[:8],
		kem: common.Must2(mlkem.NewDecapsulationKey768(slices.Concat(seed[:], seed[:]))),
	}
	l.client, l.server = initialKeys(l.dcid)
	s = nil
	for _, b := range recorded["answer"] {
		if s != nil {
			t.Error("got a session from an incomplete answer")
		}
		if s, err = l.Receive(b, now); err != nil {
			t.Fatal(err)
		}
	}
	if s == nil || !s.Ready() {
		t.Fatal("no session")
	}
	f := open(LookQUIC, s, recorded["reply"][0])
	tags := make(map[byte][]byte)
	for tag, value := range Fields(f.Fields) {
		tags[tag] = value
	}
	if report, ok := ParseReport(tags[FieldReport]); !ok || report.Packets != 1 || !bytes.Equal(tags[FieldSeen], []byte{FieldReportEvery, 0, 1}) {
		t.Errorf("%+v", f)
	}
}

// join returns the sessions of both ends after a handshake.
func join(t testing.TB, client, server *Key) (*Session, *Session) {
	t.Helper()
	i := common.Must2(NewInitiator(client))
	answer, theirs, _, err := Respond([]*Key{server}, i.Init(now), new(ReplayCache), now)
	if err != nil {
		t.Fatal(err)
	}
	mine, err := i.Finish(answer, now)
	if err != nil {
		t.Fatal(err)
	}
	return mine, theirs
}

// carries checks that a packet can be passed from one session to another.
func carries(t testing.TB, from, to *Session) {
	t.Helper()
	b := append(make([]byte, HeaderSize, 100), "a frame"...)
	counter := from.Next(3)
	plain, got, err := to.Open(from.Seal(b, counter))
	if err != nil || string(plain) != "a frame" || got != counter {
		t.Errorf("received %q with counter %x: %v", plain, got, err)
	}
}

func TestHandshake(t *testing.T) {
	alice, bob := keyOf("alice"), keyOf("bob")
	var attempts ReplayCache
	i := common.Must2(NewInitiator(bob))
	init := i.Init(now.Add(time.Minute))
	if len(init) < minHandshake || len(init) > maxHandshake || !IsInit(init) {
		t.Errorf("unexpected handshake of %d bytes", len(init))
	}
	answer, theirs, which, err := Respond([]*Key{alice, bob}, init, &attempts, now)
	if err != nil || which != 1 {
		t.Fatal(which, err)
	}
	if other := common.Must2(NewInitiator(bob)); true {
		if _, err := other.Finish(answer, now); err != ErrAuth {
			t.Error("the answer to another handshake: ", err)
		}
	}
	mine, err := i.Finish(answer, now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if mine.ID != theirs.ID || mine.ID == 0 || mine.Caps != Announced || theirs.Caps != Announced {
		t.Errorf("%+v and %+v", mine, theirs)
	}
	carries(t, mine, theirs)
	carries(t, theirs, mine)

	if _, _, _, err := Respond([]*Key{bob}, init, &attempts, now); err != ErrReplay {
		t.Error("a replayed handshake: ", err)
	}
	fresh := func() []byte { return common.Must2(NewInitiator(bob)).Init(now) }
	if _, _, _, err := Respond([]*Key{alice}, fresh(), &attempts, now); err != ErrAuth {
		t.Error("a handshake with an unknown key: ", err)
	}
	for _, off := range []time.Duration{-3 * time.Minute, 3 * time.Minute} {
		if _, _, _, err := Respond([]*Key{bob}, fresh(), &attempts, now.Add(off)); err != ErrStale {
			t.Error("a handshake with a wrong timestamp: ", err)
		}
	}
	for range 200 {
		b := fresh()
		b[4+rand.IntN(len(b)-4)] ^= 1 << rand.IntN(8)
		if _, _, _, err := Respond([]*Key{bob}, b, &attempts, now); err != ErrAuth {
			t.Fatal("a modified handshake: ", err)
		}
		if _, err := i.Finish(append(answer[:len(answer)-1:len(answer)-1], answer[len(answer)-1]^1), now); err != ErrAuth {
			t.Fatal("a modified answer: ", err)
		}
	}
	for size := range 60 {
		if _, _, _, err := Respond([]*Key{bob}, make([]byte, size), &attempts, now); err == nil {
			t.Error("accepted zeros as a handshake")
		}
		if _, err := i.Finish(answer[:size], now); err == nil {
			t.Error("accepted a truncated answer")
		}
	}
}

// TestStrangeHandshake checks handshakes with incompatible peers.
func TestStrangeHandshake(t *testing.T) {
	key := keyOf("key")
	i := common.Must2(NewInitiator(key.Without(CapShort)))
	if answer, _, _, err := Respond([]*Key{key}, i.Init(now), new(ReplayCache), now); err == nil || answer != nil {
		t.Error("accepted a peer without CapShort: ", err)
	}

	// A handshake with an unknown version is answered with the supported ones.
	private := i.private.PublicKey().Bytes()
	hello := Hello{minVersion: 7, maxVersion: 9, Caps: Announced}
	plain := append(hello.append(binary.BigEndian.AppendUint64(nil, uint64(now.Unix()))), make([]byte, 80)...)
	nonce := make([]byte, nonceSize)
	init := newAEAD(expand(key.psk, handshakeLabel+string(private), keySize)).Seal(slices.Concat(make([]byte, 4), private, nonce), nonce, plain, private)
	answer, s, _, err := Respond([]*Key{key}, init, new(ReplayCache), now)
	if err == nil || s != nil {
		t.Fatal("accepted an unknown version")
	}
	if _, err := i.Finish(answer, now); err == nil || !strings.Contains(err.Error(), "speaks versions 2 to 2") {
		t.Error("the client did not get the supported versions: ", err)
	}
}

func TestExchange(t *testing.T) {
	for _, loss := range []float64{0, 0.3, 0.6} {
		client, server := join(t, keyOf("key"), keyOf("key"))
		mine, frames, err := NewExchange(client)
		common.Must(err)
		theirs, none, err := NewExchange(server)
		if common.Must(err); len(none) > 0 {
			t.Error("the responder sent something first")
		}
		// Each frame is sent in a packet that uses the keys of the handshake.
		pass := func(from, to *Session, e *Exchange, frames [][]byte) (answers [][]byte) {
			rand.Shuffle(len(frames), func(i, j int) { frames[i], frames[j] = frames[j], frames[i] })
			for _, f := range frames {
				if rand.Float64() < loss {
					continue
				}
				plain, counter, err := to.Open(from.SealInitial(f, 0))
				if err != nil || counter.Upgraded() {
					t.Fatal(counter, err)
				}
				frame := parse(t, plain)
				answer, err := e.Receive(&frame.KEM)
				common.Must(err)
				answers = append(answers, answer...)
			}
			return answers
		}
		rounds := 0
		for ; !client.Ready() || !server.Ready(); rounds++ {
			if rounds > 50 {
				t.Fatal("the exchange did not finish")
			}
			if len(frames) == 0 {
				frames = mine.Retry()
			}
			frames = pass(client, server, theirs, frames)
			pass(server, client, mine, frames)
			frames = nil
		}
		t.Logf("%v lost: %d rounds", loss, rounds)
		if loss == 0 && rounds > 1 {
			t.Error("one round should be enough")
		}
		if !client.Next(0).Upgraded() || !server.Next(0).Upgraded() {
			t.Error("the keys were not replaced")
		}
		carries(t, client, server)
		carries(t, server, client)
	}
}

func TestSession(t *testing.T) {
	client, server := join(t, keyOf("key"), keyOf("key"))
	packets := make([][]byte, 20_000)
	for n := range packets {
		packets[n] = client.Seal(append(make([]byte, HeaderSize, 64), byte(n), byte(n>>8)), client.Next(0))
	}
	open := func(n int) error {
		plain, counter, err := server.Open(bytes.Clone(packets[n]))
		if err == nil && (counter.Number() != uint64(n) || !bytes.Equal(plain, []byte{byte(n), byte(n >> 8)})) {
			t.Fatalf("packet %d was opened as %d", n, counter.Number())
		}
		return err
	}
	// Packets may arrive in any order, but each is accepted only once, and very old ones are not accepted.
	order := rand.Perm(5000)
	for _, n := range order {
		if err := open(n); err != nil {
			t.Fatal(n, err)
		}
	}
	for _, n := range order[:100] {
		if err := open(n); err != ErrReplay {
			t.Fatal(n, err)
		}
	}
	if err := open(19_999); err != nil {
		t.Error(err)
	}
	if err := open(20_000 - replayNumbers); err != nil {
		t.Error("the oldest packet inside the window: ", err)
	}
	if err := open(19_999 - replayNumbers); err != ErrReplay {
		t.Error("a packet before the window: ", err)
	}

	altered := bytes.Clone(packets[19_998])
	altered[len(altered)-1] ^= 1
	if _, _, err := server.Open(altered); err != ErrAuth {
		t.Error(err)
	}
	if err := open(19_998); err != nil {
		t.Error("a modified packet had an effect on the window: ", err)
	}
	stranger, _ := join(t, keyOf("key"), keyOf("key"))
	if _, _, err := server.Open(stranger.Seal(append(make([]byte, HeaderSize, 64), 0), stranger.Next(0))); err == nil {
		t.Error("accepted a packet of another session")
	}

	// A packet has only the low 24 bits of its number.
	for _, by := range []uint64{0, 5, 1<<23 - 1, 1 << 23, 1<<24 + 3, 1 << 40} {
		for _, d := range []int64{-(1<<23 - 1), -7, 0, 9, 1<<23 - 1} {
			if number := int64(by) + d; number >= 0 && nearest(by, uint64(number)&(1<<24-1), 24) != uint64(number) {
				t.Errorf("failed to restore %d near %d", number, by)
			}
		}
	}
}

func TestLooks(t *testing.T) {
	key, other := keyOf("key"), keyOf("other")
	client, server := join(t, key, key)
	for _, look := range []Look{LookNone, LookObfs, LookRecord, LookQUIC} {
		for _, up := range []bool{true, false} {
			from, to := client, server
			if !up {
				from, to = server, client
			}
			headroom := look.Headroom(up)
			var seen [HeaderSize]map[byte]bool
			for i := range seen {
				seen[i] = make(map[byte]bool)
			}
			for range 100 {
				b := append(make([]byte, headroom+HeaderSize, 100), "a frame"...)
				b = b[:headroom+len(from.Seal(b[headroom:], from.Next(1)))]
				d := key.Hide(look, up, b)
				for i := range seen {
					seen[i][d[i]] = true
				}
				if up {
					if id, ok := key.Peek(look, d); !ok || id != client.ID {
						t.Fatalf("look %d: the session was not recognized", look)
					}
					if id, ok := other.Peek(look, d); look != LookNone && ok && id == client.ID {
						t.Errorf("look %d: the session was recognized with another key", look)
					}
				}
				packet, ok := key.Reveal(look, !up, d)
				if !ok {
					t.Fatalf("look %d: failed to unmask a packet", look)
				}
				if plain, _, err := to.Open(packet); err != nil || string(plain) != "a frame" {
					t.Fatalf("look %d: %q, %v", look, plain, err)
				}
			}
			for i := range seen {
				if look == LookObfs && len(seen[i]) < 50 {
					t.Errorf("byte %d has too few different values", i)
				}
			}
		}
		if look == LookQUIC {
			continue
		}
		init := common.Must2(NewInitiator(key)).Init(now)
		d := key.HideHandshake(look, bytes.Clone(init))
		if look == LookNone {
			if !bytes.Equal(d, init) {
				t.Error("LookNone modified a handshake")
			}
			continue
		}
		if IsRecord(d) != (look == LookRecord) || !key.PeekInit(d) || other.PeekInit(d) {
			t.Errorf("look %d: a handshake was not recognized", look)
		}
		if b, ok := key.RevealHandshake(d); !ok || !bytes.Equal(b, init) {
			t.Errorf("look %d: failed to unmask a handshake", look)
		}
	}
}

func TestFrames(t *testing.T) {
	report := Report{Path: 3, Highest: 1<<63 | 3<<56 | 1000, Packets: 900, Bytes: 1_000_000, At: 1 << 40, Held: 77}
	probed := report
	probed.Came = [2]uint64{1, 1 << 63}
	fields := AppendReport(AppendReport(nil, &report), &probed)
	fields = AppendDeclaration(fields, FieldSizes, 9, []byte{1, 2, 3, 4, 5, 6})
	b := append([]byte("before"), FrameKeepalive, 2, 1, 0, 0)
	b = AppendFields(b, len("before"), fields)[len("before"):]
	RequestReport(b)
	f := parse(t, b)
	if f.Type != FrameKeepalive || !f.Report || !bytes.Equal(f.Data, []byte{2, 1, 0, 0}) || !bytes.Equal(f.Fields, fields) {
		t.Errorf("%+v", f)
	}
	var values [][]byte
	for _, value := range Fields(f.Fields) {
		values = append(values, value)
	}
	if len(values) != 3 || !bytes.Equal(values[2], []byte{0, 9, 1, 2, 3, 4, 5, 6}) {
		t.Errorf("%x", values)
	}
	for i, want := range []Report{report, probed} {
		if got, ok := ParseReport(values[i]); !ok || got != want {
			t.Errorf("%+v", got)
		}
	}

	packet := []byte("packet")
	if f := parse(t, append(append(AppendStreamHeader(nil, 0x80000007, len(packet), false), packet...), 0, 0, 0)); f.Type != FrameStream || f.Token != 0x80000007 || !bytes.Equal(f.Data, packet) {
		t.Errorf("STREAM: %+v", f)
	}
	if f := parse(t, append(AppendStreamHeader(nil, 0x80000007, len(packet), true), packet...)); f.Type != FrameStreamShort || f.Token != 7 || !bytes.Equal(f.Data, packet) {
		t.Errorf("short STREAM: %+v", f)
	}
	if f := parse(t, []byte{FrameProbeReq, 0, 0, 0, 9, 2, 5, 0, 1, 4, 0, 20}); f.Round != 9 || len(f.Probes) != 2 || f.Probes[1] != (Probe{1024, 20}) {
		t.Errorf("PROBEREQ: %+v", f)
	}
	if f := parse(t, AppendProbe(nil, 9, 1400)); f.Type != FrameProbe || f.Round != 9 {
		t.Errorf("PROBE: %+v", f)
	}
	if _, err := ParseFrame([]byte{0x3e, 1, 2}); err != nil {
		t.Error("an unknown frame caused an error: ", err)
	}
}

func TestRepair(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for name, coefficients := range map[string]Coefficients{"stripes": StripeCoefficients, "pieces": pieceCoefficients} {
		failed := 0
		for range 300 {
			sources := make([][]byte, 1+r.IntN(40))
			for i := range sources {
				sources[i] = randomFrame(r, 100)
			}
			sources[0] = []byte{} // empty sources have to work too
			lost := 1 + r.IntN(len(sources))
			repairs := make([]Repair, lost)
			for i := range repairs {
				seed := r.Uint32()
				repairs[i] = Repair{seed, AppendRepair(nil, sources, seed, coefficients)}

				c := make([]byte, len(sources))
				coefficients(c, seed)
				slow := make([]byte, repairSize(sources))
				for s, source := range sources {
					for at, b := range append(binary.BigEndian.AppendUint16(nil, uint16(len(source))), source...) {
						slow[at] ^= multiply(c[s], b)
					}
				}
				if !bytes.Equal(repairs[i].Data, slow) {
					t.Fatal(name, ": wrong repair")
				}
			}
			got := slices.Clone(sources)
			for _, i := range r.Perm(len(sources))[:lost] {
				got[i] = nil
			}
			if Rebuild(slices.Clone(got), repairs[1:], coefficients) {
				t.Fatal(name, ": Rebuild succeeded without enough repairs")
			}
			if !Rebuild(got, repairs, coefficients) {
				failed++ // the repairs were linearly dependent
				continue
			}
			for i := range sources {
				if !bytes.Equal(got[i], sources[i]) {
					t.Fatal(name, ": a source was not rebuilt correctly")
				}
			}
		}
		if failed > 10 {
			t.Errorf("%s: %d of 300 were not rebuilt", name, failed)
		}
	}
	if RepairSeed(0, 0) != 0 || RepairSeed(1, 2) != 0x1421926a {
		t.Errorf("%#x", RepairSeed(1, 2))
	}
}

func TestMuxPacket(t *testing.T) {
	tally := Tally{Highest: 70_000, Settled: 69_990, Next: 69_000, More: true, Stripes: []StripeState{
		{First: 69_000, Packets: 3, Repairs: 1}, {First: 69_300, Whole: true}, {First: 69_950, Packets: 40},
	}}
	b := AppendStatus(nil, append(AppendTally(nil, &tally, 500), MuxCopy))
	body := AppendMuxHeader(nil, 80_000, 79_900)
	body = AppendOpen(body, 5, "example.com:80")
	body = append(AppendStream(body, 5, 1<<33, 4, true), "data"...)
	body = AppendCredit(body, 0, 1<<34)
	body = AppendReset(body, 7, ResetEnded)
	body = AppendDatagram(body, 9, []byte("datagram"))
	body = append(body, MuxPing)
	body = AppendMember(body, 100, 200, true)
	var p MuxPacket
	if err := ParseMuxPacket(append(b, body...), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Status) != 2 || p.Status[0].Type != MuxTally || p.Status[1].Type != MuxCopy || p.Number != 80_000 || p.Mark != 79_900 || !bytes.Equal(p.Body, body) || p.MayStart() || p.IsOnlyGone() {
		t.Errorf("%+v", p)
	}
	if got := p.Status[0].Tally; got.Highest != tally.Highest || got.Settled != tally.Settled || got.Next != tally.Next || !got.More || !slices.Equal(got.Stripes, tally.Stripes) {
		t.Errorf("%+v", got)
	}
	want := []MuxFrame{
		{Type: MuxOpen, ID: 5, Data: []byte("example.com:80")},
		{Type: MuxStream, ID: 5, Off: 1 << 33, Last: true, Data: []byte("data")},
		{Type: MuxCredit, Off: 1 << 34},
		{Type: MuxReset, ID: 7, Code: ResetEnded},
		{Type: MuxDatagram, ID: 9, Data: []byte("datagram")},
		{Type: MuxPing},
		{Type: MuxMember, First: 79_800, Index: 100, Swift: true},
	}
	same := func(a, b MuxFrame) bool {
		return a.Type == b.Type && a.ID == b.ID && a.Off == b.Off && a.Last == b.Last && bytes.Equal(a.Data, b.Data) && a.Code == b.Code &&
			a.First == b.First && a.Index == b.Index && a.Swift == b.Swift && a.Span == b.Span && a.Count == b.Count && a.Whole == b.Whole && a.Seed == b.Seed
	}
	if !slices.EqualFunc(p.Frames, want, same) {
		t.Errorf("%+v", p.Frames)
	}

	// If there is not enough space the tally lists the first stripes.
	if err := ParseMuxPacket(AppendStatus(nil, AppendTally(nil, &tally, 18)), &p); err != nil || len(p.Status[0].Tally.Stripes) == 0 || len(p.Status[0].Tally.Stripes) > 2 || !p.Status[0].Tally.More {
		t.Errorf("%v: %+v", err, p)
	}

	// The short forms, which other implementations send.
	short := AppendMuxHeader(nil, 80_000, 79_900)
	short = append(binary.AppendUvarint(append(short, 0x1b, 5), 300), "data"...)
	if err := ParseMuxPacket(append(short, 9, 1, 0), &p); err != nil || !slices.EqualFunc(p.Frames, []MuxFrame{
		{Type: MuxStream, ID: 5, Off: 300, Last: true, Data: []byte("data")}, {Type: MuxMember, First: 79_744, Index: 9, Swift: true},
	}, same) {
		t.Errorf("%v: %+v", err, p.Frames)
	}

	sources := [][]byte{[]byte("one"), []byte("another")}
	for _, whole := range []bool{true, false} {
		repair := StripeRepair{First: 79_000, Span: 500, Count: 2, Index: 7, Swift: true, Whole: whole, Sources: sources}
		if !whole {
			repair.Sources = Halves(sources)
		}
		if err := ParseMuxPacket(repair.Append(AppendMuxHeader(nil, 80_000, 79_000), 80_000), &p); err != nil || len(p.Frames) != 1 {
			t.Fatal(err)
		}
		f := p.Frames[0]
		data := AppendRepair(nil, repair.Sources, f.Seed, StripeCoefficients)
		if !same(f, MuxFrame{Type: MuxRepair, First: 79_000, Span: 500, Count: 2, Swift: true, Whole: whole, Seed: RepairSeed(0, 7), Data: data}) {
			t.Errorf("%+v", f)
		}
	}
	if halves := Halves([][]byte{[]byte("abc"), nil, {}}); len(halves) != 6 || string(halves[0]) != "ab" || string(halves[1]) != "c" || halves[2] != nil || halves[3] != nil || halves[4] == nil || halves[5] == nil {
		t.Errorf("%q", halves)
	}
}

func TestLookHandshake(t *testing.T) {
	alice, bob := keyOf("alice"), keyOf("bob")
	keys := []*Key{alice, bob}
	for range 20 { // there is a lot of randomness in it
		var attempts ReplayCache
		i := common.Must2(NewLookInitiator(bob, "www.example.com", now))
		first := i.Flight()
		again := i.Flight()
		if len(first) != 2 || len(first[0]) != quicDatagram || len(first[1]) != quicDatagram || !IsLong(first[0]) {
			t.Fatal("unexpected first flight")
		}
		id, ok := FlightID(first[0])
		if other, _ := FlightID(again[1]); !ok || id != other {
			t.Fatal("the datagrams of a flight have different IDs")
		}
		f := NewLookFlight(id)
		f.Add(first[1])
		if o, _, err := f.Open(keys, &attempts, now); o != nil || err != nil {
			t.Fatal("expected nothing for an incomplete hello: ", err)
		}
		f.Add(again[0]) // a retry of the datagram that was lost
		o, which, err := f.Open(keys, &attempts, now)
		if err != nil || which != 1 || o.ServerName != "www.example.com" || f.ServerName() != "www.example.com" || o.Join != nil {
			t.Fatalf("%v: %+v", err, o)
		}
		answer, theirs, err := f.Answer(o, false, now)
		if err != nil {
			t.Fatal(err)
		}
		size := 0
		for _, b := range answer {
			size += len(b)
		}
		if size > 3*len(first[0])*2 {
			t.Error("the answer exceeds the amplification limit")
		}
		// Anybody can send to the client, and datagrams can arrive in any order, and more than once.
		var mine *Session
		slices.Reverse(answer)
		for _, b := range slices.Concat([][]byte{make([]byte, 100), first[0], answer[0], answer[0]}, answer) {
			if s, err := i.Receive(b, now); err != nil {
				t.Fatal(err)
			} else if s != nil {
				mine = s
				break
			}
		}
		if mine == nil || mine.ID != theirs.ID || !mine.Ready() || !theirs.Ready() {
			t.Fatal("no session")
		}
		carries(t, mine, theirs)
		carries(t, theirs, mine)
		end := i.Finish()
		for n, b := range end {
			if !IsLong(b) || HasHandshakePacket(b) != (n > 0) {
				t.Error("unexpected packets at the end of the handshake")
			}
		}
		if other := bytes.Clone(first[0]); IsOtherQUIC(other) || HasHandshakePacket(other) {
			t.Error("a hello was classified incorrectly")
		} else if other[4] = 9; !IsOtherQUIC(other) || IsLong(other) {
			t.Error("another QUIC version was not recognized")
		}

		late := NewLookFlight(id)
		late.Add(first[0])
		late.Add(first[1])
		if _, _, err := late.Open(keys, &attempts, now); err != ErrReplay {
			t.Error("a replayed handshake: ", err)
		}
		if _, _, err := late.Open([]*Key{alice}, new(ReplayCache), now); err != ErrAuth {
			t.Error("a handshake with an unknown key: ", err)
		}
		if _, _, err := late.Open(keys, new(ReplayCache), now.Add(time.Hour)); !errors.Is(err, ErrStale) {
			t.Error("a handshake with a wrong timestamp: ", err)
		}
	}
}

// TestReturningFlow opens another flow for a path of an existing session, with a packet of that session right
// after the hello (sections 8.6 and 8.7).
func TestReturningFlow(t *testing.T) {
	key := keyOf("key")
	client, server := join(t, key, key)
	for _, returns := range []bool{true, false} {
		i := common.Must2(NewLookInitiator(key, "www.example.com", now))
		public, encapsulation := i.private.PublicKey().Bytes(), i.kem.EncapsulationKey().Bytes()
		hello := Hello{minVersion: Version, maxVersion: Version, Caps: Announced, Join: &Join{Session: client.ID, Path: 2, Return: returns}}
		plain := make([]byte, echSizes[1]-nonceSize-tagSize)
		copy(plain, hello.append(binary.BigEndian.AppendUint64(nil, uint64(now.Unix()))))
		nonce := make([]byte, nonceSize)
		sealed := newAEAD(expand(key.psk, hybridInitLabel+string(public), keySize)).Seal(nonce, nonce, plain, slices.Concat(public, encapsulation))
		i.hello = buildClientHello("www.example.com", slices.Concat(encapsulation, public), public, public, sealed)
		if returns {
			const at = 4 + 2 + 32 + 1 + 2 + 6 + 2 // offset of the length of all extensions
			ticket := prefixed16(slices.Concat(prefixed16(slices.Concat(prefixed16(make([]byte, 100)), make([]byte, 4))), prefixed16(prefixed8(make([]byte, 32)))))
			more := slices.Concat(uint16s(42, 0, extPreSharedKey), ticket)
			i.hello = append(i.hello, more...)
			binary.BigEndian.PutUint16(i.hello[at:], uint16(len(i.hello)-at-2))
			binary.BigEndian.PutUint16(i.hello[2:], uint16(len(i.hello)-4))
		}
		flight := i.Flight()

		b := append(make([]byte, HeaderSize, 100), "early"...)
		b = client.Seal(b, client.Next(2))
		key.maskQUIC(b)
		early := append(appendLongHeader(nil, quicEarly, i.dcid, nil, 1, len(b)-1), b...)
		packets := Early(append(flight[1], early...))
		if len(packets) != 1 || len(Early(flight[0])) != 0 {
			t.Fatal("failed to find the packet after the hello")
		}
		if id := key.RevealEarly(packets[0]); id != server.ID {
			t.Error("wrong session ID")
		}
		if plain, counter, err := server.Open(packets[0]); err != nil || string(plain) != "early" || counter.Path() != 2 {
			t.Error(string(plain), err)
		}

		id, _ := FlightID(flight[0])
		f := NewLookFlight(id)
		f.Add(flight[0])
		f.Add(flight[1])
		o, _, err := f.Open([]*Key{key}, new(ReplayCache), now)
		if err != nil || o.Join == nil || *o.Join != *hello.Join {
			t.Fatalf("%v: %+v", err, o)
		}
		answer, session, err := f.Answer(o, true, now)
		if err != nil || session != nil {
			t.Fatal("got a new session: ", err)
		}
		if last := answer[len(answer)-1]; returns != (len(last) < 300) {
			t.Error("unexpected size of the answer")
		}
		cid := key.ConnectionID(client.ID, 2)
		if returns {
			cid = o.ReturnID()
		}
		if to, _ := Source(answer[0]); to != string(cid[:]) {
			t.Error("wrong connection ID of the server")
		}
		// The client continues with its session. The answer tells whether the server still has it too.
		for _, b := range answer {
			if _, err := i.Receive(b, now); err != nil {
				t.Error(err)
			}
		}
		packet := append([]byte{quicFixedBits}, cid[:]...)
		b = append(make([]byte, HeaderSize, 100), "later"...)
		b = client.Seal(b, client.Next(2))
		key.maskQUIC(b)
		if id, ok := key.Peek(LookQUIC, append(packet, b...)); !ok || id != server.ID {
			t.Error("a packet of the flow was not recognized")
		}
		if _, ok := key.Peek(LookQUIC, append(make([]byte, 1+connectionID), b...)); ok {
			t.Error("accepted a packet with a wrong connection ID")
		}
	}
}

// TestClientHello lets crypto/tls parse the ClientHello.
func TestClientHello(t *testing.T) {
	for range 20 {
		i := common.Must2(NewLookInitiator(keyOf("key"), "www.example.com", now))
		seen := errors.New("seen")
		server := tls.QUICServer(&tls.QUICConfig{TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
				if info.ServerName != "www.example.com" || !slices.Equal(info.SupportedProtos, []string{"h3"}) || info.SupportedCurves[0] != tls.X25519MLKEM768 {
					t.Errorf("%+v", info)
				}
				return nil, seen
			},
		}})
		common.Must(server.Start(context.Background()))
		if err := server.HandleData(tls.QUICEncryptionLevelInitial, i.hello); err == nil || !strings.Contains(err.Error(), "seen") {
			t.Fatal(err)
		}
		server.Close()
	}
}

// TestMalformed passes corrupted input to all parsers.
func TestMalformed(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 9))
	key := keyOf("key")
	i := common.Must2(NewLookInitiator(key, "www.example.com", now))
	flight := i.Flight()
	id, _ := FlightID(flight[0])
	tally := Tally{Highest: 700, Settled: 690, Next: 600, Stripes: []StripeState{{First: 600, Packets: 3}, {First: 650, Whole: true}}}
	valid := [][]byte{
		{},
		flight[0], i.hello, buildServerHello(&clientHello{suites: uint16s(0x1301)}, make([]byte, hybridReplySize)),
		AppendRequests(nil, make([]Request, 5)), AppendFrag(nil, 1, Fragment{1, 2, 30}, make([]byte, 9)),
		AppendWindowRepair(nil, 40, 1, [][]byte{{1}, {2}}),
		AppendMember(AppendDatagram(AppendMuxHeader(AppendStatus(nil, AppendTally(nil, &tally, 99)), 800, 600), 1, make([]byte, 5)), 1, 20, true),
		{FrameProbeReq, 0, 0, 0, 1, 1, 5, 0, 1},
		AppendFields([]byte{FrameNone}, 0, AppendReport(nil, &Report{Packets: 1})),
	}
	var w Window
	var p Reassembler
	for range 30_000 {
		b := bytes.Clone(valid[r.IntN(len(valid))])
		for range r.IntN(4) {
			if len(b) > 0 {
				b[r.IntN(len(b))] = byte(r.Uint32())
			}
		}
		if r.IntN(2) == 0 {
			b = b[:r.IntN(len(b)+1)]
		}
		if r.IntN(4) == 0 {
			b = append(b, randomFrame(r, 20)...)
		}
		if f, err := ParseFrame(b); err == nil {
			for tag, value := range Fields(f.Fields) {
				if tag == FieldReport {
					ParseReport(value)
				}
			}
			switch f.Type {
			case FrameSource:
				w.AddSource(f.Number, f.Data)
			case FrameRepair:
				w.AddRepair(f.Number, f.How, f.Data)
			case FrameFrag:
				p.Add(&f)
			}
			ParseStreamDatagram(f.Data)
		}
		ParseMuxPacket(b, new(MuxPacket))
		parseClientHello(b)
		parseServerHello(b)
		Early(b)
		FlightID(b)
		Source(b)
		HasDestination(b, id)
		HasHandshakePacket(b)
		IsOtherQUIC(b)
		for _, look := range []Look{LookNone, LookObfs, LookRecord, LookQUIC} {
			key.Peek(look, b)
			key.Reveal(look, true, bytes.Clone(b))
			key.Reveal(look, false, bytes.Clone(b))
		}
		f := NewLookFlight(id)
		f.Add(b)
		f.hello.add(b)
		f.ServerName()
	}
}
