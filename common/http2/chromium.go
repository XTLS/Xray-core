package http2

import (
	"encoding/binary"
	"time"

	"github.com/xtls/xray-core/common/http2/httpcommon"
	"github.com/xtls/xray-core/common/http2/httpsfv"
)

// Browser is whose HTTP/2 a client looks like, that of Go by default.
type Browser = httpcommon.Browser

const (
	Chromium = httpcommon.Chromium
	Firefox  = httpcommon.Firefox
	Safari   = httpcommon.Safari
)

// What Chromium 159 sends on a new connection, see net/http/http_network_session.cc and net/spdy/spdy_session.cc.
const (
	chromiumHeaderTableSize   = 64 << 10
	chromiumStreamWindow      = 6 << 20
	chromiumConnWindow        = 15 << 20
	chromiumMaxHeaderListSize = 256 << 10

	chromiumMaxUpdateDelay = 5 * time.Second  // kDefaultTimeToBufferSmallWindowUpdates
	chromiumAtRiskOfLoss   = 10 * time.Second // kSpdyDefaultConnectionAtRiskOfLossSeconds
	chromiumHungInterval   = 10 * time.Second // kHungIntervalSeconds
)

// prefacePing is how Chromium finds dead connections, it has no PING in silence. When nothing has been read for a while,
// a PING goes with the next HEADERS or DATA. A ReadIdleTimeout replaces it, a negative one turns PING off. cc.wmu is held.
func (cc *ClientConn) prefacePing() {
	last := cc.lastRead.Load()
	if cc.t.Browser != Chromium || cc.readIdleTimeout != 0 || cc.pingInFlight.Load() || time.Now().UnixNano()-last <= int64(chromiumAtRiskOfLoss) {
		return
	}
	cc.pingInFlight.Store(true)
	cc.pingID++
	var data [8]byte
	binary.BigEndian.PutUint64(data[:], cc.pingID)
	cc.fr.WritePing(false, data)
	cc.bw.Flush()
	time.AfterFunc(chromiumHungInterval, func() {
		if cc.lastRead.Load() == last {
			cc.closeForLostPing()
		}
		cc.pingInFlight.Store(false)
	})
}

// urgency returns u of the priority header, or def if there is none.
func urgency(header string, def int64) int64 {
	httpsfv.ParseDictionary(header, func(key, val, _ string) {
		if v, ok := httpsfv.ParseInteger(val); key == "u" && ok && v >= 0 && v <= 7 {
			def = v
		}
	})
	return def
}

// chromiumPriority is what Chromium puts on the HEADERS for the urgency in the priority header, the u=1 of a fetch() if there is none.
func chromiumPriority(header string) PriorityParam {
	u := min(urgency(header, 1), 5)                                                // Chromium has nothing below the u=5 of THROTTLED, so the weight is never 0 and HEADERS always has the priority
	return PriorityParam{Exclusive: true, Weight: uint8(255.9 / 7 * float64(7-u))} // Spdy3PriorityToHttp2Weight, minus one on the wire
}

// chromiumHold is how much of a window is kept before it is given back. Chromium keeps half and gives back what is over it,
// so the rest on the way is never enough for a second update and only half of the window is used per round trip.
// A bit less than half gives two updates per round trip, as many per byte as in Chromium.
func chromiumHold(window int32) int32 {
	return window/2 - window/64
}

func (conf *http2Config) setChromiumDefaults() {
	setDefault(&conf.MaxDecoderHeaderTableSize, 1, conf.MaxDecoderHeaderTableSize, chromiumHeaderTableSize)
	setDefault(&conf.MaxReadFrameSize, 1, conf.MaxReadFrameSize, minMaxFrameSize)
	setDefault(&conf.MaxUploadBufferPerStream, 1, conf.MaxUploadBufferPerStream, chromiumStreamWindow)
	conf.defaultConnWindow(chromiumConnWindow)
}

func (conf *http2Config) defaultConnWindow(window int32) {
	if conf.MaxUploadBufferPerConnection < initialWindowSize { // One that is set is a limit for what the connection holds
		conf.MaxUploadBufferPerConnection = window
		conf.refundOnArrival = true
	}
}

// hold is how much of the window of a stream or the connection is kept before it is given back, 0 is as x/net has it.
func (t *Transport) hold(window int32, conn bool) int32 {
	var hold int32
	switch t.Browser {
	case Chromium:
		hold = chromiumHold(window)
	case Firefox:
		hold = firefoxHold(window)
	case Safari:
		hold = safariHold(window, conn)
	}
	if t.MaxWindowUpdate > 0 {
		hold = min(hold, t.MaxWindowUpdate)
	}
	return hold
}

// chromiumSettings returns the settings in the order of Chromium. MAX_FRAME_SIZE is only there if it is not the default.
func chromiumSettings(conf *http2Config, maxHeaderListSize uint32) []Setting {
	s := []Setting{
		{ID: SettingHeaderTableSize, Val: conf.MaxDecoderHeaderTableSize},
		{ID: SettingEnablePush, Val: 0},
		{ID: SettingInitialWindowSize, Val: uint32(conf.MaxUploadBufferPerStream)},
	}
	if conf.MaxReadFrameSize != minMaxFrameSize {
		s = append(s, Setting{ID: SettingMaxFrameSize, Val: conf.MaxReadFrameSize})
	}
	return append(s, Setting{ID: SettingMaxHeaderListSize, Val: maxHeaderListSize})
}
