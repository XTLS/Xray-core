package http2

import (
	"bytes"
	"math"
	"sync"
)

// What Safari 27 sends, on macOS and iOS. Its network stack is not open source, so all of this is from captures.
const (
	safariStreamWindow = 2 << 20
	safariConnWindow   = 10 << 20
	safariRefund       = 500000 // of the window of a stream, that of the connection goes back by half
	safariMaxStreams   = 100
	safariMaxData      = 16374     // whatever the frame size of the server
	safariPiece        = 128 << 10 // A body is sent in pieces of this, each is eight DATA of 16374 and one of 80
)

func safariHold(window int32, conn bool) int32 {
	if conn {
		return window/2 - 1
	}
	return min(window/2, safariRefund) - 1
}

func (conf *http2Config) setSafariDefaults() {
	setDefault(&conf.MaxReadFrameSize, 1, math.MaxUint32, minMaxFrameSize)
	setDefault(&conf.MaxUploadBufferPerStream, 1, math.MaxInt32, safariStreamWindow)
	conf.defaultConnWindow(safariConnWindow)
}

// safariSettings returns the settings in the order of Safari. The two that it does not send are only there if they are set.
func safariSettings(conf *http2Config) []Setting {
	var s []Setting
	if conf.MaxDecoderHeaderTableSize != initialHeaderTableSize {
		s = append(s, Setting{ID: SettingHeaderTableSize, Val: conf.MaxDecoderHeaderTableSize})
	}
	s = append(s, Setting{ID: SettingEnablePush, Val: 0}, Setting{ID: SettingMaxConcurrentStreams, Val: safariMaxStreams},
		Setting{ID: SettingInitialWindowSize, Val: uint32(conf.MaxUploadBufferPerStream)})
	if conf.MaxReadFrameSize != minMaxFrameSize {
		s = append(s, Setting{ID: SettingMaxFrameSize, Val: conf.MaxReadFrameSize})
	}
	return append(s, Setting{ID: SettingNoRFC7540Priorities, Val: 1})
}

var safariBuffers = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// writeSafariData writes a piece at once: the DATA of Safari are a byte shorter than a TLS record, but its records are full
// and only the last one of a piece is small. Must hold cc.wmu.
func (cc *ClientConn) writeSafariData(streamID uint32, endStream bool, data []byte) error {
	b := safariBuffers.Get().(*bytes.Buffer)
	defer safariBuffers.Put(b)
	b.Reset()
	cc.fr.w = b
	defer func() { cc.fr.w = cc.bw }()
	for ; len(data) > safariMaxData; data = data[safariMaxData:] {
		if err := cc.fr.WriteData(streamID, false, data[:safariMaxData]); err != nil {
			return err
		}
	}
	if err := cc.fr.WriteData(streamID, endStream, data); err != nil {
		return err
	}
	_, err := cc.bw.Write(b.Bytes())
	return err
}
