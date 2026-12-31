package http2

import (
	"math"

	"golang.org/x/net/http2/hpack"
)

// What Firefox 162 sends, see netwerk/protocol/http/Http2Session.cpp and Http2StreamBase.cpp.
const (
	firefoxHeaderTableSize = 64 << 10
	firefoxInitialWindow   = 128 << 10
	firefoxWindow          = 12 << 20 // of the connection and, with a WINDOW_UPDATE after its HEADERS, of a stream
	firefoxFirstStream     = 3
	firefoxMaxData         = 16000 // whatever the frame size of the server
)

// firefoxPath encodes :path as Firefox does: a literal that is not indexed (RFC 7541, 6.2.2), the encoder of x/net always indexes it.
func firefoxPath(path string) []byte {
	const nameIndex, huffman = 5, 0x80
	b := []byte{nameIndex}
	n := hpack.HuffmanEncodeLength(path)
	if n < 127 {
		b = append(b, huffman|byte(n))
	} else {
		b = append(b, huffman|127)
		for n -= 127; n >= 128; n >>= 7 {
			b = append(b, byte(n)|128)
		}
		b = append(b, byte(n))
	}
	return hpack.AppendHuffmanString(b, path)
}

// firefoxSensitive reports whether Firefox sends a header as never indexed.
func firefoxSensitive(name, value string) bool {
	return name == "authorization" || name == "cookie" && len(value) < 20
}

func (t *Transport) firstStreamID() uint32 {
	if t.Browser == Firefox {
		return firefoxFirstStream
	}
	return 1
}

// firefoxHold makes a window go back once a third of it is used, 4 MiB by default.
func firefoxHold(window int32) int32 {
	return max(window/3-1, 0)
}

// firefoxPriority is what Firefox puts on the HEADERS: 42 for a navigation, that is "u=0" in the priority header, and 22 for a fetch().
func firefoxPriority(header string) PriorityParam {
	if urgency(header, 4) == 0 {
		return PriorityParam{Weight: 42 - 1}
	}
	return PriorityParam{Weight: 22 - 1}
}

func (conf *http2Config) setFirefoxDefaults() {
	setDefault(&conf.MaxDecoderHeaderTableSize, 1, math.MaxUint32, firefoxHeaderTableSize)
	setDefault(&conf.MaxReadFrameSize, 1, math.MaxUint32, minMaxFrameSize)
	setDefault(&conf.MaxUploadBufferPerStream, 1, math.MaxInt32, firefoxWindow)
	conf.defaultConnWindow(firefoxWindow)
}

// firefoxSettings returns the settings in the order of Firefox. MAX_HEADER_LIST_SIZE is only there if it is set.
func firefoxSettings(conf *http2Config, maxHeaderListSize uint32) []Setting {
	s := []Setting{
		{ID: SettingHeaderTableSize, Val: conf.MaxDecoderHeaderTableSize},
		{ID: SettingEnablePush, Val: 0},
		{ID: SettingInitialWindowSize, Val: uint32(min(conf.MaxUploadBufferPerStream, firefoxInitialWindow))},
		{ID: SettingMaxFrameSize, Val: conf.MaxReadFrameSize},
	}
	if maxHeaderListSize != 0 {
		s = append(s, Setting{ID: SettingMaxHeaderListSize, Val: maxHeaderListSize})
	}
	return s
}
