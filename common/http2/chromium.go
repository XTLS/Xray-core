package http2

// What Chromium 159 sends on a new connection, see net/http/http_network_session.cc and net/spdy/spdy_session.cc.
const (
	chromiumHeaderTableSize   = 64 << 10
	chromiumStreamWindow      = 6 << 20
	chromiumConnWindow        = 15 << 20
	chromiumMaxHeaderListSize = 256 << 10
)

// chromiumPriority is what Chromium puts on the HEADERS of a fetch(), "u=1" in the priority header.
var chromiumPriority = PriorityParam{Exclusive: true, Weight: 220 - 1}

func (conf *http2Config) setChromiumDefaults() {
	setDefault(&conf.MaxDecoderHeaderTableSize, 1, conf.MaxDecoderHeaderTableSize, chromiumHeaderTableSize)
	setDefault(&conf.MaxReadFrameSize, 1, conf.MaxReadFrameSize, minMaxFrameSize)
	setDefault(&conf.MaxUploadBufferPerStream, 1, conf.MaxUploadBufferPerStream, chromiumStreamWindow)
	setDefault(&conf.MaxUploadBufferPerConnection, 1, conf.MaxUploadBufferPerConnection, chromiumConnWindow-initialWindowSize)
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
