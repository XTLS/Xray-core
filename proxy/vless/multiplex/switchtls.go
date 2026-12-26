package multiplex

const (
	tlsAlert       = 0x15
	tlsHandshake   = 0x16
	tlsApplication = 0x17
	tlsServerHello = 0x02
	tlsVersion13   = 0x0304
	tlsExtVersions = 43
	tlsMaxRecord   = 1 << 14
	tlsMaxHello    = 1 << 16
)

// tlsSniff reports the first ServerHello that selects TLS 1.3.
type tlsSniff struct {
	rec  []byte
	hs   []byte
	done bool
}

func (t *tlsSniff) feed(data []byte) bool {
	if t.done {
		return false
	}
	t.rec = append(t.rec, data...)
	if len(t.rec) > tlsMaxHello {
		t.reset()
		return false
	}
	for !t.done {
		if len(t.rec) < 5 {
			return false
		}
		typ := t.rec[0]
		if typ < tlsAlert || typ > tlsApplication || t.rec[1] != 0x03 {
			t.reset()
			return false
		}
		n := int(t.rec[3])<<8 | int(t.rec[4])
		if n == 0 || n > tlsMaxRecord+2048 {
			t.reset()
			return false
		}
		if len(t.rec) < 5+n {
			return false
		}
		body := t.rec[5 : 5+n]
		t.rec = t.rec[5+n:]
		if typ != tlsHandshake {
			if typ == tlsApplication {
				t.reset()
				return false
			}
			continue
		}
		t.hs = append(t.hs, body...)
		if len(t.hs) > tlsMaxHello {
			t.reset()
			return false
		}
		for len(t.hs) >= 4 {
			m := int(t.hs[1])<<16 | int(t.hs[2])<<8 | int(t.hs[3])
			if m > tlsMaxHello {
				t.reset()
				return false
			}
			if len(t.hs) < 4+m {
				break
			}
			kind, msg := t.hs[0], t.hs[4:4+m]
			t.hs = t.hs[4+m:]
			if kind != tlsServerHello {
				continue
			}
			ok := serverHello13(msg)
			t.reset()
			t.done = true
			return ok
		}
	}
	return false
}

func (t *tlsSniff) reset() {
	t.done, t.rec, t.hs = true, nil, nil
}

func serverHello13(b []byte) bool {
	if len(b) < 35 {
		return false
	}
	if b[0] != 0x03 || b[1] != 0x03 {
		return false
	}
	n := int(b[34])
	b = b[35:]
	if len(b) < n+5 {
		return false
	}
	b = b[n+3:]
	n = int(b[0])<<8 | int(b[1])
	b = b[2:]
	if len(b) < n {
		return false
	}
	b = b[:n]
	for len(b) >= 4 {
		ext := int(b[0])<<8 | int(b[1])
		size := int(b[2])<<8 | int(b[3])
		if len(b) < 4+size {
			return false
		}
		if ext == tlsExtVersions && size >= 2 && b[4] == 0x03 && b[5] == 0x04 {
			return true
		}
		b = b[4+size:]
	}
	return false
}
