package udpdiag

import (
	"context"
	"testing"
)

type tick struct{}

func (tick) Update() {}
func TestHandoffSequence(t *testing.T) {
	tr := new(Trace)
	var got []Event
	tr.Observe(func(e Event) { got = append(got, e) })
	tr.Direction(tick{}, false).Update()
	tr.Note("detach", "mux_end")
	tr.Attempt("mux_end")
	tr.Accepted("ok")
	attached := false
	tr.Attach(WithAttach(context.Background(), func(x *Trace) { attached = x == tr }))
	d := tr.Direction(tick{}, true)
	d.Update()
	d.Update()
	tr.Attempt("active")
	tr.Accepted("closed_pipe")
	d.Update()
	if !attached || len(got) != 7 || got[0].LastUp == 0 || got[4].Kind != "first_down" || got[4].Attempt != 1 || got[4].LastDown == 0 || got[6].Attempt != 2 {
		t.Fatal(got)
	}
}

func TestParentEndSnapshot(t *testing.T) {
	tr := new(Trace)
	var e Event
	tr.Observe(func(v Event) { e = v })
	tr.ParentEnd("eof_close_wait", &TCPInfo{RTT: 51})
	if e.Kind != "parent_end" || e.TCP.RTT != 51 {
		t.Fatal(e)
	}
}
