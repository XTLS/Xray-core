package session

import (
	"context"
	"testing"

	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/outbound"
)

type errorFeedback struct {
	err error
}

func (f *errorFeedback) SubmitError(err error) {
	f.err = err
}

func TestWithSession(t *testing.T) {
	parent := t.Context()
	s := &Session{Inbound: &Inbound{Tag: "in"}}
	ctx := WithSession(parent, s)
	if got := FromContext(ctx); got != s {
		t.Fatalf("FromContext() = %p, want %p", got, s)
	}
	if FromContext(parent) != nil {
		t.Fatal("parent context gained a session")
	}
}

func TestUpdateWithoutSession(t *testing.T) {
	parent := t.Context()
	ctx := Update(parent, func(s *Session) { s.Options.TimeoutOnly = true })
	if s := FromContext(ctx); s == nil || !s.Options.TimeoutOnly {
		t.Fatalf("updated session = %+v, want TimeoutOnly enabled", s)
	}
	if FromContext(parent) != nil {
		t.Fatal("parent context gained a session")
	}
}

func TestBuildContextAlongsideSession(t *testing.T) {
	handler := &struct{ outbound.Handler }{}
	streamSettings := new(int)
	sockopt := &Sockopt{Mark: 42}
	ctx := c.ContextWithID(t.Context(), 123)
	ctx = ContextWithFullHandler(ctx, handler)
	ctx = ContextWithStreamSettings(ctx, streamSettings)
	ctx = ContextWithSockopt(ctx, sockopt)
	ctx = WithSession(ctx, &Session{})
	ctx = Update(ctx, func(s *Session) { s.Options.TimeoutOnly = true })
	if FullHandlerFromContext(ctx) != handler || StreamSettingsFromContext(ctx) != streamSettings || SockoptFromContext(ctx) != sockopt {
		t.Fatal("runtime session update changed the build-time settings")
	}
	if got := c.IDFromContext(ctx); got != 123 {
		t.Errorf("IDFromContext() = %v, want 123", got)
	}
}

func TestCurrentOutbound(t *testing.T) {
	first, last := &Outbound{Tag: "first"}, &Outbound{Tag: "last"}
	for _, tt := range []struct {
		name string
		s    *Session
		want *Outbound
	}{
		{"nil", nil, nil},
		{"empty", &Session{}, nil},
		{"single", &Session{Outbounds: []*Outbound{first}}, first},
		{"multiple", &Session{Outbounds: []*Outbound{first, last}}, last},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.s.CurrentOutbound(); got != tt.want {
				t.Errorf("CurrentOutbound() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSessionContextCopyOnWrite(t *testing.T) {
	parentInbound, childInbound := &Inbound{Tag: "parent"}, &Inbound{Tag: "child"}
	parentOutbound, childOutbound := &Outbound{Tag: "parent"}, &Outbound{Tag: "child"}
	parentContent, childContent := &Content{Protocol: "parent"}, &Content{Protocol: "child"}
	parentFeedback, childFeedback := &errorFeedback{}, &errorFeedback{}
	parent := &Session{
		Inbound:   parentInbound,
		Outbounds: []*Outbound{parentOutbound},
		Content:   parentContent,
		Options: RequestOptions{
			IsReverseMux:   true,
			TimeoutOnly:    true,
			AllowedNetwork: net.Network_TCP,
			MitmAlpn11:     true,
			MitmServerName: "parent.example",
			ForcedOutbound: "parent",
			ErrorFeedback:  parentFeedback,
		},
	}
	wantParentOptions := parent.Options
	parentCtx := WithSession(t.Context(), parent)

	wantChildOptions := RequestOptions{
		AllowedNetwork: net.Network_UDP,
		MitmServerName: "child.example",
		ForcedOutbound: "child",
		ErrorFeedback:  childFeedback,
	}

	ctx := Update(parentCtx, func(s *Session) {
		if s.Inbound != parentInbound || s.CurrentOutbound() != parentOutbound || s.Content != parentContent || s.Options != wantParentOptions {
			t.Fatal("update did not start with a shallow copy of the parent")
		}
		s.Inbound = childInbound
		s.Outbounds = []*Outbound{childOutbound}
		s.Content = childContent
		s.Options = wantChildOptions
	})
	child := FromContext(ctx)
	if child == parent || child.Inbound != childInbound || child.CurrentOutbound() != childOutbound || child.Content != childContent {
		t.Fatal("child context did not receive its own session metadata")
	}
	if child.Options != wantChildOptions {
		t.Errorf("child options = %+v, want %+v", child.Options, wantChildOptions)
	}
	if FromContext(parentCtx) != parent || parent.Inbound != parentInbound || parent.CurrentOutbound() != parentOutbound || parent.Content != parentContent {
		t.Fatal("child overrides changed parent session metadata")
	}
	if parent.Options != wantParentOptions {
		t.Errorf("parent options = %+v, want %+v", parent.Options, wantParentOptions)
	}
}

func TestForcedOutboundTagKeepsContentAttributes(t *testing.T) {
	content := &Content{Attributes: map[string]string{"forcedOutboundTag": "attribute"}}
	ctx := WithSession(t.Context(), &Session{Content: content})
	child := Update(ctx, func(s *Session) { s.Options.ForcedOutbound = "outbound" })
	if got := FromContext(child).Options.ForcedOutbound; got != "outbound" {
		t.Errorf("child forced outbound tag = %q, want outbound", got)
	}
	if got := FromContext(ctx).Options.ForcedOutbound; got != "" {
		t.Errorf("parent forced outbound tag = %q, want empty", got)
	}
	if FromContext(child).Content != content || len(content.Attributes) != 1 || content.Attribute("forcedOutboundTag") != "attribute" {
		t.Errorf("setting a forced outbound tag changed content: %+v", content)
	}
	if got := FromContext(Update(t.Context(), func(s *Session) { s.Options.ForcedOutbound = "outbound" })).Content; got != nil {
		t.Errorf("setting a forced outbound tag created content: %+v", got)
	}
}

func TestForkForMuxConcurrent(t *testing.T) {
	parent := &Session{
		Inbound:   &Inbound{Tag: "in"},
		Outbounds: []*Outbound{{Tag: "parent"}},
		Content:   &Content{Protocol: "tls", SkipDNSResolve: true},
		Options:   RequestOptions{TimeoutOnly: true, ForcedOutbound: "parent"},
	}
	wantOptions := parent.Options
	ctx := WithSession(t.Context(), parent)
	t.Run("forks", func(t *testing.T) {
		for range 16 {
			t.Run("stream", func(t *testing.T) {
				t.Parallel()
				forks := []*Session{
					FromContext(ForkForMux(ctx)),
					parent.ForkForMux(),
				}
				for _, child := range forks {
					if child.Inbound != parent.Inbound || child.Options != wantOptions {
						t.Fatal("mux stream did not inherit inbound metadata and options")
					}
					if len(child.Outbounds) != 1 || child.CurrentOutbound() == nil || *child.CurrentOutbound() != (Outbound{}) {
						t.Fatalf("mux stream outbounds = %v, want one empty hop", child.Outbounds)
					}
					if child.Content == parent.Content || child.Content.Protocol != "tls" || !child.Content.SkipDNSResolve || child.Content.Attributes != nil {
						t.Fatalf("mux stream content = %+v, want a shallow copy of the parent", child.Content)
					}
					child.CurrentOutbound().Tag = t.Name()
					child.Outbounds[0] = &Outbound{Tag: t.Name()}
					child.Content.Protocol = t.Name()
					child.Content.SetAttribute("stream", t.Name())
					child.Options.TimeoutOnly = false
				}
			})
		}
	})
	if parent.CurrentOutbound().Tag != "parent" || parent.Content.Protocol != "tls" || parent.Content.Attributes != nil || parent.Options != wantOptions {
		t.Fatal("mux stream updates changed the parent session")
	}
}

func TestForkForMuxWithoutContent(t *testing.T) {
	for _, ctx := range []context.Context{t.Context(), WithSession(t.Context(), &Session{})} {
		child := FromContext(ForkForMux(ctx))
		if child == nil || len(child.Outbounds) != 1 || child.CurrentOutbound() == nil || child.Content == nil {
			t.Fatalf("mux stream session = %+v, want one outbound hop and new content", child)
		}
	}
}

func TestForkForMuxRejectsContentAttributes(t *testing.T) {
	defer func() {
		if got := recover(); got != "content.Attributes != nil" {
			t.Errorf("ForkForMux() panic = %v, want content.Attributes != nil", got)
		}
	}()
	s := &Session{Content: &Content{Attributes: map[string]string{}}}
	ForkForMux(WithSession(t.Context(), s))
}
