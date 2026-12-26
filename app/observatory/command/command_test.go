package command

import (
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestProbeOutboundsValidation(t *testing.T) {
	s := &service{}
	for _, tags := range [][]string{nil, {""}, {"proxy-c", ""}} {
		_, err := s.ProbeOutbounds(t.Context(), &ProbeOutboundsRequest{Tags: tags})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("tags %q: want InvalidArgument, got %v", tags, err)
		}
	}
	_, err := s.ProbeOutbounds(t.Context(), &ProbeOutboundsRequest{Tags: []string{"proxy-c"}})
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("unsupported observer: want Unimplemented, got %v", err)
	}
}
