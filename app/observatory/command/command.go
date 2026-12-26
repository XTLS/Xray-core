package command

import (
	"context"
	"slices"

	"github.com/xtls/xray-core/app/commander"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type service struct {
	UnimplementedObservatoryServiceServer

	observatory observatory.Observatory
}

func (s *service) GetOutboundStatus(ctx context.Context, request *GetOutboundStatusRequest) (*GetOutboundStatusResponse, error) {
	resp, err := s.observatory.GetObservation(ctx)
	if err != nil {
		return nil, err
	}
	retdata := resp.(*observatory.ObservationResult)
	return &GetOutboundStatusResponse{
		Status: retdata,
	}, nil
}

func (s *service) ProbeOutbounds(ctx context.Context, request *ProbeOutboundsRequest) (*ProbeOutboundsResponse, error) {
	tags := request.GetTags()
	if len(tags) == 0 || slices.Contains(tags, "") {
		return nil, status.Error(codes.InvalidArgument, "specify one or more non-empty outbound tags")
	}
	prober, ok := s.observatory.(interface {
		ProbeOutbounds(context.Context, []string) error
	})
	if !ok {
		return nil, status.Error(codes.Unimplemented, "observatory does not support on-demand probes")
	}
	if err := prober.ProbeOutbounds(ctx, tags); err != nil {
		return nil, err
	}
	return &ProbeOutboundsResponse{}, nil
}

func (s *service) Register(server *grpc.Server) {
	RegisterObservatoryServiceServer(server, s)
}

func NewService(ctx context.Context, _ *Config) (commander.Service, error) {
	observer := runtime.MustFromContext(ctx).Observatory
	if observer == nil {
		return nil, errors.New("observatory service requires an observatory")
	}
	return &service{observatory: observer}, nil
}
