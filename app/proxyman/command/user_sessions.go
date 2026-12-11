package command

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/usersession"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type userSessionServer struct {
	UnimplementedUserSessionServiceServer
	handler *handlerServer
}

func (s *userSessionServer) registry() (*usersession.UserSessions, error) {
	d := s.handler.s.GetFeature(routing.DispatcherType())
	if controller, ok := d.(routing.UserSessionController); ok && controller.UserSessions() != nil {
		return controller.UserSessions(), nil
	}
	return nil, status.Error(codes.Unimplemented, "dispatcher does not support user sessions")
}

func (s *userSessionServer) BlockUserSessions(ctx context.Context, req *BlockUserSessionsRequest) (*BlockUserSessionsResponse, error) {
	until := time.UnixMilli(req.GetUntilUnixMs())
	if req.GetEmail() == "" || !until.After(time.Now()) || time.Until(until) > 24*time.Hour {
		return nil, status.Error(codes.InvalidArgument, "email and future deadline within 24 hours required")
	}
	// Never report success when an existing account has an unsupported inbound.
	// VLESS and Hysteria2 are the initial protocol coverage of this prototype.
	for _, h := range s.handler.ihm.ListHandlers(ctx) {
		p, err := getInbound(h)
		if err != nil {
			continue
		}
		if users, ok := p.(proxy.UserManager); ok && users.GetUser(ctx, req.Email) != nil {
			if _, ok := p.(interface{ SupportsUserSessionControl() }); !ok {
				return nil, status.Error(codes.FailedPrecondition, "user has an unsupported inbound")
			}
		}
	}
	registry, err := s.registry()
	if err != nil {
		return nil, err
	}
	n, err := registry.Block(req.Email, until)
	if err != nil {
		// Admission may already be blocked. Do not silently undo it on a close error.
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &BlockUserSessionsResponse{RevokedSessions: uint32(n)}, nil
}

func (s *userSessionServer) UnblockUserSessions(_ context.Context, req *UnblockUserSessionsRequest) (*UnblockUserSessionsResponse, error) {
	if req.GetEmail() == "" {
		return nil, status.Error(codes.InvalidArgument, "email required")
	}
	registry, err := s.registry()
	if err != nil {
		return nil, err
	}
	registry.Unblock(req.Email)
	return &UnblockUserSessionsResponse{}, nil
}
