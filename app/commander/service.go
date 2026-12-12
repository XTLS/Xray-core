package commander

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

// Service is a Commander service.
type Service interface {
	// Register registers the service itself to a gRPC server.
	Register(*grpc.Server)
}

type reflectionService struct{}

func (r reflectionService) Register(s *grpc.Server) {
	reflection.Register(s)
}

func NewReflectionService(_ context.Context, _ *ReflectionConfig, _ Dependencies) (Service, error) {
	return reflectionService{}, nil
}
