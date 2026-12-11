package observatory

import (
	"context"

	"google.golang.org/protobuf/proto"
)

type Observatory interface {
	GetObservation(ctx context.Context) (proto.Message, error)
}

type BurstObservatory interface {
	Observatory
	Check(tag []string)
}
