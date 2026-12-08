package observatory

import (
	"context"

	"github.com/xtls/xray-core/app"
	"google.golang.org/protobuf/proto"
)

type Observatory interface {
	app.Feature

	GetObservation(ctx context.Context) (proto.Message, error)
}

type BurstObservatory interface {
	Observatory
	Check(tag []string)
}

func ObservatoryType() interface{} {
	return (*Observatory)(nil)
}
