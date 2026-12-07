package extension

import (
	"context"

	"github.com/xtls/xray-core/features"
)

type Observatory interface {
	features.Feature

	GetObservation(ctx context.Context) (interface{}, error)
}

type BurstObservatory interface {
	Observatory
	Check(tag []string)
}

func ObservatoryType() interface{} {
	return (*Observatory)(nil)
}
