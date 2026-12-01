package observatory

import (
	"context"
)

type Observatory interface {
	GetObservation(ctx context.Context) (interface{}, error)
}

type BurstObservatory interface {
	Observatory
	Check(tag []string)
}
