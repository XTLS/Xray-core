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

// ProbeSelected runs a single batch for exact tags in the current selection.
// Keep the instance context for dialing, but stop when the caller goes away.
func ProbeSelected(ctx, instance context.Context, requested, selected []string, probe func(context.Context, []string)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := instance.Err(); err != nil {
		return err
	}
	wanted := make(map[string]bool, len(requested))
	for _, tag := range requested {
		wanted[tag] = true
	}
	var tags []string
	for _, tag := range selected {
		if wanted[tag] {
			tags = append(tags, tag)
			delete(wanted, tag)
		}
	}
	if len(tags) == 0 {
		return nil
	}
	probeCtx, cancel := context.WithCancel(instance)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()
	probe(probeCtx, tags)
	if err := ctx.Err(); err != nil {
		return err
	}
	return probeCtx.Err()
}
