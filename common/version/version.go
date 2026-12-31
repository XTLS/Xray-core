package version

import "fmt"

const (
	Major byte = 26
	Minor byte = 12
	Patch byte = 22
)

func String() string {
	return fmt.Sprintf("%d.%d.%d", Major, Minor, Patch)
}
