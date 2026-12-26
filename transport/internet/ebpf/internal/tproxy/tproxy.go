package tproxy

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux -type decision bpf tproxy.c
//go:generate go run mvdan.cc/gofumpt@v0.12.0 -w bpf_bpfel.go bpf_bpfeb.go

const (
	// Table holds the local default routes for marked packets.
	Table int = 0x1000
	// RulePriority runs ahead of main (32766) and most tools' rules.
	RulePriority int = 100
	// Mark must differ from sockopt.mark, which accepted sockets inherit.
	Mark uint32 = 0x1000
)
