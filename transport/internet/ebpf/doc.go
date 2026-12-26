// Package ebpf manages transparent proxying on Linux 6.6+ with TCX.
//
// The watcher updates attachments and shared policy routes on netlink events
// and periodically repairs missed changes.
package ebpf
