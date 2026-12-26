// Package tproxy attaches a transparent proxy to TCX ingress.
//
// Run only one eBPF-enabled Xray per network namespace. Routing references
// are process-local. The last attachment removes even rules and routes
// reused from a previous process. Detaching can disrupt active connections.
//
// Each packet records one decision. TO_XRAY means socket assignment succeeded.
// SKIP and FAIL leave the packet unproxied for the next TCX program.
//
// Forwarding lookups include ports but skip neighbor resolution, so a missing
// destination MAC does not prevent interception. TCP packets stay with their
// existing socket to avoid rejecting duplicate SYNs during the handshake.
// Only an initial SYN can fall back to the listener.
package tproxy
