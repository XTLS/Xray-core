package dispatcher

import (
	"context"
	"strings"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func sniffFakeDNS(ctx context.Context, engine dns.FakeDNSEngine, target net.Destination) (SniffResult, error) {
	if target.Network == net.Network_TCP || target.Network == net.Network_UDP {
		if domain := engine.GetDomainFromFakeDNS(target.Address); domain != "" {
			errors.LogInfo(ctx, "fake dns got domain: ", domain, " for ip: ", target.Address)
			return &fakeDNSSniffResult{domainName: domain}, nil
		}
	}
	return nil, common.ErrNoClue
}

func newFakeDNSSniffer(engine dns.FakeDNSEngine) protocolSnifferWithMetadata {
	return protocolSnifferWithMetadata{protocolSniffer: func(ctx context.Context, _ []byte) (SniffResult, error) {
		outbounds := session.OutboundsFromContext(ctx)
		return sniffFakeDNS(ctx, engine, outbounds[len(outbounds)-1].Target)
	}, metadataSniffer: true}
}

type fakeDNSSniffResult struct {
	domainName string
}

func (fakeDNSSniffResult) Protocol() string {
	return "fakedns"
}

func (f fakeDNSSniffResult) Domain() string {
	return f.domainName
}

type DNSThenOthersSniffResult struct {
	domainName           string
	protocolOriginalName string
}

func (f DNSThenOthersSniffResult) IsProtoSubsetOf(protocolName string) bool {
	return strings.HasPrefix(protocolName, f.protocolOriginalName)
}

func (DNSThenOthersSniffResult) Protocol() string {
	return "fakedns+others"
}

func (f DNSThenOthersSniffResult) Domain() string {
	return f.domainName
}

func newFakeDNSThenOthers(engine dns.FakeDNSEngine, others []protocolSnifferWithMetadata) protocolSnifferWithMetadata {
	pool, _ := engine.(dns.FakeDNSEngineRev0)
	return protocolSnifferWithMetadata{protocolSniffer: func(ctx context.Context, payload []byte) (SniffResult, error) {
		outbounds := session.OutboundsFromContext(ctx)
		target := outbounds[len(outbounds)-1].Target
		if result, err := sniffFakeDNS(ctx, engine, target); err == nil {
			return result, nil
		}
		if pool == nil || !pool.IsIPInIPPool(target.Address) {
			return nil, common.ErrNoClue
		}
		for _, other := range others {
			if other.metadataSniffer || payload != nil {
				if result, err := other.protocolSniffer(ctx, payload); err == nil {
					return DNSThenOthersSniffResult{domainName: result.Domain(), protocolOriginalName: result.Protocol()}, nil
				}
			}
		}
		return nil, common.ErrNoClue
	}}
}
