package geodata

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/common/net"
	"google.golang.org/protobuf/proto"
)

func TestReloadAllRollsBackOnGeoSiteFailure(t *testing.T) {
	oldIPReg, oldDomainReg := IPReg, DomainReg
	IPReg, DomainReg = newIPRegistry(), newDomainRegistry()
	t.Cleanup(func() { IPReg, DomainReg = oldIPReg, oldDomainReg })

	dir := t.TempDir()
	t.Setenv("xray.location.asset", dir)
	const ipFile, siteFile = "reload-geoip.dat", "reload-geosite.dat"
	writeAsset := func(name string, data proto.Message) {
		t.Helper()
		raw, err := proto.Marshal(data)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), raw, 0o600))
	}
	writeIP := func(ip net.IP) {
		t.Helper()
		writeAsset(ipFile, &GeoIPList{Entry: []*GeoIP{{
			Code: "TEST",
			Cidr: []*CIDR{{Ip: ip.To4(), Prefix: 32}},
		}}})
	}
	writeSite := func(domain string) {
		t.Helper()
		writeAsset(siteFile, &GeoSiteList{Entry: []*GeoSite{{
			Code:   "TEST",
			Domain: []*Domain{{Type: Domain_Full, Value: domain}},
		}}})
	}

	oldIP, newIP := net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.1")
	const oldDomain, newDomain = "old.example", "new.example"
	writeIP(oldIP)
	writeSite(oldDomain)
	ipRules, err := ParseIPRules([]string{"ext:" + ipFile + ":TEST"})
	require.NoError(t, err)
	domainRules, err := ParseDomainRules([]string{"ext:" + siteFile + ":TEST"}, Domain_Full)
	require.NoError(t, err)
	ipMatcher, err := IPReg.BuildIPMatcher(ipRules)
	require.NoError(t, err)
	domainMatcher, err := DomainReg.BuildDomainMatcher(domainRules)
	require.NoError(t, err)
	require.True(t, ipMatcher.Match(oldIP))
	require.True(t, domainMatcher.MatchAny(oldDomain))

	writeIP(newIP)
	require.NoError(t, os.Remove(filepath.Join(dir, siteFile)))
	require.ErrorContains(t, ReloadAll(), siteFile)
	require.True(t, ipMatcher.Match(oldIP))
	require.False(t, ipMatcher.Match(newIP))
	require.True(t, domainMatcher.MatchAny(oldDomain))
	// New matchers also use the last successful GeoIP factory after a failed reload.
	anotherIPMatcher, err := IPReg.BuildIPMatcher(ipRules)
	require.NoError(t, err)
	require.True(t, anotherIPMatcher.Match(oldIP))
	require.False(t, anotherIPMatcher.Match(newIP))

	writeSite(newDomain)
	require.NoError(t, ReloadAll())
	require.False(t, ipMatcher.Match(oldIP))
	require.True(t, ipMatcher.Match(newIP))
	require.False(t, domainMatcher.MatchAny(oldDomain))
	require.True(t, domainMatcher.MatchAny(newDomain))
}
