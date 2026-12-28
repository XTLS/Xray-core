package noise

import (
	"crypto/rand"
	"encoding/base64"

	"github.com/pion/stun/v3"
	"github.com/xtls/xray-core/common"
)

const attrGoogNetworkInfo = 0xC057

func buildSTUN() []byte {
	random := make([]byte, 34)
	common.Must2(rand.Read(random))
	ufrag := base64.StdEncoding.EncodeToString(random[:6])
	return stun.MustBuild(
		stun.BindingRequest,
		stun.TransactionID,
		stun.NewUsername(ufrag[:4]+":"+ufrag[4:]),
		stun.RawAttribute{Type: attrGoogNetworkInfo, Value: []byte{0, 1, 0, 10}},
		stun.RawAttribute{Type: stun.AttrICEControlling, Value: random[6:14]},
		stun.RawAttribute{Type: stun.AttrPriority, Value: []byte{0x6e, 0x7f, 0x1e, 0xff}},
		stun.RawAttribute{Type: stun.AttrMessageIntegrity, Value: random[14:]},
		stun.Fingerprint,
	).Raw
}
