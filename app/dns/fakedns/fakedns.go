package fakedns

type FakeDnsPool struct {
	IpPool  string `json:"ipPool,omitempty"`  // CIDR of IP pool used as fake DNS IP
	LruSize int64  `json:"lruSize,omitempty"` // Size of Pool for remembering relationship between domain name and IP address
}

type FakeDnsPoolMulti struct {
	Pools []*FakeDnsPool `json:"pools,omitempty"`
}
