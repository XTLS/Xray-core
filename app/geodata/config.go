package geodata

type Asset struct {
	Url  string `json:"url,omitempty"`
	File string `json:"file,omitempty"`
}

func (x *Asset) GetFile() string {
	if x != nil {
		return x.File
	}
	return ""
}

type Config struct {
	Cron     string   `json:"cron,omitempty"`
	Outbound string   `json:"outbound,omitempty"`
	Assets   []*Asset `json:"assets,omitempty"`
}
