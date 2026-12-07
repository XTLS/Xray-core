package http

import (
	"strings"

	"github.com/xtls/xray-core/common/dice"
)

func pickString(arr []string) string {
	n := len(arr)
	switch n {
	case 0:
		return ""
	case 1:
		return arr[0]
	default:
		return arr[dice.Roll(n)]
	}
}

func (v *RequestConfig) PickURI() string {
	return pickString(v.Uri)
}

func (v *RequestConfig) PickHeaders() []string {
	n := len(v.Header)
	if n == 0 {
		return nil
	}
	headers := make([]string, n)
	for idx, headerConfig := range v.Header {
		headerName := headerConfig.Name
		headerValue := pickString(headerConfig.Value)
		headers[idx] = headerName + ": " + headerValue
	}
	return headers
}

func (v *RequestConfig) GetVersionValue() string {
	if v == nil || v.Version == nil {
		return "1.1"
	}
	return v.Version.Value
}

func (v *RequestConfig) GetMethodValue() string {
	if v == nil || v.Method == nil {
		return "GET"
	}
	return v.Method.Value
}

func (v *RequestConfig) GetFullVersion() string {
	return "HTTP/" + v.GetVersionValue()
}

func (v *ResponseConfig) HasHeader(header string) bool {
	cHeader := strings.ToLower(header)
	for _, tHeader := range v.Header {
		if strings.EqualFold(tHeader.Name, cHeader) {
			return true
		}
	}
	return false
}

func (v *ResponseConfig) PickHeaders() []string {
	n := len(v.Header)
	if n == 0 {
		return nil
	}
	headers := make([]string, n)
	for idx, headerConfig := range v.Header {
		headerName := headerConfig.Name
		headerValue := pickString(headerConfig.Value)
		headers[idx] = headerName + ": " + headerValue
	}
	return headers
}

func (v *ResponseConfig) GetVersionValue() string {
	if v == nil || v.Version == nil {
		return "1.1"
	}
	return v.Version.Value
}

func (v *ResponseConfig) GetFullVersion() string {
	return "HTTP/" + v.GetVersionValue()
}

func (v *ResponseConfig) GetStatusValue() *Status {
	if v == nil || v.Status == nil {
		return &Status{
			Code:   "200",
			Reason: "OK",
		}
	}
	return v.Status
}

type Header struct {
	// "Accept", "Cookie", etc
	Name string `json:"name,omitempty"`
	// Each entry must be valid in one piece. Random entry will be chosen if
	// multiple entries present.
	Value []string `json:"value,omitempty"`
}

// HTTP version. Default value "1.1".
type Version struct {
	Value string `json:"value,omitempty"`
}

// HTTP method. Default value "GET".
type Method struct {
	Value string `json:"value,omitempty"`
}

type RequestConfig struct {
	// Full HTTP version like "1.1".
	Version *Version `json:"version,omitempty"`
	// GET, POST, CONNECT etc
	Method *Method `json:"method,omitempty"`
	// URI like "/login.php"
	Uri    []string  `json:"uri,omitempty"`
	Header []*Header `json:"header,omitempty"`
}

type Status struct {
	// Status code. Default "200".
	Code string `json:"code,omitempty"`
	// Statue reason. Default "OK".
	Reason string `json:"reason,omitempty"`
}

type ResponseConfig struct {
	Version *Version  `json:"version,omitempty"`
	Status  *Status   `json:"status,omitempty"`
	Header  []*Header `json:"header,omitempty"`
}

type Config struct {
	// Settings for authenticating requests. If not set, client side will not send
	// authentication header, and server side will bypass authentication.
	Request *RequestConfig `json:"request,omitempty"`
	// Settings for authenticating responses. If not set, client side will bypass
	// authentication, and server side will not send authentication header.
	Response *ResponseConfig `json:"response,omitempty"`
}
