package log

import (
	"strconv"

	"github.com/xtls/xray-core/common/log"
)

type LogType int32

const (
	LogType_None    LogType = 0
	LogType_Console LogType = 1
	LogType_File    LogType = 2
	LogType_Event   LogType = 3
)

func (x LogType) String() string {
	switch x {
	case LogType_None:
		return "None"
	case LogType_Console:
		return "Console"
	case LogType_File:
		return "File"
	case LogType_Event:
		return "Event"
	default:
		return strconv.Itoa(int(x))
	}
}

type Config struct {
	Disabled      bool         `json:"disabled,omitempty"`
	ErrorLogType  LogType      `json:"errorLogType,omitempty"`
	ErrorLogLevel log.Severity `json:"errorLogLevel,omitempty"`
	ErrorLogPath  string       `json:"errorLogPath,omitempty"`
	AccessLogType LogType      `json:"accessLogType,omitempty"`
	AccessLogPath string       `json:"accessLogPath,omitempty"`
	EnableDnsLog  bool         `json:"enableDnsLog,omitempty"`
	MaskAddress   string       `json:"maskAddress,omitempty"`
}
