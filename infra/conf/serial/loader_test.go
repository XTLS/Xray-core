package serial_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"
)

func TestLoaderError(t *testing.T) {
	testCases := []struct {
		Input  string
		Output string
	}{
		{
			Input: `{
				"log": {
					// abcd
					0,
					"logLevel": "info"
				}
		}`,
			Output: "line 4 char 6",
		},
		{
			Input: `{
				"log": {
					// abcd
					"logLevel": "info",
				}
		}`,
			Output: "line 5 char 5",
		},
		{
			Input: `{
				"port": 1,
				"inbounds": [{
					"protocol": "test"
				}]
		}`,
			Output: "parse json config",
		},
		{
			Input: `{
				"inbounds": [{
					"port": 1,
					"listen": 0,
					"protocol": "test"
				}]
		}`,
			Output: "line 1 char 1",
		},
	}
	for _, testCase := range testCases {
		reader := bytes.NewReader([]byte(testCase.Input))
		_, err := serial.LoadJSONConfig(reader)
		errString := err.Error()
		if !strings.Contains(errString, testCase.Output) {
			t.Error("unexpected output from json: ", testCase.Input, ". expected ", testCase.Output, ", but actually ", errString)
		}
	}
}

func TestYAMLMergeKeyOrder(t *testing.T) {
	const base = "\n- &base {protocol: freedom, tag: base}\n"
	testCases := []struct {
		Input  string
		Output string
	}{
		{
			Input:  "- <<: *base\n  protocol: blackhole",
			Output: "blackhole base",
		},
		{
			Input:  "- protocol: blackhole\n  <<: *base",
			Output: "blackhole base",
		},
		{
			Input:  "- protocol: blackhole\n  <<: [{tag: list}, *base]",
			Output: "blackhole list",
		},
		{
			Input:  "- streamSettings: &later {protocol: freedom, tag: later}\n  protocol: blackhole\n  <<: *later",
			Output: "blackhole later",
		},
		{
			Input:  "- {protocol: blackhole, settings: {a: 010, b: }, <<: *base}",
			Output: `blackhole base {"a":8,"b":null}`,
		},
	}
	for _, testCase := range testCases {
		config, err := serial.DecodeYAMLConfig(strings.NewReader("outbounds:" + base + testCase.Input))
		if err != nil {
			t.Error("unexpected error from yaml: ", testCase.Input, ": ", err)
			continue
		}
		outbound := config.OutboundConfigs[len(config.OutboundConfigs)-1]
		output := outbound.Protocol + " " + outbound.Tag
		if outbound.Settings != nil {
			output += " " + string(*outbound.Settings)
		}
		if output != testCase.Output {
			t.Error("unexpected output from yaml: ", testCase.Input, ". expected ", testCase.Output, ", but actually ", output)
		}
	}
}
