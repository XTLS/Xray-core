package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/testing/protocmp"
)

func loadJSON(creator func() Buildable) func(string) (interface{}, error) {
	return func(s string) (interface{}, error) {
		instance := creator()
		if err := json.Unmarshal([]byte(s), instance); err != nil {
			return nil, err
		}
		return instance.Build()
	}
}

type TestCase struct {
	Input  string
	Parser func(string) (interface{}, error)
	Output interface{}
}

func runMultiTestCase(t *testing.T, testCases []TestCase) {
	for _, testCase := range testCases {
		actual, err := testCase.Parser(testCase.Input)
		common.Must(err)
		if !cmp.Equal(actual, testCase.Output, cmpopts.EquateEmpty(), protocmp.Transform()) {
			t.Fatalf("Failed in test case:\n%s\nActual:\n%v\nExpected:\n%v", testCase.Input, actual, testCase.Output)
		}
	}
}
