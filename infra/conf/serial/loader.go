package serial

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/pelletier/go-toml"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/infra/conf"
	json_reader "github.com/xtls/xray-core/infra/conf/json"
	yamlv3 "go.yaml.in/yaml/v3"
)

// DecodeJSONConfig accepts JSON with Java/Python-style comments via json_reader.Reader.
func DecodeJSONConfig(reader io.Reader) (*conf.Config, error) {
	return DecodeJSONConfigStrict(&json_reader.Reader{Reader: reader})
}

// DecodeJSONConfigStrict reads standard RFC 8259 JSON without comment-stripping.
func DecodeJSONConfigStrict(reader io.Reader) (*conf.Config, error) {
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, errors.New("failed to read config file").Base(err)
	}
	return decodeJSON(data)
}

func decodeJSON(data []byte) (*conf.Config, error) {
	config := &conf.Config{}
	err := json.Unmarshal(data, config)
	if err == nil {
		return config, nil
	}

	var offset int64
	switch cause := errors.Cause(err).(type) {
	case *json.SyntaxError:
		offset = cause.Offset
	case *json.UnmarshalTypeError:
		offset = cause.Offset
	}
	if offset <= 0 || offset > int64(len(data)) {
		return nil, errors.New("failed to read config file").Base(err)
	}

	line, char := 1, 0
	for _, b := range data[:offset] {
		if b == '\n' {
			line++
			char = 0
		} else {
			char++
		}
	}
	return nil, errors.New("failed to read config file at line ", line, " char ", char).Base(err)
}

func LoadJSONConfig(reader io.Reader) (*configpb.Config, error) {
	jsonConfig, err := DecodeJSONConfig(reader)
	if err != nil {
		return nil, err
	}

	pbConfig, err := jsonConfig.Build()
	if err != nil {
		return nil, errors.New("failed to parse json config").Base(err)
	}

	return pbConfig, nil
}

// DecodeTOMLConfig reads from reader and decode the config into *conf.Config
// using github.com/pelletier/go-toml and map to convert toml to json.
func DecodeTOMLConfig(reader io.Reader) (*conf.Config, error) {
	tomlFile, err := io.ReadAll(reader)
	if err != nil {
		return nil, errors.New("failed to read config file").Base(err)
	}

	configMap := make(map[string]interface{})
	if err := toml.Unmarshal(tomlFile, &configMap); err != nil {
		return nil, errors.New("failed to convert toml to map").Base(err)
	}

	jsonFile, err := json.Marshal(&configMap)
	if err != nil {
		return nil, errors.New("failed to convert map to json").Base(err)
	}

	return decodeJSON(jsonFile)
}

func LoadTOMLConfig(reader io.Reader) (*configpb.Config, error) {
	tomlConfig, err := DecodeTOMLConfig(reader)
	if err != nil {
		return nil, err
	}

	pbConfig, err := tomlConfig.Build()
	if err != nil {
		return nil, errors.New("failed to parse toml config").Base(err)
	}

	return pbConfig, nil
}

// DecodeYAMLConfig reads from reader and decode the config into *conf.Config
// using go.yaml.in/yaml/v3 to convert yaml to json.
func DecodeYAMLConfig(reader io.Reader) (*conf.Config, error) {
	yamlFile, err := io.ReadAll(reader)
	if err != nil {
		return nil, errors.New("failed to read config file").Base(err)
	}

	decoder := yamlv3.NewDecoder(bytes.NewReader(yamlFile))
	var doc any
	if err := decoder.Decode(&doc); err != nil && err != io.EOF {
		return nil, errors.New("failed to convert yaml to json").Base(err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected a single YAML document")
	}

	jsonFile, err := json.Marshal(doc)
	if err != nil {
		return nil, errors.New("failed to convert yaml to json").Base(err)
	}

	return decodeJSON(jsonFile)
}

func LoadYAMLConfig(reader io.Reader) (*configpb.Config, error) {
	yamlConfig, err := DecodeYAMLConfig(reader)
	if err != nil {
		return nil, err
	}

	pbConfig, err := yamlConfig.Build()
	if err != nil {
		return nil, errors.New("failed to parse yaml config").Base(err)
	}

	return pbConfig, nil
}
