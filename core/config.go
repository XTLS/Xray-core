package core

import (
	"io"
	"slices"
	"strings"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/cmdarg"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/main/confloader"
	"google.golang.org/protobuf/proto"
)

// ConfigFormat is a configurable format of Xray config file.
type ConfigFormat struct {
	Name      string
	Extension []string
	Loader    ConfigLoader
}

type ConfigSource = configpb.ConfigSource

// ConfigLoader is a utility to load Xray config from external source.
type ConfigLoader func(input interface{}) (*Config, error)

// ConfigBuilder is a builder to build core.Config from filenames and formats
type ConfigBuilder func(files []*ConfigSource) (*Config, error)

// ConfigsMerger merges multiple json configs into a single one
type ConfigsMerger func(files []*ConfigSource) (string, error)

var (
	ConfigBuilderForFiles ConfigBuilder = serial.BuildConfig
	ConfigMergedFormFiles ConfigsMerger = serial.MergeConfigFromFiles
)

// ConfigLoaders contains the built-in loaders keyed by format name.
var ConfigLoaders = map[string]*ConfigFormat{
	"protobuf": {
		Name:      "Protobuf",
		Extension: []string{"pb", "protobuf"},
		Loader:    loadProtobuf,
	},
	"json": {
		Name:      "JSON",
		Extension: []string{"json", "jsonc"},
		Loader:    textConfigLoader("json", loadJSON),
	},
	"toml": {
		Name:      "TOML",
		Extension: []string{"toml"},
		Loader:    textConfigLoader("toml", serial.LoadTOMLConfig),
	},
	"yaml": {
		Name:      "YAML",
		Extension: []string{"yaml", "yml"},
		Loader:    textConfigLoader("yaml", serial.LoadYAMLConfig),
	},
}

func configSources(formatName string, args cmdarg.Arg) []*ConfigSource {
	files := make([]*ConfigSource, len(args))
	for i, file := range args {
		format := formatName
		if format == "auto" {
			format = "json"
			if file != "stdin:" {
				format = GetFormat(file)
			}
		}
		files[i] = &ConfigSource{Name: file, Format: format}
	}
	return files
}

func GetMergedConfig(args cmdarg.Arg) (string, error) {
	return GetMergedConfigWithFormat("auto", args)
}

func GetMergedConfigWithFormat(formatName string, args cmdarg.Arg) (string, error) {
	files := configSources(formatName, args)
	for _, file := range files {
		if serial.ReaderDecoderByFormat[file.Format] == nil {
			return "", errors.New("unsupported config format for merging: ", file.Name)
		}
	}
	return ConfigMergedFormFiles(files)
}

func GetFormatByExtension(ext string) string {
	ext = strings.ToLower(ext)
	for name, format := range ConfigLoaders {
		if slices.Contains(format.Extension, ext) {
			return name
		}
	}
	return ""
}

func getExtension(filename string) string {
	idx := strings.LastIndexByte(filename, '.')
	if idx == -1 {
		return ""
	}
	return filename[idx+1:]
}

func GetFormat(filename string) string {
	return GetFormatByExtension(getExtension(filename))
}

func LoadConfig(formatName string, input interface{}) (*Config, error) {
	switch v := input.(type) {
	case cmdarg.Arg:
		files := configSources(formatName, v)
		for _, file := range files {
			switch file.Format {
			case "":
				return nil, errors.New("Failed to get format of ", file.Name)
			case "protobuf":
				if len(files) != 1 {
					return nil, errors.New("Only one protobuf config file is allowed")
				}
				return ConfigLoaders["protobuf"].Loader(v)
			}
		}

		return ConfigBuilderForFiles(files)
	case io.Reader:
		if f, found := ConfigLoaders[formatName]; found {
			return f.Loader(v)
		} else {
			return nil, errors.New("Unable to load config in", formatName)
		}
	}

	return nil, errors.New("Unable to load config")
}

func loadProtobufConfig(data []byte) (*Config, error) {
	config := new(Config)
	if err := proto.Unmarshal(data, config); err != nil {
		return nil, err
	}
	return config, nil
}

func loadProtobuf(input interface{}) (*Config, error) {
	switch v := input.(type) {
	case cmdarg.Arg:
		r, err := confloader.LoadConfig(v[0])
		if err != nil {
			return nil, err
		}
		data, err := buf.ReadAllToBytes(r)
		if err != nil {
			return nil, err
		}
		return loadProtobufConfig(data)
	case io.Reader:
		data, err := buf.ReadAllToBytes(v)
		common.Must(err)
		return loadProtobufConfig(data)
	default:
		return nil, errors.New("unknown type")
	}
}

func textConfigLoader(format string, load func(io.Reader) (*Config, error)) ConfigLoader {
	return func(input interface{}) (*Config, error) {
		switch v := input.(type) {
		case cmdarg.Arg:
			files := make([]*ConfigSource, len(v))
			for i, file := range v {
				files[i] = &ConfigSource{Name: file, Format: format}
			}
			return ConfigBuilderForFiles(files)
		case io.Reader:
			return load(v)
		default:
			return nil, errors.New("unknown type")
		}
	}
}

func loadJSON(reader io.Reader) (*Config, error) {
	if serial.UseStrictJSON {
		config, err := serial.DecodeJSONConfigStrict(reader)
		if err != nil {
			return nil, err
		}
		return config.Build()
	}
	return serial.LoadJSONConfig(reader)
}
