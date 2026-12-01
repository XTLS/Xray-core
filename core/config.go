package core

import (
	"io"
	"slices"
	"strings"

	"github.com/xtls/xray-core/common/cmdarg"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/infra/conf/serial"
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

func GetMergedConfig(args cmdarg.Arg) (string, error) {
	var files []*ConfigSource
	supported := []string{"json", "yaml", "toml"}
	for _, file := range args {
		format := "json"
		if file != "stdin:" {
			format = GetFormat(file)
		}

		if slices.Contains(supported, format) {
			files = append(files, &ConfigSource{
				Name:   file,
				Format: format,
			})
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
	if formatName == "" || strings.EqualFold(formatName, "auto") {
		formatName = "auto"
	}
	switch v := input.(type) {
	case cmdarg.Arg:
		files := make([]*ConfigSource, len(v))
		for i, file := range v {
			var f string

			if formatName == "auto" {
				if file != "stdin:" {
					f = GetFormat(file)
				} else {
					f = "json"
				}
				if f == "" {
					return nil, errors.New("Failed to get format of ", file)
				}
			} else {
				f = GetFormatByExtension(formatName)
				if f == "" {
					return nil, errors.New("Unable to load config in ", formatName)
				}
			}

			files[i] = &ConfigSource{
				Name:   file,
				Format: f,
			}
		}

		return ConfigBuilderForFiles(files)
	case io.Reader:
		fName := GetFormatByExtension(formatName)
		if fName == "" {
			fName = strings.ToLower(formatName)
		}
		if f, found := ConfigLoaders[fName]; found {
			return f.Loader(v)
		} else {
			return nil, errors.New("Unable to load config in ", formatName)
		}
	}

	return nil, errors.New("Unable to load config")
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
