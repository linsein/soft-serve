package config

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/charmbracelet/soft-serve/pkg/access"
)

// Environ returns the config as a list of environment variables.
func (c *Config) Environ() []string {
	_envs := []string{
		fmt.Sprintf("SOFT_SERVE_BIN_PATH=%s", binPath),
		// Export manually
		// fmt.Sprintf("SOFT_SERVE_DEBUG=%s", os.Getenv("SOFT_SERVE_DEBUG")),
		// fmt.Sprintf("SOFT_SERVE_VERBOSE=%s", os.Getenv("SOFT_SERVE_VERBOSE")),
	}
	if c == nil {
		return _envs
	}
	_envs = append(_envs, fmt.Sprintf("SOFT_SERVE_CONFIG_LOCATION=%s", c.ConfigPath()))

	envs, err := environStruct(reflect.ValueOf(c).Elem(), "SOFT_SERVE_")
	if err != nil {
		panic(fmt.Sprintf("Write config environ: %v", err))
	}
	envs = append(envs, _envs...)
	return envs
}

func environStruct(root reflect.Value, prefix string) ([]string, error) {
	var result []string
	var visit func(reflect.Value, string) error
	accessLevelType := reflect.TypeOf(access.AdminAccess)

	visit = func(value reflect.Value, currentPrefix string) error {
		typeOfValue := value.Type()
		for index := 0; index < value.NumField(); index++ {
			field := typeOfValue.Field(index)
			if !field.IsExported() {
				continue
			}
			fieldValue := value.Field(index)
			if fieldValue.Kind() == reflect.Pointer {
				if fieldValue.IsNil() {
					continue
				}
				fieldValue = fieldValue.Elem()
			}
			if fieldValue.Kind() == reflect.Struct {
				if err := visit(fieldValue, currentPrefix+field.Tag.Get("envPrefix")); err != nil {
					return err
				}
				continue
			}
			name := field.Tag.Get("env")
			if name == "" || name == "-" {
				continue
			}
			separator := field.Tag.Get("envSeparator")
			if separator == "" {
				separator = ","
			}
			var text string
			switch fieldValue.Kind() {
			case reflect.String:
				text = fieldValue.String()
			case reflect.Bool:
				text = strconv.FormatBool(fieldValue.Bool())
			case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
				if fieldValue.IsValid() && fieldValue.Type() == accessLevelType {
					text = fieldValue.Interface().(access.AccessLevel).String()
				} else {
					text = strconv.FormatInt(fieldValue.Int(), 10)
				}
			case reflect.Slice:
				elementType := fieldValue.Type().Elem()
				if elementType.Kind() == reflect.Pointer {
					elementType = elementType.Elem()
					if elementType.Kind() == reflect.Pointer {
						return fmt.Errorf("unsupported multiple pointers in environment field %s", field.Name)
					}
				}
				if elementType.Kind() != reflect.String {
					return fmt.Errorf("unsupported environment field %s: %s", field.Name, fieldValue.Type())
				}
				items := make([]string, fieldValue.Len())
				for itemIndex := range items {
					item := fieldValue.Index(itemIndex)
					if item.Kind() == reflect.Pointer && !item.IsNil() {
						item = item.Elem()
					}
					if item.Kind() == reflect.String {
						items[itemIndex] = item.String()
					}
				}
				text = strings.Join(items, separator)
			default:
				return fmt.Errorf("unsupported environment field %s: %s", field.Name, fieldValue.Type())
			}
			result = append(result, currentPrefix+name+"="+text)
		}
		return nil
	}
	if err := visit(root, prefix); err != nil {
		return nil, err
	}
	return result, nil
}
