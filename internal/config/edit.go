package config

import (
	"encoding"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/JamesLovie/fluffy/internal/safe"
)

// fields lists every setting that has a single value, by its full name.
func fields(c *Config) map[string]reflect.Value {
	out := map[string]reflect.Value{}
	var walk func(prefix string, v reflect.Value)
	walk = func(prefix string, v reflect.Value) {
		for i := range v.NumField() {
			name, f := v.Type().Field(i).Tag.Get("toml"), v.Field(i)
			switch {
			case name == "log":
			case f.Kind() == reflect.Struct:
				walk(name+".", f)
			default:
				out[prefix+name] = f
			}
		}
	}
	walk("", reflect.ValueOf(c).Elem())
	return out
}

func Keys() []string {
	c := Defaults()
	var out []string
	for k := range fields(&c) {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func unknown(key string) error {
	return fmt.Errorf("there is no setting called %q; the settings are: %s", safe.Text(key, 60), strings.Join(Keys(), ", "))
}

// Get returns one setting as text.
func (c Config) Get(key string) (string, error) {
	f, ok := fields(&c)[key]
	if !ok {
		return "", unknown(key)
	}
	return show(f), nil
}

func show(f reflect.Value) string {
	if t, ok := f.Interface().(encoding.TextMarshaler); ok {
		b, _ := t.MarshalText()
		return string(b)
	}
	if l, ok := f.Interface().([]string); ok {
		return strings.Join(l, ", ")
	}
	return fmt.Sprint(f.Interface())
}

func literal(f reflect.Value, v string) (string, error) {
	quote := func(s string) string {
		var b strings.Builder
		_ = toml.NewEncoder(&b).Encode(map[string]string{"v": s})
		return strings.TrimSpace(strings.TrimPrefix(b.String(), "v = "))
	}
	if _, ok := f.Interface().(Duration); ok {
		return quote(v), nil
	}
	switch f.Kind() {
	case reflect.Bool:
		if b, ok := map[string]string{"true": "true", "on": "true", "yes": "true", "false": "false", "off": "false", "no": "false"}[strings.ToLower(v)]; ok {
			return b, nil
		}
		return "", errors.New("this setting is on or off")
	case reflect.Int:
		if _, err := strconv.Atoi(v); err != nil {
			return "", errors.New("this setting needs a whole number")
		}
		return v, nil
	case reflect.Slice:
		var parts []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				parts = append(parts, quote(p))
			}
		}
		return "[" + strings.Join(parts, ", ") + "]", nil
	}
	return quote(v), nil
}

var tableRe = regexp.MustCompile(`^\s*\[+\s*([A-Za-z0-9_.-]+)\s*\]+`)

// Set changes settings in the file's text and leaves comments and everything
// else alone. An empty value removes the setting, so its default applies.
func Set(text string, changes map[string]string) (string, error) {
	c := Defaults()
	known := fields(&c)
	var keys []string
	for k := range changes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for _, key := range keys {
		f, ok := known[key]
		if !ok {
			return "", unknown(key)
		}
		section, name, ok := strings.Cut(key, ".")
		if !ok {
			section, name = "", key
		}
		line := ""
		if changes[key] != "" {
			v, err := literal(f, changes[key])
			if err != nil {
				return "", fmt.Errorf("%s: %w", key, err)
			}
			line = name + " = " + v
		}
		// Find the section, then the setting inside it.
		start, end, in := -1, len(lines), section == ""
		if in {
			start = 0
		}
		for i, l := range lines {
			m := tableRe.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			if in {
				end = i
				break
			}
			if m[1] == section {
				in, start = true, i+1
			}
		}
		at := -1
		if in {
			nameRe := regexp.MustCompile(`^\s*` + regexp.QuoteMeta(name) + `\s*=\s*(.*)$`)
			for i := start; i < end; i++ {
				if m := nameRe.FindStringSubmatch(lines[i]); m != nil {
					if strings.HasPrefix(m[1], "[") && !strings.Contains(m[1], "]") || strings.HasPrefix(m[1], `"""`) || strings.HasPrefix(m[1], "'''") {
						return "", fmt.Errorf("%s spans several lines; change it in the file itself", key)
					}
					at = i
					break
				}
			}
		}
		switch {
		case at >= 0 && line == "":
			lines = append(lines[:at], lines[at+1:]...)
		case at >= 0:
			lines[at] = line
		case line == "":
		case in:
			lines = append(lines[:start], append([]string{line}, lines[start:]...)...)
		default:
			lines = append(lines, "", "["+section+"]", line)
		}
	}
	out := strings.Join(lines, "\n") + "\n"
	_, err := Parse([]byte(out))
	return out, err
}

// SetFile applies Set to a settings file, and changes nothing if the result
// would not be valid.
func SetFile(path string, changes map[string]string) error {
	if _, err := Load(path); err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	out, err := Set(string(b), changes)
	if err != nil {
		return err
	}
	return safe.WriteFile(path, []byte(out), 0o600)
}
