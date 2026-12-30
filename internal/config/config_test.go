package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestModelSettings(t *testing.T) {
	ok := []string{
		"provider='anthropic'", "provider='ollama'\nname='m'", "provider='openai'\nname='m'",
		"provider='ollama'\nname='m'\nbase_url='http://host.docker.internal:11434'",
		"provider='ollama'\nname='m'\nbase_url='http://192.168.1.9:11434'",
		"provider='openai'\nname='m'\nbase_url='http://localhost:8000/v1'",
	}
	for _, s := range ok {
		if _, err := Parse([]byte("[model]\n" + s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	bad := []string{
		"provider='x'", "provider='ollama'", "provider='openai'\nname='m'\nbase_url='http://192.168.1.9/v1'",
		"provider='ollama'\nname='m'\nbase_url='http://ollama.example.com'",
		"provider='anthropic'\nbase_url='http://api.anthropic.com'",
		"provider='anthropic'\nbase_url='https://user:pw@x.com'",
		"provider='anthropic'\napi_key='sk-" + "ant-SECRET-abcdefgh12345678'",
		"provider='anthropic'\ntypo=1",
	}
	for _, s := range bad {
		_, err := Parse([]byte("[model]\n" + s))
		if err == nil {
			t.Errorf("accepted %s", s)
		} else if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("leaked a key: %v", err)
		}
	}
	// A key pasted without quotes breaks the file; the error must not quote it.
	if _, err := Parse([]byte("[model]\napi_key = sk-" + "ant-SECRET-abcdefgh12345678")); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("%v", err)
	}
}

func TestDefaultsOnlyWatch(t *testing.T) {
	c, err := Parse(nil)
	if err != nil || c.Mode != ModeWatch || !strings.HasPrefix(c.Decoy.Listen, "127.0.0.1") {
		t.Fatalf("%v %+v", err, c)
	}
}

func TestRefusesFileOthersCanChange(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.toml")
	_ = os.WriteFile(p, nil, 0o600)
	_ = os.Chmod(p, 0o666)
	if _, err := Load(p); err == nil {
		t.Error("accepted")
	}
	_ = os.Chmod(p, 0o600)
	if _, err := Load(p); err != nil {
		t.Error(err)
	}
}
