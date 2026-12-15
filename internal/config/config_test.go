package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

type fakeEnv struct {
	vars    map[string]string
	home    string
	cfgDir  string
	homeErr error
}

func (e fakeEnv) Getenv(k string) string { return e.vars[k] }
func (e fakeEnv) UserHomeDir() (string, error) {
	return e.home, e.homeErr
}
func (e fakeEnv) UserConfigDir() (string, error) { return e.cfgDir, nil }

func TestResolvePathsUsesGhostlinkHomeForEverything(t *testing.T) {
	home := t.TempDir()
	env := fakeEnv{vars: map[string]string{EnvHome: home, "XDG_RUNTIME_DIR": "/run/user/1000"}}

	p, err := ResolvePaths(env)
	if err != nil {
		t.Fatalf("ResolvePaths() error = %v", err)
	}

	for name, got := range map[string]string{
		"ConfigFile": p.ConfigFile, "Keystore": p.Keystore, "Database": p.Database,
		"Socket": p.Socket, "Downloads": p.Downloads,
	} {
		if !strings.HasPrefix(got, home) {
			t.Errorf("%s = %q, want under %q", name, got, home)
		}
	}
}

func TestResolvePathsRejectsRelativeGhostlinkHome(t *testing.T) {
	_, err := ResolvePaths(fakeEnv{vars: map[string]string{EnvHome: "rel/dir"}})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("ResolvePaths() error = %v, want ErrInvalid", err)
	}
}

func TestResolvePathsLinuxXDG(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("XDG layout applies to Linux")
	}
	env := fakeEnv{
		vars: map[string]string{
			"XDG_DATA_HOME":   "/data",
			"XDG_RUNTIME_DIR": "/run/user/1000",
		},
		home:   "/home/u",
		cfgDir: "/home/u/.config",
	}

	p, err := ResolvePaths(env)
	if err != nil {
		t.Fatalf("ResolvePaths() error = %v", err)
	}

	tests := []struct{ name, got, want string }{
		{"ConfigFile", p.ConfigFile, "/home/u/.config/ghostlink/config.yaml"},
		{"Keystore", p.Keystore, "/data/ghostlink/identity.key"},
		{"Database", p.Database, "/data/ghostlink/ghostlink.db"},
		{"Socket", p.Socket, "/run/user/1000/ghostlink/ghostlink.sock"},
		{"Downloads", p.Downloads, "/home/u/Downloads/GhostLink"},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %q, want %q", tt.name, tt.got, tt.want)
		}
	}
}

func TestResolvePathsFallsBackWithoutRuntimeDir(t *testing.T) {
	env := fakeEnv{vars: map[string]string{}, home: absPath("/home/u"), cfgDir: absPath("/home/u/.config")}

	p, err := ResolvePaths(env)
	if err != nil {
		t.Fatalf("ResolvePaths() error = %v", err)
	}
	if filepath.Base(p.Socket) != "ghostlink.sock" || !filepath.IsAbs(p.Socket) {
		t.Errorf("Socket = %q, want absolute .../ghostlink.sock", p.Socket)
	}
}

func TestLoadMissingFileReturnsDefaults(t *testing.T) {
	paths := Paths{ConfigFile: filepath.Join(t.TempDir(), "config.yaml"), Downloads: absPath("/dl")}

	cfg, err := Load(paths)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !reflect.DeepEqual(cfg, Default(paths)) {
		t.Errorf("Load() = %+v, want defaults %+v", cfg, Default(paths))
	}
}

func TestLoadParsesAndValidates(t *testing.T) {
	dl := absPath("/tmp/dl")
	tests := []struct {
		name    string
		yaml    string
		wantErr bool
		check   func(t *testing.T, c Config)
	}{
		{
			name: "overrides",
			yaml: "listen_addr: \"127.0.0.1:4242\"\ndownloads_dir: '" + dl + "'\nephemeral_chat: true\nmdns: false\nlog_level: debug\nauto_accept_files: true\nclipboard: true\n",
			check: func(t *testing.T, c Config) {
				if c.ListenAddr != "127.0.0.1:4242" || c.DownloadsDir != dl || !c.EphemeralChat || c.MDNSEnabled() || c.LogLevel != "debug" || !c.AutoAcceptFiles || !c.Clipboard {
					t.Errorf("unexpected config %+v", c)
				}
			},
		},
		{name: "partial keeps defaults", yaml: "ephemeral_chat: true\n", check: func(t *testing.T, c Config) {
			if c.ListenAddr != DefaultListenAddr || !c.MDNSEnabled() {
				t.Errorf("defaults lost: %+v", c)
			}
		}},
		{name: "unknown field", yaml: "listen_adr: x\n", wantErr: true},
		{name: "bad listen addr", yaml: "listen_addr: nonsense\n", wantErr: true},
		{name: "relative downloads", yaml: "downloads_dir: rel\n", wantErr: true},
		{name: "bad log level", yaml: "log_level: loud\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tt.yaml), 0o600); err != nil {
				t.Fatal(err)
			}

			cfg, err := Load(Paths{ConfigFile: path, Downloads: absPath("/dl")})

			if tt.wantErr {
				if !errors.Is(err, ErrInvalid) {
					t.Fatalf("Load() error = %v, want ErrInvalid", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			tt.check(t, cfg)
		})
	}
}

func TestSlogLevel(t *testing.T) {
	for _, lvl := range []string{"debug", "info", "warn", "error"} {
		c := Config{LogLevel: lvl}
		if _, err := c.SlogLevel(); err != nil {
			t.Errorf("SlogLevel(%q) error = %v", lvl, err)
		}
	}
}

func TestSTUNServers(t *testing.T) {
	tests := []struct {
		yaml    string
		want    []string
		wantErr bool
	}{
		{"log_level: info\n", DefaultSTUNServers, false},
		{"stun_servers: []\n", []string{}, false},
		{"stun_servers: [\"stun.example.org:3478\"]\n", []string{"stun.example.org:3478"}, false},
		{"stun_servers: [\"no-port\"]\n", nil, true},
	}
	for _, tt := range tests {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(tt.yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(Paths{ConfigFile: path, Downloads: absPath("/dl")})
		if tt.wantErr {
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("%q: error = %v, want ErrInvalid", tt.yaml, err)
			}
			continue
		}
		if err != nil || len(cfg.STUNServers) != len(tt.want) || (len(tt.want) > 0 && cfg.STUNServers[0] != tt.want[0]) {
			t.Errorf("%q: STUNServers = %v, %v; want %v", tt.yaml, cfg.STUNServers, err, tt.want)
		}
	}
}

// absPath makes a slash path absolute on this OS ("/dl" is not absolute on
// Windows, which needs a volume).
func absPath(p string) string {
	if runtime.GOOS == "windows" {
		return `C:` + filepath.FromSlash(p)
	}
	return p
}
