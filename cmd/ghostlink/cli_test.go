package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/hamonn/ghostlink/internal/clipboard"
	"github.com/hamonn/ghostlink/internal/config"
	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/ipc"
	"github.com/hamonn/ghostlink/internal/ui"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

const (
	pass        = "passphrase-123"
	waitTimeout = 20 * time.Second
)

type mapEnv map[string]string

func (e mapEnv) Getenv(k string) string       { return e[k] }
func (mapEnv) UserHomeDir() (string, error)   { return "", errors.New("unused") }
func (mapEnv) UserConfigDir() (string, error) { return "", errors.New("unused") }

// lockedBuffer is a goroutine-safe output sink (daemons log concurrently).
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type result struct {
	out, err string
	code     int
}

func cli(ctx context.Context, env mapEnv, stdin string, args ...string) result {
	var out, errOut lockedBuffer
	a := newApp(strings.NewReader(stdin), &out, &errOut, env)
	a.kdfOpts = []crypto.KeystoreOption{crypto.WithArgon2Params(1, 8*1024, 1)}
	a.clipboard = func() (clipboard.Backend, error) { return nil, clipboard.ErrUnavailable } // never the real one
	code := run(ctx, args, a)
	return result{out: out.String(), err: errOut.String(), code: code}
}

// newHome creates a short GHOSTLINK_HOME with a loopback, mDNS-free config.
func newHome(t *testing.T) mapEnv {
	t.Helper()
	dir, err := os.MkdirTemp("", "glcli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cfg := "listen_addr: \"127.0.0.1:0\"\nmdns: false\nlog_level: error\nstun_servers: []\n"
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return mapEnv{config.EnvHome: dir}
}

func mustCLI(t *testing.T, env mapEnv, stdin string, args ...string) string {
	t.Helper()
	r := cli(context.Background(), env, stdin, args...)
	if r.code != 0 {
		t.Fatalf("ghostlink %v: exit %d\nstdout: %s\nstderr: %s", args, r.code, r.out, r.err)
	}
	return r.out
}

// startDaemon runs `ghostlink daemon` until the test ends.
func startDaemon(t *testing.T, env mapEnv) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan result, 1)
	go func() { done <- cli(ctx, env, "", "daemon") }()
	t.Cleanup(func() {
		cancel()
		if r := <-done; r.code != 0 {
			t.Errorf("daemon exit %d: %s", r.code, r.err)
		}
	})
	eventually(t, func() bool { return cli(context.Background(), env, "", "status").code == 0 })
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

var listenRe = regexp.MustCompile(`Listening: (\S+)`)

func lastField(s string) string {
	f := strings.Fields(s)
	return f[len(f)-1]
}

func TestPairTwoDevicesThroughTheCLI(t *testing.T) {
	a, b := newHome(t), newHome(t)
	for _, env := range []mapEnv{a, b} {
		mustCLI(t, env, pass+"\n"+pass+"\n", "init")
		startDaemon(t, env)
		if out := mustCLI(t, env, "", "status"); !strings.Contains(out, "Locked") {
			t.Fatalf("status before unlock = %q", out)
		}
		mustCLI(t, env, pass+"\n", "unlock")
	}
	bAddr := listenRe.FindStringSubmatch(mustCLI(t, b, "", "status"))
	if bAddr == nil {
		t.Fatal("status does not show the listen address")
	}
	inv := lastField(mustCLI(t, b, "", "invite", "--qr=false"))

	pairDone := make(chan result, 1)
	go func() {
		pairDone <- cli(context.Background(), a, "y\n", "pair", inv, "--addr", bAddr[1], "--alias", "bob")
	}()
	eventually(t, func() bool { return cli(context.Background(), b, "y\n", "accept", "--alias", "alice").code == 0 })

	r := <-pairDone
	if r.code != 0 || !strings.Contains(r.out, "Paired with") {
		t.Fatalf("pair: exit %d\nstdout: %s\nstderr: %s", r.code, r.out, r.err)
	}
	if out := mustCLI(t, a, "", "peers"); !strings.Contains(out, "online") || !strings.Contains(out, "bob") {
		t.Fatalf("a's peers = %q, want online bob", out)
	}
	mustCLI(t, a, "", "revoke", "bob")
	if out := mustCLI(t, a, "", "peers"); !strings.Contains(out, "No peers yet") {
		t.Fatalf("peers after revoke = %q", out)
	}
}

func TestPairAnsweringNoRejects(t *testing.T) {
	a, b := newHome(t), newHome(t)
	for _, env := range []mapEnv{a, b} {
		mustCLI(t, env, pass+"\n"+pass+"\n", "init")
		startDaemon(t, env)
		mustCLI(t, env, pass+"\n", "unlock")
	}
	bAddr := listenRe.FindStringSubmatch(mustCLI(t, b, "", "status"))[1]
	inv := lastField(mustCLI(t, b, "", "invite", "--qr=false"))

	r := cli(context.Background(), a, "n\n", "pair", inv, "--addr", bAddr)

	if r.code == 0 || !strings.Contains(r.err, "did not match") {
		t.Fatalf("pair answered no: exit %d, stderr %q", r.code, r.err)
	}
	if out := mustCLI(t, a, "", "peers"); !strings.Contains(out, "No peers yet") {
		t.Fatalf("peers after rejecting = %q", out)
	}
}

func TestInviteWithQR(t *testing.T) {
	env := newHome(t)
	mustCLI(t, env, pass+"\n"+pass+"\n", "init")
	startDaemon(t, env)
	mustCLI(t, env, pass+"\n", "unlock")

	out := mustCLI(t, env, "", "invite")

	if !strings.Contains(out, "▀") && !strings.Contains(out, "█") {
		t.Errorf("invite output has no QR block characters:\n%s", out)
	}
	if !strings.HasPrefix(lastField(out), "ghostlink://") {
		t.Errorf("invite string missing: %q", lastField(out))
	}
}

func TestInitValidation(t *testing.T) {
	tests := []struct {
		name  string
		stdin string
		want  string
	}{
		{"too short", "short\n", "at least"},
		{"mismatch", pass + "\nsomething-else\n", "do not match"},
		{"no input", "", "read input"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := cli(context.Background(), newHome(t), tt.stdin, "init")
			if r.code == 0 || !strings.Contains(r.err, tt.want) {
				t.Fatalf("init exit %d, stderr %q, want error containing %q", r.code, r.err, tt.want)
			}
		})
	}
}

func TestInitRefusesToOverwrite(t *testing.T) {
	env := newHome(t)
	mustCLI(t, env, pass+"\n"+pass+"\n", "init")

	r := cli(context.Background(), env, pass+"\n"+pass+"\n", "init")

	if r.code == 0 || !strings.Contains(r.err, "already exists") {
		t.Fatalf("second init: exit %d, stderr %q", r.code, r.err)
	}
}

func TestDaemonUnlocksFromPassphraseFile(t *testing.T) {
	env := newHome(t)
	mustCLI(t, env, pass+"\n"+pass+"\n", "init")
	pwFile := filepath.Join(env[config.EnvHome], "pw")
	if err := os.WriteFile(pwFile, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env[EnvPassphraseFile] = pwFile

	startDaemon(t, env)

	if out := mustCLI(t, env, "", "status"); !strings.Contains(out, "Node ID") {
		t.Fatalf("status = %q, want unlocked", out)
	}
}

func TestPassphraseFileMustBePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix permission bits to check (see docs/THREAT_MODEL.md)")
	}
	env := newHome(t)
	pwFile := filepath.Join(env[config.EnvHome], "pw")
	if err := os.WriteFile(pwFile, []byte(pass), 0o644); err != nil {
		t.Fatal(err)
	}
	env[EnvPassphraseFile] = pwFile

	r := cli(context.Background(), env, "", "init")

	if r.code == 0 || !strings.Contains(r.err, "readable by others") {
		t.Fatalf("init with world-readable passphrase file: exit %d, stderr %q", r.code, r.err)
	}
}

func TestClientCommandsWithoutDaemon(t *testing.T) {
	env := newHome(t)
	for _, args := range [][]string{{"status"}, {"peers"}, {"invite"}, {"events"}, {"unlock"}} {
		r := cli(context.Background(), env, pass+"\n", args...)
		if r.code == 0 || !strings.Contains(r.err, "not running") {
			t.Errorf("%v: exit %d, stderr %q, want daemon-not-running error", args, r.code, r.err)
		}
	}
}

func TestStatusStates(t *testing.T) {
	env := newHome(t)
	startDaemon(t, env)

	if out := mustCLI(t, env, "", "status"); !strings.Contains(out, "No identity") {
		t.Fatalf("status without identity = %q", out)
	}
	r := cli(context.Background(), env, "wrong-pass\n", "unlock")
	if r.code == 0 || !strings.Contains(r.err, "init") {
		t.Fatalf("unlock without identity: exit %d, stderr %q", r.code, r.err)
	}
}

func TestAcceptWithNothingPending(t *testing.T) {
	env := newHome(t)
	mustCLI(t, env, pass+"\n"+pass+"\n", "init")
	startDaemon(t, env)
	mustCLI(t, env, pass+"\n", "unlock")

	r := cli(context.Background(), env, "y\n", "accept")

	if r.code == 0 || !strings.Contains(r.err, "no device is waiting") {
		t.Fatalf("accept: exit %d, stderr %q", r.code, r.err)
	}
}

func TestEventsStopsOnCancel(t *testing.T) {
	env := newHome(t)
	startDaemon(t, env)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan result, 1)
	go func() { done <- cli(ctx, env, "", "events") }()

	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case r := <-done:
		if r.code != 0 {
			t.Fatalf("events exit %d: %s", r.code, r.err)
		}
	case <-time.After(waitTimeout):
		t.Fatal("events did not stop")
	}
}

func TestReceiverRejectsPendingPairing(t *testing.T) {
	a, b := newHome(t), newHome(t)
	for _, env := range []mapEnv{a, b} {
		mustCLI(t, env, pass+"\n"+pass+"\n", "init")
		startDaemon(t, env)
		mustCLI(t, env, pass+"\n", "unlock")
	}
	bAddr := listenRe.FindStringSubmatch(mustCLI(t, b, "", "status"))[1]
	inv := lastField(mustCLI(t, b, "", "invite", "--qr=false"))
	pairDone := make(chan result, 1)
	go func() { pairDone <- cli(context.Background(), a, "y\n", "pair", inv, "--addr", bAddr) }()

	var pendingID string
	eventually(t, func() bool {
		out := mustCLI(t, b, "", "peers")
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) >= 3 && f[0] == "pending" {
				pendingID = f[2]
				return true
			}
		}
		return false
	})
	mustCLI(t, b, "", "reject", pendingID[:8])

	r := <-pairDone
	if r.code == 0 || !strings.Contains(r.err, "rejected or dropped") {
		t.Fatalf("pair after remote reject: exit %d, stderr %q", r.code, r.err)
	}
}

func TestHomeFlagOverridesEnvironment(t *testing.T) {
	home := newHome(t)[config.EnvHome]

	mustCLI(t, mapEnv{}, pass+"\n"+pass+"\n", "--home", home, "init")

	if _, err := os.Stat(filepath.Join(home, "identity.key")); err != nil {
		t.Fatalf("keystore not created under --home: %v", err)
	}
}

func TestFormattingHelpers(t *testing.T) {
	if orDash("") != "-" || orDash("x") != "x" {
		t.Error("orDash")
	}
	if lastSeen(time.Time{}) != "never" || lastSeen(time.Unix(0, 0)) == "never" {
		t.Error("lastSeen")
	}
}

func TestPassphraseFileMustBeRegular(t *testing.T) {
	env := newHome(t)
	env[EnvPassphraseFile] = env[config.EnvHome] // a directory

	r := cli(context.Background(), env, "", "init")

	if r.code == 0 || !strings.Contains(r.err, "not a regular file") {
		t.Fatalf("init with directory as passphrase file: exit %d, stderr %q", r.code, r.err)
	}
}

func TestInviteWithoutAddressesWarns(t *testing.T) {
	env := newHome(t) // listens on loopback, so the invite has no LAN address
	mustCLI(t, env, pass+"\n"+pass+"\n", "init")
	startDaemon(t, env)
	mustCLI(t, env, pass+"\n", "unlock")

	r := cli(context.Background(), env, "", "invite", "--qr=false")

	if r.code != 0 || !strings.Contains(r.err, "--addr") {
		t.Fatalf("invite: exit %d, stderr %q, want a --addr hint", r.code, r.err)
	}
}

func TestChatThroughTheCLI(t *testing.T) {
	a, b := newHome(t), newHome(t)
	for _, env := range []mapEnv{a, b} {
		mustCLI(t, env, pass+"\n"+pass+"\n", "init")
		startDaemon(t, env)
		mustCLI(t, env, pass+"\n", "unlock")
	}
	bAddr := listenRe.FindStringSubmatch(mustCLI(t, b, "", "status"))[1]
	inv := lastField(mustCLI(t, b, "", "invite", "--qr=false"))
	pairDone := make(chan result, 1)
	go func() {
		pairDone <- cli(context.Background(), a, "y\n", "pair", inv, "--addr", bAddr, "--alias", "bob")
	}()
	eventually(t, func() bool { return cli(context.Background(), b, "y\n", "accept", "--alias", "alice").code == 0 })
	if r := <-pairDone; r.code != 0 {
		t.Fatalf("pair failed: %s", r.err)
	}

	mustCLI(t, a, "", "msg", "bob", "hello", "there")

	eventually(t, func() bool { return strings.Contains(mustCLI(t, b, "", "history", "alice"), "them: hello there") })
	eventually(t, func() bool {
		out := mustCLI(t, a, "", "history", "bob")
		return strings.Contains(out, "me:   hello there") && !strings.Contains(out, "[")
	})
	if r := cli(context.Background(), a, "", "msg", "bob", " "); r.code == 0 {
		t.Error("blank message was accepted")
	}
}

func TestFormatEventAndHistory(t *testing.T) {
	now := time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC)
	entry := ipc.ChatEntry{ID: "0123456789abcdef", Text: "hey", Status: ipc.StatusDelivered, SentAt: now, Direction: ipc.DirectionOut}

	tests := []struct {
		ev   ipc.Event
		want string
	}{
		{ipc.Event{Kind: ipc.EventChatMessage, Peer: "Pid", Alias: "bob", Chat: &entry}, "bob: hey"},
		{ipc.Event{Kind: ipc.EventChatStatus, Peer: "Pid", Chat: &entry}, "message 01234567 to Pid: delivered"},
		{ipc.Event{Kind: ipc.EventPeerPending, Peer: "Pid", SAS: &ipc.SASInfo{Words: []string{"a", "b"}}}, "peer_pending Pid SAS: a b"},
	}
	for _, tt := range tests {
		if got := formatEvent(tt.ev, now); !strings.HasSuffix(got, tt.want) {
			t.Errorf("formatEvent() = %q, want suffix %q", got, tt.want)
		}
	}
	pending := entry
	pending.Status = ipc.StatusPending
	if got := formatHistory(pending); !strings.HasSuffix(got, "me:   hey  [pending]") {
		t.Errorf("formatHistory(pending) = %q", got)
	}
	in := entry
	in.Direction = ipc.DirectionIn
	if got := formatHistory(in); !strings.HasSuffix(got, "them: hey") {
		t.Errorf("formatHistory(in) = %q", got)
	}
}

func TestPrintableNeutralisesTerminalControls(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"plain text, ünïcode 💬", "plain text, ünïcode 💬"},
		{"line1\nline2\tcol", "line1\nline2\tcol"},
		{"\x1b[2Jcleared", "\uFFFD[2Jcleared"},
		{"\x1b]52;c;ZXZpbA==\x07", "\uFFFD]52;c;ZXZpbA==\uFFFD"},
		{"del\x7f c1\u009b", "del\uFFFD c1\uFFFD"},
		{"bidi\u202egnp.exe", "bidi\uFFFDgnp.exe"},
	}
	for _, tt := range tests {
		if got := printable(tt.in); got != tt.want {
			t.Errorf("printable(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
	ev := ipc.Event{Kind: ipc.EventChatMessage, Peer: "P", Alias: "\x1b]0;evil\x07", Chat: &ipc.ChatEntry{Text: "\x1b[2J"}}
	if got := formatEvent(ev, time.Now()); strings.ContainsRune(got, 0x1b) || strings.ContainsRune(got, 0x07) {
		t.Errorf("formatEvent leaked control characters: %q", got)
	}
}

func TestFileTransferThroughTheCLI(t *testing.T) {
	a, b := newHome(t), newHome(t)
	for _, env := range []mapEnv{a, b} {
		mustCLI(t, env, pass+"\n"+pass+"\n", "init")
		startDaemon(t, env)
		mustCLI(t, env, pass+"\n", "unlock")
	}
	bAddr := listenRe.FindStringSubmatch(mustCLI(t, b, "", "status"))[1]
	inv := lastField(mustCLI(t, b, "", "invite", "--qr=false"))
	pairDone := make(chan result, 1)
	go func() {
		pairDone <- cli(context.Background(), a, "y\n", "pair", inv, "--addr", bAddr, "--alias", "bob")
	}()
	eventually(t, func() bool { return cli(context.Background(), b, "y\n", "accept", "--alias", "alice").code == 0 })
	if r := <-pairDone; r.code != 0 {
		t.Fatalf("pair failed: %s", r.err)
	}
	src := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(src, []byte("file over ghostlink"), 0o644); err != nil {
		t.Fatal(err)
	}

	out := mustCLI(t, a, "", "send", "bob", src)
	if !strings.Contains(out, "Queued notes.txt") {
		t.Fatalf("send output = %q", out)
	}
	var id string
	eventually(t, func() bool {
		for _, line := range strings.Split(mustCLI(t, b, "", "transfers"), "\n") {
			if f := strings.Fields(line); len(f) >= 3 && f[2] == "pending" {
				id = f[0]
				return true
			}
		}
		return false
	})
	mustCLI(t, b, "", "accept-file", id)

	saved := filepath.Join(b[config.EnvHome], "downloads", "notes.txt")
	eventually(t, func() bool {
		got, err := os.ReadFile(saved)
		return err == nil && string(got) == "file over ghostlink"
	})
	eventually(t, func() bool { return strings.Contains(mustCLI(t, a, "", "transfers"), "No transfers") })
	if r := cli(context.Background(), b, "", "cancel", "ffffffff"); r.code == 0 {
		t.Error("cancel of an unknown transfer succeeded")
	}
}

func TestFormatTransferEvents(t *testing.T) {
	info := ipc.TransferInfo{ID: "0123456789abcdef", Name: "pics", IsDir: true, Size: 3 << 20, Offset: 1 << 20, Direction: ipc.DirectionIn, Path: "/dl/pics"}
	tests := []struct {
		kind ipc.EventKind
		want string
	}{
		{ipc.EventTransferOffer, "alice offers pics/ (3.0 MiB): `ghostlink accept-file 01234567`"},
		{ipc.EventTransferProgress, "transfer 01234567 pics/: 33% of 3.0 MiB"},
		{ipc.EventTransferDone, "received pics/ from alice: /dl/pics"},
		{ipc.EventTransferFailed, "transfer 01234567 pics/ failed: "},
		{ipc.EventTransferCancelled, "transfer 01234567 pics/ cancelled: "},
	}
	for _, tt := range tests {
		if got := formatTransferEvent(tt.kind, info, "alice"); !strings.HasPrefix(got, tt.want) {
			t.Errorf("formatTransferEvent(%v) = %q, want prefix %q", tt.kind, got, tt.want)
		}
	}
	out := info
	out.Direction = ipc.DirectionOut
	if got := formatTransferEvent(ipc.EventTransferDone, out, "bob"); got != "sent pics/ to bob" {
		t.Errorf("outgoing done = %q", got)
	}
	for n, want := range map[uint64]string{0: "0 B", 1023: "1023 B", 1536: "1.5 KiB", 5 << 30: "5.0 GiB"} {
		if got := humanBytes(n); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", n, got, want)
		}
	}
	if progress(ipc.TransferInfo{}) != "-" {
		t.Error("progress of an empty transfer")
	}
}

func TestClipboardCommand(t *testing.T) {
	env := newHome(t)
	mustCLI(t, env, pass+"\n"+pass+"\n", "init")
	startDaemon(t, env)
	mustCLI(t, env, pass+"\n", "unlock")

	if out := mustCLI(t, env, "", "clipboard"); !strings.Contains(out, "unavailable") {
		t.Errorf("clipboard status = %q", out)
	}
	if r := cli(context.Background(), env, "", "clipboard", "on"); r.code == 0 || !strings.Contains(r.err, "no clipboard") {
		t.Errorf("clipboard on: exit %d, stderr %q", r.code, r.err)
	}
	if r := cli(context.Background(), env, "", "clipboard", "maybe"); r.code == 0 {
		t.Error("clipboard maybe succeeded")
	}
}

func TestFormatClipboardEvent(t *testing.T) {
	if got := formatClipboardEvent(ipc.ClipboardInfo{Direction: ipc.DirectionIn, MIME: "text/plain", Size: 12}, "bob"); got != "clipboard from bob (text, 12 B)" {
		t.Errorf("incoming = %q", got)
	}
	if got := formatClipboardEvent(ipc.ClipboardInfo{Direction: ipc.DirectionOut, MIME: "image/png", Size: 2048}, "bob"); got != "clipboard sent to bob (image, 2.0 KiB)" {
		t.Errorf("outgoing = %q", got)
	}
}

// The UI's daemon API, exercised against a real pair of daemons.
func TestUIAPIAgainstDaemons(t *testing.T) {
	a, b := newHome(t), newHome(t)
	for _, env := range []mapEnv{a, b} {
		mustCLI(t, env, pass+"\n"+pass+"\n", "init")
		startDaemon(t, env)
		mustCLI(t, env, pass+"\n", "unlock")
	}
	bAddr := listenRe.FindStringSubmatch(mustCLI(t, b, "", "status"))[1]
	inv := lastField(mustCLI(t, b, "", "invite", "--qr=false"))
	pairDone := make(chan result, 1)
	go func() {
		pairDone <- cli(context.Background(), a, "y\n", "pair", inv, "--addr", bAddr, "--alias", "bob")
	}()
	eventually(t, func() bool { return cli(context.Background(), b, "y\n", "accept", "--alias", "alice").code == 0 })
	if r := <-pairDone; r.code != 0 {
		t.Fatalf("pair failed: %s", r.err)
	}
	ctx := context.Background()
	c, err := ipc.Dial(ctx, filepath.Join(a[config.EnvHome], "run", "ghostlink.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	api := ui.NewIPCAPI(c)

	st, err := api.Status(ctx)
	if err != nil || !st.Unlocked || st.Peers != 1 {
		t.Fatalf("Status() = %+v, %v", st, err)
	}
	peers, err := api.Peers(ctx)
	if err != nil || len(peers.Trusted) != 1 || peers.Trusted[0].Alias != "bob" {
		t.Fatalf("Peers() = %+v, %v", peers, err)
	}
	if err := api.Send(ctx, "bob", "from the ui"); err != nil {
		t.Fatalf("Send() error = %v", err)
	}
	if h, err := api.History(ctx, "bob"); err != nil || len(h) != 1 || h[0].Text != "from the ui" {
		t.Fatalf("History() = %+v, %v", h, err)
	}
	if inv, err := api.Invite(ctx); err != nil || !strings.HasPrefix(inv, "ghostlink://") {
		t.Fatalf("Invite() = %q, %v", inv, err)
	}
	if tr, err := api.Transfers(ctx); err != nil || len(tr) != 0 {
		t.Fatalf("Transfers() = %+v, %v", tr, err)
	}
	src := filepath.Join(t.TempDir(), "from-tui.txt")
	if err := os.WriteFile(src, []byte("tui"), 0o644); err != nil {
		t.Fatal(err)
	}
	if info, err := api.SendFile(ctx, "bob", src); err != nil || info.Name != "from-tui.txt" {
		t.Fatalf("SendFile() = %+v, %v", info, err)
	}
	if clip, err := api.SetClipboard(ctx, nil); err != nil || clip.Available {
		t.Fatalf("SetClipboard(nil) = %+v, %v", clip, err)
	}
	if err := api.AcceptFile(ctx, "ffffffff"); err == nil {
		t.Error("AcceptFile(unknown) succeeded")
	}
	if err := api.CancelTransfer(ctx, "ffffffff"); err == nil {
		t.Error("CancelTransfer(unknown) succeeded")
	}
	if err := api.Confirm(ctx, "nobody", ipc.SASInfo{}); err == nil {
		t.Error("Confirm(unknown) succeeded")
	}
	if err := api.Reject(ctx, "nobody"); err == nil {
		t.Error("Reject(unknown) succeeded")
	}
}

func TestTUIRendersAndQuits(t *testing.T) {
	env := newHome(t)
	mustCLI(t, env, pass+"\n"+pass+"\n", "init")
	startDaemon(t, env)
	mustCLI(t, env, pass+"\n", "unlock")
	ctx, cancel := context.WithTimeout(context.Background(), waitTimeout)
	defer cancel()

	r := cli(ctx, env, "q", "tui")

	if r.code != 0 {
		t.Fatalf("tui: exit %d, stderr %q", r.code, r.err)
	}
	if !strings.Contains(r.out, "GhostLink") || !strings.Contains(r.out, "Peers") {
		t.Fatalf("tui did not render its screen:\n%q", r.out)
	}
}

func TestTUIWithoutDaemon(t *testing.T) {
	r := cli(context.Background(), newHome(t), "q", "tui")

	if r.code == 0 || !strings.Contains(r.err, "not running") {
		t.Fatalf("tui without daemon: exit %d, stderr %q", r.code, r.err)
	}
}

// recordingClipboard records what the CLI copies.
type recordingClipboard struct {
	mu     sync.Mutex
	copied []string
}

func (r *recordingClipboard) Name() string { return "recording" }
func (r *recordingClipboard) Write(_ context.Context, it clipboard.Item) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.copied = append(r.copied, string(it.Data))
	return nil
}
func (r *recordingClipboard) Watch(context.Context) (<-chan clipboard.Item, error) {
	ch := make(chan clipboard.Item)
	close(ch)
	return ch, nil
}

func TestInviteCopy(t *testing.T) {
	env := newHome(t)
	mustCLI(t, env, pass+"\n"+pass+"\n", "init")
	startDaemon(t, env)
	mustCLI(t, env, pass+"\n", "unlock")
	clip := &recordingClipboard{}

	var out, errOut lockedBuffer
	a := newApp(strings.NewReader(""), &out, &errOut, env)
	a.clipboard = func() (clipboard.Backend, error) { return clip, nil }
	code := run(context.Background(), []string{"invite", "--qr=false", "--copy"}, a)

	if code != 0 {
		t.Fatalf("invite --copy: exit %d, stderr %q", code, errOut.String())
	}
	if len(clip.copied) != 1 || clip.copied[0] != lastField(out.String()) {
		t.Fatalf("copied %q, printed %q", clip.copied, lastField(out.String()))
	}
	if !strings.Contains(errOut.String(), "copied to the clipboard") {
		t.Errorf("no confirmation: %q", errOut.String())
	}

	r := cli(context.Background(), env, "", "invite", "--qr=false", "--copy") // no clipboard here
	if r.code != 0 || !strings.Contains(r.err, "could not copy") || !strings.HasPrefix(lastField(r.out), "ghostlink://") {
		t.Fatalf("invite --copy without a clipboard: exit %d, stdout %q, stderr %q", r.code, r.out, r.err)
	}
}

func TestPairExplainsACutOffInvite(t *testing.T) {
	a, b := newHome(t), newHome(t)
	for _, env := range []mapEnv{a, b} {
		mustCLI(t, env, pass+"\n"+pass+"\n", "init")
		startDaemon(t, env)
		mustCLI(t, env, pass+"\n", "unlock")
	}
	inv := lastField(mustCLI(t, b, "", "invite", "--qr=false"))

	r := cli(context.Background(), a, "", "pair", inv[:len(inv)/2])

	if r.code == 0 || !strings.Contains(r.err, "cut off") || !strings.Contains(r.err, "--copy") {
		t.Fatalf("pair with a cut-off invite: exit %d, stderr %q", r.code, r.err)
	}
}
