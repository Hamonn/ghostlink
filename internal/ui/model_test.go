package ui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/hamonn/ghostlink/internal/ipc"
)

const (
	bobID   = "BobNodeID111111111111111111111111111111111111"
	carolID = "CarolNodeID22222222222222222222222222222222222"
)

// fakeAPI is a scripted daemon.
type fakeAPI struct {
	mu        sync.Mutex
	calls     []string
	status    ipc.StatusResult
	peers     ipc.PeersResult
	history   map[string][]ipc.ChatEntry
	transfers []ipc.TransferInfo
	clip      ipc.ClipboardStatus
	failNext  error
}

func (f *fakeAPI) record(call string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	err := f.failNext
	f.failNext = nil
	return err
}

func (f *fakeAPI) called(call string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == call {
			return true
		}
	}
	return false
}

func (f *fakeAPI) Status(context.Context) (ipc.StatusResult, error) {
	return f.status, f.record("status")
}
func (f *fakeAPI) Peers(context.Context) (ipc.PeersResult, error) { return f.peers, f.record("peers") }
func (f *fakeAPI) History(_ context.Context, peer string) ([]ipc.ChatEntry, error) {
	f.mu.Lock()
	h := f.history[peer]
	f.mu.Unlock()
	return h, f.record("history " + peer)
}
func (f *fakeAPI) Send(_ context.Context, peer, text string) error {
	if err := f.record("send " + peer + " " + text); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.history[peer] = append(f.history[peer], ipc.ChatEntry{Direction: ipc.DirectionOut, Text: text, Status: ipc.StatusPending, SentAt: time.Now()})
	return nil
}
func (f *fakeAPI) SendFile(_ context.Context, peer, path string) (ipc.TransferInfo, error) {
	return ipc.TransferInfo{ID: "cccc3333", Name: filepath.Base(path), Size: 9}, f.record("send-file " + peer + " " + path)
}
func (f *fakeAPI) Transfers(context.Context) ([]ipc.TransferInfo, error) {
	return f.transfers, f.record("transfers")
}
func (f *fakeAPI) AcceptFile(_ context.Context, id string) error {
	return f.record("accept-file " + id)
}
func (f *fakeAPI) CancelTransfer(_ context.Context, id string) error { return f.record("cancel " + id) }
func (f *fakeAPI) Confirm(_ context.Context, peer string, sas ipc.SASInfo) error {
	return f.record("confirm " + peer + " " + sas.Digits)
}
func (f *fakeAPI) Reject(_ context.Context, peer string) error { return f.record("reject " + peer) }
func (f *fakeAPI) Invite(context.Context) (string, error) {
	return "ghostlink://v1/INVITE", f.record("invite")
}
func (f *fakeAPI) SetClipboard(_ context.Context, on *bool) (ipc.ClipboardStatus, error) {
	call := "clipboard"
	if on != nil {
		f.clip.Enabled = *on
		call = "clipboard set"
	}
	return f.clip, f.record(call)
}

func newFake() *fakeAPI {
	return &fakeAPI{
		status: ipc.StatusResult{Initialized: true, Unlocked: true, NodeID: "MyNodeID", Peers: 2, Online: 1},
		peers: ipc.PeersResult{Trusted: []ipc.PeerInfo{
			{NodeID: bobID, Alias: "bob", Online: true},
			{NodeID: carolID, Alias: "carol"},
		}},
		history: map[string][]ipc.ChatEntry{bobID: {{Direction: ipc.DirectionIn, Text: "hello from bob", SentAt: time.Now()}}},
		clip:    ipc.ClipboardStatus{Available: true, Backend: "fake"},
	}
}

// drive applies msgs and runs the resulting commands until the model
// settles. Models in these tests have no event stream, so nothing blocks.
func drive(t *testing.T, m tea.Model, msgs ...tea.Msg) tea.Model {
	t.Helper()
	queue := append([]tea.Msg(nil), msgs...)
	for steps := 0; len(queue) > 0; steps++ {
		if steps > 200 {
			t.Fatal("model did not settle")
		}
		msg := queue[0]
		queue = queue[1:]
		if _, ok := msg.(tea.QuitMsg); ok {
			continue
		}
		var cmd tea.Cmd
		m, cmd = m.Update(msg)
		queue = append(queue, run(cmd)...)
	}
	return m
}

func run(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		var out []tea.Msg
		for _, c := range batch {
			out = append(out, run(c)...)
		}
		return out
	}
	if msg == nil {
		return nil
	}
	return []tea.Msg{msg}
}

func keys(s string) []tea.Msg {
	var out []tea.Msg
	for _, r := range s {
		out = append(out, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	return out
}

func key(t tea.KeyType) tea.Msg { return tea.KeyMsg{Type: t} }

func start(t *testing.T, api API) tea.Model {
	t.Helper()
	m := New(context.Background(), api, nil)
	// Each clock reading is an hour later, so the pairing dialog's guard has
	// always passed; tests of the guard install their own clock.
	auto := &clock{t: time.Unix(1000, 0)}
	m.now = func() time.Time { auto.advance(time.Hour); return auto.t }
	return drive(t, m, append([]tea.Msg{tea.WindowSizeMsg{Width: 100, Height: 40}}, run(m.Init())...)...)
}

func view(m tea.Model) string { return m.View() }

func TestStartupShowsStatusAndPeers(t *testing.T) {
	m := start(t, newFake())

	v := view(m)
	for _, want := range []string{"MyNodeID", "bob", "online", "carol", "offline", "1/2 online"} {
		if !strings.Contains(v, want) {
			t.Errorf("view lacks %q:\n%s", want, v)
		}
	}
}

func TestOpenChatAndSendMessage(t *testing.T) {
	api := newFake()
	m := start(t, api)

	m = drive(t, m, key(tea.KeyEnter)) // open chat with the selected peer (bob)
	if !strings.Contains(view(m), "hello from bob") {
		t.Fatalf("chat does not show history:\n%s", view(m))
	}
	m = drive(t, m, keys("quick hi")...) // q must type, not quit
	m = drive(t, m, key(tea.KeyEnter))

	if !api.called("send " + bobID + " quick hi") {
		t.Fatalf("send not called; calls = %v", api.calls)
	}
	if v := view(m); !strings.Contains(v, "quick hi") || !strings.Contains(v, "pending") {
		t.Errorf("sent message not shown:\n%s", v)
	}
}

func TestBackspaceEditsInput(t *testing.T) {
	api := newFake()
	m := start(t, api)
	m = drive(t, m, key(tea.KeyEnter))

	m = drive(t, m, keys("hellp")...)
	m = drive(t, m, key(tea.KeyBackspace))
	m = drive(t, m, keys("o")...)
	drive(t, m, key(tea.KeyEnter))

	if !api.called("send " + bobID + " hello") {
		t.Fatalf("calls = %v", api.calls)
	}
}

func TestNavigateToSecondPeer(t *testing.T) {
	api := newFake()
	m := start(t, api)

	drive(t, m, key(tea.KeyDown), key(tea.KeyEnter))

	if !api.called("history " + carolID) {
		t.Fatalf("carol's chat not opened; calls = %v", api.calls)
	}
}

func TestPairingModalConfirmsWithShownWords(t *testing.T) {
	for _, tt := range []struct {
		key  string
		want string
	}{{"y", "confirm " + carolID + " 123456"}, {"n", "reject " + carolID}} {
		t.Run(tt.key, func(t *testing.T) {
			api := newFake()
			m := start(t, api)
			sas := &ipc.SASInfo{Digits: "123456", Words: []string{"apple", "river", "stone", "cloud"}}

			m = drive(t, m, eventMsg{ev: ipc.Event{Kind: ipc.EventPeerPending, Peer: carolID, Remote: "10.0.0.2:4000", SAS: sas}})
			if v := view(m); !strings.Contains(v, "apple river stone cloud") || !strings.Contains(v, "123456") {
				t.Fatalf("modal does not show the SAS:\n%s", v)
			}
			m = drive(t, m, keys(tt.key)...)

			if !api.called(tt.want) {
				t.Fatalf("calls = %v, want %q", api.calls, tt.want)
			}
			if strings.Contains(view(m), "apple river") {
				t.Error("modal still open")
			}
		})
	}
}

func TestPendingPeerOpensModalFromList(t *testing.T) {
	api := newFake()
	api.peers.Pending = []ipc.PendingInfo{{NodeID: "DaveNodeID3333333333333333333333333333333333", Remote: "10.0.0.2:4000", SAS: ipc.SASInfo{Digits: "654321", Words: []string{"a", "b", "c", "d"}}}}
	m := start(t, api)

	m = drive(t, m, key(tea.KeyDown), key(tea.KeyDown), key(tea.KeyEnter))

	if !strings.Contains(view(m), "654321") {
		t.Fatalf("modal not opened for pending peer:\n%s", view(m))
	}
}

func TestTransfersAcceptAndCancel(t *testing.T) {
	api := newFake()
	api.transfers = []ipc.TransferInfo{
		{ID: "aaaa1111", Peer: bobID, Direction: ipc.DirectionIn, Name: "report.pdf", Size: 2048, State: "pending"},
		{ID: "bbbb2222", Peer: bobID, Direction: ipc.DirectionOut, Name: "photos", IsDir: true, Size: 4096, Offset: 1024, State: "active"},
	}
	m := start(t, api)

	m = drive(t, m, keys("3")...)
	if v := view(m); !strings.Contains(v, "report.pdf") || !strings.Contains(v, "photos/") || !strings.Contains(v, "25%") {
		t.Fatalf("transfers view:\n%s", v)
	}
	m = drive(t, m, keys("a")...)
	m = drive(t, m, key(tea.KeyDown))
	drive(t, m, keys("c")...)

	if !api.called("accept-file aaaa1111") || !api.called("cancel bbbb2222") {
		t.Fatalf("calls = %v", api.calls)
	}
}

func TestInviteTabShowsInvite(t *testing.T) {
	m := start(t, newFake())

	m = drive(t, m, keys("4")...)

	if !strings.Contains(view(m), "ghostlink://v1/INVITE") {
		t.Fatalf("invite not shown:\n%s", view(m))
	}
}

func TestTabKeyCyclesTabs(t *testing.T) {
	api := newFake()
	m := start(t, api)

	m = drive(t, m, key(tea.KeyTab), key(tea.KeyTab), key(tea.KeyTab))

	if !strings.Contains(view(m), "INVITE") {
		t.Fatalf("third tab press did not reach Invite:\n%s", view(m))
	}
}

func TestClipboardToggle(t *testing.T) {
	api := newFake()
	m := start(t, api)
	if !strings.Contains(view(m), "clipboard off") {
		t.Fatalf("status bar:\n%s", view(m))
	}

	m = drive(t, m, keys("C")...)

	if !api.called("clipboard set") || !strings.Contains(view(m), "clipboard on") {
		t.Fatalf("toggle failed; calls %v\n%s", api.calls, view(m))
	}
}

func TestErrorsAreShown(t *testing.T) {
	api := newFake()
	m := start(t, api)
	m = drive(t, m, key(tea.KeyEnter))
	api.failNext = errors.New("peer not found")

	m = drive(t, m, keys("x")...)
	m = drive(t, m, key(tea.KeyEnter))

	if !strings.Contains(view(m), "peer not found") {
		t.Fatalf("error not shown:\n%s", view(m))
	}
}

func TestLiveEventsRefresh(t *testing.T) {
	api := newFake()
	m := start(t, api)
	m = drive(t, m, key(tea.KeyEnter)) // chat with bob
	api.history[bobID] = append(api.history[bobID], ipc.ChatEntry{Direction: ipc.DirectionIn, Text: "second message", SentAt: time.Now()})

	m = drive(t, m, eventMsg{ev: ipc.Event{Kind: ipc.EventChatMessage, Peer: bobID, Alias: "bob", Chat: &ipc.ChatEntry{Text: "second message"}}})

	if !strings.Contains(view(m), "second message") {
		t.Fatalf("new message not shown:\n%s", view(m))
	}
	m = drive(t, m, eventMsg{ev: ipc.Event{Kind: ipc.EventTransferOffer, Peer: bobID, Alias: "bob", Transfer: &ipc.TransferInfo{Name: "x.zip", Size: 10}}})
	if !strings.Contains(view(m), "x.zip") {
		t.Fatalf("offer notice not shown:\n%s", view(m))
	}
	m = drive(t, m, eventMsg{ev: ipc.Event{Kind: ipc.EventClipboard, Peer: bobID, Alias: "bob", Clipboard: &ipc.ClipboardInfo{Direction: ipc.DirectionIn, MIME: "text/plain", Size: 5}}})
	if !strings.Contains(view(m), "clipboard from bob") {
		t.Fatalf("clipboard notice not shown:\n%s", view(m))
	}
}

func TestPeerTextIsSanitised(t *testing.T) {
	api := newFake()
	api.peers.Trusted[0].Alias = "bob\x1b]0;evil\x07"
	api.history[bobID] = []ipc.ChatEntry{{Direction: ipc.DirectionIn, Text: "clear\x1b[2J", SentAt: time.Now()}}
	m := start(t, api)

	m = drive(t, m, key(tea.KeyEnter))

	if v := view(m); strings.ContainsRune(v, 0x07) || strings.Contains(v, "\x1b[2J") || strings.Contains(v, "\x1b]0") {
		t.Fatalf("control sequences reached the screen: %q", v)
	}
}

func TestQuit(t *testing.T) {
	m := start(t, newFake())

	for _, msg := range []tea.Msg{keys("q")[0], key(tea.KeyCtrlC)} {
		_, cmd := m.Update(msg)
		if cmd == nil {
			t.Fatalf("%v: no command", msg)
		}
		if _, ok := cmd().(tea.QuitMsg); !ok {
			t.Fatalf("%v did not quit", msg)
		}
	}
}

func TestEscLeavesChatInputSoQQuits(t *testing.T) {
	m := start(t, newFake())
	m = drive(t, m, key(tea.KeyEnter), key(tea.KeyEsc))

	_, cmd := m.Update(keys("q")[0])

	if cmd == nil {
		t.Fatal("q after esc did nothing")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("q after esc did not quit")
	}
}

func TestEventsChannelDrivesUpdates(t *testing.T) {
	events := make(chan ipc.Event, 1)
	m := New(context.Background(), newFake(), events)
	events <- ipc.Event{Kind: ipc.EventPeerAuthenticated, Peer: bobID}

	msg := m.waitEvent()()

	if ev, ok := msg.(eventMsg); !ok || ev.ev.Peer != bobID {
		t.Fatalf("waitEvent() = %#v", msg)
	}
	close(events)
	if _, ok := m.waitEvent()().(eventsClosedMsg); !ok {
		t.Fatal("closed stream not reported")
	}
	m2 := drive(t, New(context.Background(), newFake(), nil), eventsClosedMsg{})
	if !strings.Contains(view(m2), "DISCONNECTED") {
		t.Fatalf("lost daemon not shown:\n%s", view(m2))
	}
}

func TestPrintable(t *testing.T) {
	// U+202E (RIGHT-TO-LEFT OVERRIDE) and U+FFFD as UTF-8 bytes.
	if got := Printable("ok\nline\x1b[2J\xe2\x80\xae"); got != "ok\nline\xef\xbf\xbd[2J\xef\xbf\xbd" {
		t.Fatalf("Printable() = %q", got)
	}
}

// clock is a controllable time source.
type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func withClock(m tea.Model, c *clock) tea.Model {
	mm := m.(Model)
	mm.now = c.now
	return mm
}

func pendingEvent(peer, digits string) tea.Msg {
	return eventMsg{ev: ipc.Event{Kind: ipc.EventPeerPending, Peer: peer, Remote: "10.0.0.2:4000",
		SAS: &ipc.SASInfo{Digits: digits, Words: []string{"apple", "river", "stone", "cloud"}}}}
}

func TestModalIgnoresKeysTypedBeforeItCouldBeRead(t *testing.T) {
	api := newFake()
	c := &clock{t: time.Unix(1000, 0)}
	m := withClock(start(t, api), c)
	m = drive(t, m, key(tea.KeyEnter)) // typing in chat with bob

	m = drive(t, m, pendingEvent(carolID, "123456"))
	m = drive(t, m, keys("y")...) // the user was mid-word
	c.advance(time.Second)
	m = drive(t, m, keys("y")...) // still typing: the guard restarts
	if api.called("confirm " + carolID + " 123456") {
		t.Fatal("a keystroke typed while the dialog appeared confirmed pairing")
	}
	c.advance(2 * modalGuard)
	drive(t, m, keys("y")...)

	if !api.called("confirm " + carolID + " 123456") {
		t.Fatalf("deliberate confirmation ignored; calls = %v", api.calls)
	}
}

func TestSecondPairingRequestIsQueued(t *testing.T) {
	api := newFake()
	c := &clock{t: time.Unix(1000, 0)}
	m := withClock(start(t, api), c)

	m = drive(t, m, pendingEvent(carolID, "111111"), pendingEvent(bobID, "222222"))
	if !strings.Contains(view(m), "111111") || !strings.Contains(view(m), "1 more") {
		t.Fatalf("first request or queue hint missing:\n%s", view(m))
	}
	c.advance(2 * modalGuard)
	m = drive(t, m, keys("n")...)

	if !strings.Contains(view(m), "222222") {
		t.Fatalf("queued request not shown next:\n%s", view(m))
	}
}

func TestTransferSelectionFollowsTheTransferNotThePosition(t *testing.T) {
	api := newFake()
	a := ipc.TransferInfo{ID: "aaaa1111", Peer: bobID, Direction: ipc.DirectionIn, Name: "a.bin", Size: 1, State: "pending"}
	b := ipc.TransferInfo{ID: "bbbb2222", Peer: bobID, Direction: ipc.DirectionIn, Name: "b.bin", Size: 1, State: "pending"}
	api.transfers = []ipc.TransferInfo{a, b}
	m := start(t, api)
	m = drive(t, m, keys("3")...)
	m = drive(t, m, key(tea.KeyDown)) // select b

	m = drive(t, m, transfersMsg{items: []ipc.TransferInfo{b, a}, issued: time.Now()}) // daemon returns another order
	drive(t, m, keys("a")...)

	if !api.called("accept-file bbbb2222") || api.called("accept-file aaaa1111") {
		t.Fatalf("accepted the wrong transfer; calls = %v", api.calls)
	}
}

func TestPeerSelectionFollowsThePeer(t *testing.T) {
	api := newFake()
	m := start(t, api)
	m = drive(t, m, key(tea.KeyDown)) // carol

	swapped := ipc.PeersResult{Trusted: []ipc.PeerInfo{api.peers.Trusted[1], api.peers.Trusted[0]}}
	m = drive(t, m, peersMsg{res: swapped, issued: time.Now()})
	drive(t, m, key(tea.KeyEnter))

	if !api.called("history " + carolID) {
		t.Fatalf("opened the wrong chat; calls = %v", api.calls)
	}
}

func TestStaleResultsAreIgnored(t *testing.T) {
	api := newFake()
	m := start(t, api)
	newer := ipc.PeersResult{Trusted: []ipc.PeerInfo{{NodeID: bobID, Alias: "bob", Online: true}}}
	older := ipc.PeersResult{Trusted: []ipc.PeerInfo{{NodeID: bobID, Alias: "bob", Online: false}}}
	now := time.Now()

	m = drive(t, m, peersMsg{res: newer, issued: now}, peersMsg{res: older, issued: now.Add(-time.Second)})

	if strings.Contains(view(m), "offline") {
		t.Fatalf("an older snapshot overwrote a newer one:\n%s", view(m))
	}
}

func TestPeerTextCannotForgeLines(t *testing.T) {
	api := newFake()
	api.peers.Trusted[0].Alias = "bob\nfake line"
	api.history[bobID] = []ipc.ChatEntry{{Direction: ipc.DirectionIn, Text: "hi\n12:00  me:   I agree", SentAt: time.Now()}}
	m := start(t, api)

	m = drive(t, m, key(tea.KeyEnter))

	for _, line := range strings.Split(view(m), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "12:00  me:") || strings.HasPrefix(line, "fake line") {
			t.Fatalf("peer text produced a forged line %q:\n%s", line, view(m))
		}
	}
}

func TestInputDropsControlsAndAltKeys(t *testing.T) {
	api := newFake()
	m := start(t, api)
	m = drive(t, m, key(tea.KeyEnter))

	m = drive(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a\x1b[2Jb\nc")})
	m = drive(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x"), Alt: true})
	drive(t, m, key(tea.KeyEnter))

	if !api.called("send " + bobID + " a[2Jb c") {
		t.Fatalf("calls = %v", api.calls)
	}
}

func TestFailedSendKeepsTheDraft(t *testing.T) {
	api := newFake()
	m := start(t, api)
	m = drive(t, m, key(tea.KeyEnter))
	api.failNext = errors.New("daemon is locked")

	m = drive(t, m, keys("keep me")...)
	m = drive(t, m, key(tea.KeyEnter))

	if !strings.Contains(view(m), "> keep me") {
		t.Fatalf("draft lost after a failed send:\n%s", view(m))
	}
}

func TestDisconnectedBannerAndDisabledActions(t *testing.T) {
	api := newFake()
	m := start(t, api)

	m = drive(t, m, eventsClosedMsg{}, errMsg{errors.New("later error")})
	m = drive(t, m, keys("C")...)

	if !strings.Contains(view(m), "DISCONNECTED") {
		t.Fatalf("no banner:\n%s", view(m))
	}
	if api.called("clipboard set") {
		t.Fatal("action sent to a daemon that is gone")
	}
}

func TestSmallTerminalHidesQR(t *testing.T) {
	m := start(t, newFake())
	m = drive(t, m, tea.WindowSizeMsg{Width: 30, Height: 10}, keys("4")[0])

	v := view(m)
	if !strings.Contains(v, "too small") || !strings.Contains(v, "ghostlink://v1/INVITE") {
		t.Fatalf("small terminal view:\n%s", v)
	}
}

func TestShortIsSafeAndRuneAware(t *testing.T) {
	if got := short("\x1b[2Jaaaaaaaaaaaaaaaa"); strings.ContainsRune(got, 0x1b) {
		t.Fatalf("short() kept a control: %q", got)
	}
	if got := short("ЖЖЖЖЖЖЖЖЖЖЖЖЖЖ"); got != "ЖЖЖЖЖЖЖЖЖЖЖЖ" {
		t.Fatalf("short() = %q", got)
	}
}

func TestSendFileFromChat(t *testing.T) {
	api := newFake()
	m := start(t, api)
	m = drive(t, m, key(tea.KeyEnter), key(tea.KeyEsc)) // chat with bob, stop typing

	m = drive(t, m, keys("f")...)
	if !strings.Contains(view(m), "file>") {
		t.Fatalf("no path prompt:\n%s", view(m))
	}
	m = drive(t, m, keys("/tmp/report.pdf")...)
	m = drive(t, m, key(tea.KeyEnter))

	want, _ := filepath.Abs("/tmp/report.pdf") // D:\tmp\report.pdf on Windows
	if !api.called("send-file " + bobID + " " + want) {
		t.Fatalf("calls = %v", api.calls)
	}
	if !strings.Contains(view(m), "report.pdf") || strings.Contains(view(m), "file>") {
		t.Errorf("after sending:\n%s", view(m))
	}
}

func TestSendFileExpandsHomeAndRelativePaths(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory")
	}
	wd, _ := os.Getwd()
	for _, tt := range []struct{ typed, want string }{
		{"~/notes.txt", filepath.Join(home, "notes.txt")},
		{"rel/x.bin", filepath.Join(wd, "rel/x.bin")},
	} {
		api := newFake()
		m := start(t, api)
		m = drive(t, m, key(tea.KeyEnter), key(tea.KeyEsc), keys("f")[0])
		m = drive(t, m, keys(tt.typed)...)
		drive(t, m, key(tea.KeyEnter))

		if !api.called("send-file " + bobID + " " + tt.want) {
			t.Errorf("%q: calls = %v, want %q", tt.typed, api.calls, tt.want)
		}
	}
}

func TestSendFilePromptCanBeCancelledAndShowsErrors(t *testing.T) {
	api := newFake()
	m := start(t, api)
	m = drive(t, m, key(tea.KeyEnter), key(tea.KeyEsc), keys("f")[0])

	m = drive(t, m, keys("/x")...)
	m = drive(t, m, key(tea.KeyEsc))
	if strings.Contains(view(m), "file>") || api.called("send-file "+bobID+" /x") {
		t.Fatalf("Esc did not cancel:\n%s", view(m))
	}

	m = drive(t, m, keys("f")...)
	api.failNext = errors.New("no such file")
	m = drive(t, m, keys("/missing")...)
	m = drive(t, m, key(tea.KeyEnter))
	if !strings.Contains(view(m), "no such file") {
		t.Fatalf("error not shown:\n%s", view(m))
	}
}
