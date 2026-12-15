package ui

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/mdp/qrterminal/v3"

	"github.com/hamonn/ghostlink/internal/ipc"
)

type tab int

const (
	tabPeers tab = iota
	tabChat
	tabTransfers
	tabInvite
	tabCount
)

var tabNames = [tabCount]string{"1 Peers", "2 Chat", "3 Transfers", "4 Invite"}

const (
	// maxInput bounds the chat input line (the daemon caps messages anyway).
	maxInput = 4096
	// modalGuard: a pairing dialog that pops up on its own ignores keys until
	// the user has stopped typing for this long, so keystrokes meant for
	// something else cannot confirm a pairing whose words were never read.
	modalGuard = 1500 * time.Millisecond
)

// Model is the UI state. It is a value: Update returns the next state.
type Model struct {
	ctx    context.Context
	api    API
	events <-chan ipc.Event
	now    func() time.Time

	tab           tab
	width, height int

	status ipc.StatusResult
	clip   ipc.ClipboardStatus
	peers  ipc.PeersResult
	selID  string // selected peer (NodeID), stable across refreshes

	chatPeer, chatName string
	history            []ipc.ChatEntry
	input              []rune
	draft              string // last sent text, restored if sending fails
	typing             bool
	pathMode           bool // typing the path of a file to send in this chat
	pathInput          []rune

	transfers []ipc.TransferInfo
	tselID    string // selected transfer, stable across refreshes

	invite, qr string

	modal      *ipc.PendingInfo     // a device waiting for us to compare words
	queue      []ipc.PendingInfo    // further pairing requests
	guardUntil time.Time            // modal keys ignored until then
	seen       map[string]time.Time // newest applied snapshot per kind

	notice       string
	disconnected bool
}

// New returns the UI for api; events (may be nil) is the daemon's stream.
func New(ctx context.Context, api API, events <-chan ipc.Event) Model {
	return Model{ctx: ctx, api: api, events: events, now: time.Now, seen: map[string]time.Time{}}
}

// Messages produced by commands. Snapshots carry the time their request was
// issued, so a slow, older answer cannot overwrite a newer one.
type (
	statusMsg struct {
		res    ipc.StatusResult
		issued time.Time
	}
	peersMsg struct {
		res    ipc.PeersResult
		issued time.Time
	}
	transfersMsg struct {
		items  []ipc.TransferInfo
		issued time.Time
	}
	historyMsg struct {
		peer    string
		entries []ipc.ChatEntry
		issued  time.Time
	}
	clipMsg         ipc.ClipboardStatus
	inviteMsg       struct{ invite, qr string }
	errMsg          struct{ err error }
	eventMsg        struct{ ev ipc.Event }
	eventsClosedMsg struct{}
	doneMsg         struct {
		notice string
		sent   bool // a chat message went out: drop the saved draft
		then   []tea.Cmd
	}
)

// Init loads the initial state and starts listening for events.
func (m Model) Init() tea.Cmd {
	return tea.Batch(m.loadStatus(), m.loadPeers(), m.loadTransfers(), m.loadClipboard(nil), m.waitEvent())
}

func (m Model) waitEvent() tea.Cmd {
	if m.events == nil {
		return nil
	}
	events := m.events
	return func() tea.Msg {
		ev, ok := <-events
		if !ok {
			return eventsClosedMsg{}
		}
		return eventMsg{ev}
	}
}

func (m Model) loadStatus() tea.Cmd {
	issued := time.Now()
	return func() tea.Msg {
		st, err := m.api.Status(m.ctx)
		if err != nil {
			return errMsg{err}
		}
		return statusMsg{st, issued}
	}
}

func (m Model) loadPeers() tea.Cmd {
	issued := time.Now()
	return func() tea.Msg {
		p, err := m.api.Peers(m.ctx)
		if err != nil {
			return errMsg{err}
		}
		return peersMsg{p, issued}
	}
}

func (m Model) loadTransfers() tea.Cmd {
	issued := time.Now()
	return func() tea.Msg {
		t, err := m.api.Transfers(m.ctx)
		if err != nil {
			return errMsg{err}
		}
		return transfersMsg{t, issued}
	}
}

func (m Model) loadClipboard(on *bool) tea.Cmd {
	return func() tea.Msg {
		st, err := m.api.SetClipboard(m.ctx, on)
		if err != nil {
			return errMsg{err}
		}
		return clipMsg(st)
	}
}

func (m Model) loadHistory(peer string) tea.Cmd {
	issued := time.Now()
	return func() tea.Msg {
		h, err := m.api.History(m.ctx, peer)
		if err != nil {
			return errMsg{err}
		}
		return historyMsg{peer, h, issued}
	}
}

func (m Model) loadInvite() tea.Cmd {
	return func() tea.Msg {
		inv, err := m.api.Invite(m.ctx)
		if err != nil {
			return errMsg{err}
		}
		var qr bytes.Buffer
		qrterminal.GenerateHalfBlock(inv, qrterminal.L, &qr)
		return inviteMsg{invite: inv, qr: qr.String()}
	}
}

// act runs an action and, on success, shows notice and runs then.
func (m Model) act(fn func() error, notice string, then ...tea.Cmd) tea.Cmd {
	return func() tea.Msg {
		if err := fn(); err != nil {
			return errMsg{err}
		}
		return doneMsg{notice: notice, then: then}
	}
}

// fresh records a snapshot of kind issued at t, reporting false if a newer
// one was already applied.
func (m Model) fresh(kind string, t time.Time) bool {
	if t.Before(m.seen[kind]) {
		return false
	}
	m.seen[kind] = t
	return true
}

// Update handles a message.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.KeyMsg:
		return m.key(msg)
	case statusMsg:
		if m.fresh("status", msg.issued) {
			m.status = msg.res
		}
	case peersMsg:
		if m.fresh("peers", msg.issued) {
			m.peers = msg.res
			slices.SortFunc(m.peers.Pending, func(a, b ipc.PendingInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
		}
	case transfersMsg:
		if m.fresh("transfers", msg.issued) {
			m.transfers = slices.Clone(msg.items)
			slices.SortFunc(m.transfers, func(a, b ipc.TransferInfo) int { return strings.Compare(a.ID, b.ID) })
		}
	case clipMsg:
		m.clip = ipc.ClipboardStatus(msg)
	case historyMsg:
		if msg.peer == m.chatPeer && m.fresh("history", msg.issued) {
			m.history = msg.entries
		}
	case inviteMsg:
		m.invite, m.qr = msg.invite, msg.qr
	case errMsg:
		m.notice = "error: " + Inline(msg.err.Error())
		if m.draft != "" && len(m.input) == 0 { // the send failed: give the text back
			m.input, m.draft = []rune(m.draft), ""
		}
	case doneMsg:
		m.notice = msg.notice
		if msg.sent {
			m.draft = ""
		}
		return m, tea.Batch(msg.then...)
	case eventMsg:
		return m.event(msg.ev)
	case eventsClosedMsg:
		m.disconnected = true
	}
	return m, nil
}

func (m Model) key(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	if k.Type == tea.KeyCtrlC {
		return m, tea.Quit
	}
	if m.modal != nil {
		return m.modalKey(k)
	}
	if m.pathMode {
		return m.pathKey(k)
	}
	if m.typing {
		return m.inputKey(k)
	}
	switch k.String() {
	case "q":
		return m, tea.Quit
	case "1", "2", "3", "4":
		return m.switchTab(tab(k.String()[0] - '1'))
	case "tab":
		return m.switchTab((m.tab + 1) % tabCount)
	}
	if m.disconnected { // nothing to act on any more
		return m, nil
	}
	if k.String() == "C" {
		return m.toggleClipboard()
	}
	switch m.tab {
	case tabPeers:
		return m.peersKey(k)
	case tabChat:
		switch {
		case k.Type == tea.KeyEnter || k.String() == "i":
			m.typing = m.chatPeer != ""
		case k.String() == "f":
			m.pathMode = m.chatPeer != ""
		}
	case tabTransfers:
		return m.transfersKey(k)
	}
	return m, nil
}

func (m Model) switchTab(t tab) (tea.Model, tea.Cmd) {
	m.tab = t
	if m.disconnected {
		return m, nil
	}
	switch t {
	case tabInvite:
		if m.invite == "" {
			return m, m.loadInvite()
		}
	case tabTransfers:
		return m, m.loadTransfers()
	}
	return m, nil
}

func (m Model) toggleClipboard() (tea.Model, tea.Cmd) {
	if !m.clip.Available {
		m.notice = "clipboard sync is unavailable on this system"
		return m, nil
	}
	on := !m.clip.Enabled
	return m, m.loadClipboard(&on)
}

// peerIDs lists the peers screen's rows in display order.
func (m Model) peerIDs() []string {
	ids := make([]string, 0, len(m.peers.Trusted)+len(m.peers.Pending))
	for _, p := range m.peers.Trusted {
		ids = append(ids, p.NodeID)
	}
	for _, p := range m.peers.Pending {
		ids = append(ids, p.NodeID)
	}
	return ids
}

// selected returns the index of id in ids, or 0.
func selected(ids []string, id string) int {
	return max(slices.Index(ids, id), 0)
}

func move(ids []string, cur string, delta int) string {
	if len(ids) == 0 {
		return ""
	}
	i := min(max(selected(ids, cur)+delta, 0), len(ids)-1)
	return ids[i]
}

func (m Model) peersKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	ids := m.peerIDs()
	switch k.String() {
	case "up", "k":
		m.selID = move(ids, m.selID, -1)
	case "down", "j":
		m.selID = move(ids, m.selID, +1)
	case "enter":
		if len(ids) == 0 {
			return m, nil
		}
		i := selected(ids, m.selID)
		if i < len(m.peers.Trusted) {
			p := m.peers.Trusted[i]
			return m.openChat(p.NodeID, displayName(p.Alias, p.NodeID))
		}
		p := m.peers.Pending[i-len(m.peers.Trusted)]
		m.modal = &p // opened deliberately: no guard needed
	}
	return m, nil
}

func (m Model) openChat(peer, name string) (tea.Model, tea.Cmd) {
	m.tab, m.chatPeer, m.chatName = tabChat, peer, name
	m.history, m.input, m.typing = nil, nil, true
	return m, m.loadHistory(peer)
}

func (m Model) inputKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch k.Type {
	case tea.KeyEsc:
		m.typing = false
	case tea.KeyBackspace:
		if len(m.input) > 0 {
			m.input = m.input[:len(m.input)-1]
		}
	case tea.KeySpace:
		m.input = appendInput(m.input, ' ')
	case tea.KeyRunes:
		if k.Alt { // Alt+key is a shortcut, not text
			return m, nil
		}
		for _, r := range k.Runes {
			m.input = appendInput(m.input, r)
		}
	case tea.KeyEnter:
		text := strings.TrimSpace(string(m.input))
		if text == "" || m.disconnected {
			return m, nil
		}
		m.input, m.draft = nil, text
		peer := m.chatPeer
		send := func() tea.Msg {
			if err := m.api.Send(m.ctx, peer, text); err != nil {
				return errMsg{err}
			}
			return doneMsg{sent: true, then: []tea.Cmd{m.loadHistory(peer)}}
		}
		return m, send
	}
	return m, nil
}

// pathKey edits the path of a file to send to the current chat peer.
func (m Model) pathKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch k.Type {
	case tea.KeyEsc:
		m.pathMode, m.pathInput = false, nil
	case tea.KeyBackspace:
		if len(m.pathInput) > 0 {
			m.pathInput = m.pathInput[:len(m.pathInput)-1]
		}
	case tea.KeySpace:
		m.pathInput = appendInput(m.pathInput, ' ')
	case tea.KeyRunes:
		if !k.Alt {
			for _, r := range k.Runes {
				m.pathInput = appendInput(m.pathInput, r)
			}
		}
	case tea.KeyEnter:
		path, err := expandPath(string(m.pathInput))
		if err != nil || path == "" || m.disconnected {
			return m, nil
		}
		m.pathMode, m.pathInput = false, nil
		peer, name := m.chatPeer, m.chatName
		return m, func() tea.Msg {
			info, err := m.api.SendFile(m.ctx, peer, path)
			if err != nil {
				return errMsg{err}
			}
			return doneMsg{
				notice: fmt.Sprintf("queued %s (%s) for %s: progress on tab 3", transferName(info), humanBytes(info.Size), name),
				then:   []tea.Cmd{m.loadTransfers()},
			}
		}
	}
	return m, nil
}

// expandPath resolves "~" to the home directory and makes the path absolute
// (relative to where the UI was started), as the daemon requires.
func expandPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		p = filepath.Join(home, strings.TrimPrefix(p, "~"))
	}
	return filepath.Abs(p)
}

// appendInput adds r to the line, turning line breaks and tabs into spaces
// and dropping other control characters (e.g. from a paste).
func appendInput(in []rune, r rune) []rune {
	switch {
	case len(in) >= maxInput:
		return in
	case r == '\n' || r == '\r' || r == '\t':
		r = ' '
	case unicode.IsControl(r) || isBidiControl(r):
		return in
	}
	return append(in, r)
}

func (m Model) transferIDs() []string {
	ids := make([]string, len(m.transfers))
	for i, t := range m.transfers {
		ids[i] = t.ID
	}
	return ids
}

func (m Model) transfersKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	ids := m.transferIDs()
	if len(ids) == 0 {
		return m, nil
	}
	id := ids[selected(ids, m.tselID)] // acts on the highlighted transfer
	switch k.String() {
	case "up", "k":
		m.tselID = move(ids, m.tselID, -1)
	case "down", "j":
		m.tselID = move(ids, m.tselID, +1)
	case "a":
		return m, m.act(func() error { return m.api.AcceptFile(m.ctx, id) }, "accepted", m.loadTransfers())
	case "c", "x":
		return m, m.act(func() error { return m.api.CancelTransfer(m.ctx, id) }, "cancelled", m.loadTransfers())
	}
	return m, nil
}

func (m Model) modalKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	if now := m.now(); now.Before(m.guardUntil) {
		m.guardUntil = now.Add(modalGuard) // still typing: keep waiting for a pause
		return m, nil
	}
	p := *m.modal
	switch k.String() {
	case "y":
		m = m.nextModal()
		return m, m.act(func() error { return m.api.Confirm(m.ctx, p.NodeID, p.SAS) },
			"confirmed; waiting for the other device", m.loadPeers())
	case "n":
		m = m.nextModal()
		return m, m.act(func() error { return m.api.Reject(m.ctx, p.NodeID) }, "pairing rejected", m.loadPeers())
	case "esc":
		m = m.nextModal()
	}
	return m, nil
}

// nextModal closes the dialog and shows the next queued request, guarded.
func (m Model) nextModal() Model {
	m.modal = nil
	if len(m.queue) > 0 {
		next := m.queue[0]
		m.queue = slices.Clone(m.queue[1:])
		m.modal, m.guardUntil = &next, m.now().Add(modalGuard)
	}
	return m
}

// event reacts to a daemon event and keeps listening.
func (m Model) event(ev ipc.Event) (tea.Model, tea.Cmd) {
	cmds := []tea.Cmd{m.waitEvent()}
	who := displayName(ev.Alias, ev.Peer)
	switch ev.Kind {
	case ipc.EventPeerPending:
		if ev.SAS != nil {
			m = m.requestPairing(ipc.PendingInfo{NodeID: ev.Peer, Remote: ev.Remote, SAS: *ev.SAS})
		}
		cmds = append(cmds, m.loadPeers())
	case ipc.EventUnlocked:
		cmds = append(cmds, m.loadPeers(), m.loadStatus(), m.loadTransfers(), m.loadClipboard(nil))
	case ipc.EventPeerAuthenticated, ipc.EventPeerDisconnected:
		cmds = append(cmds, m.loadPeers(), m.loadStatus())
		if ev.Kind == ipc.EventPeerAuthenticated {
			m.notice = who + " connected"
		}
	case ipc.EventChatMessage, ipc.EventChatStatus:
		if ev.Peer == m.chatPeer {
			cmds = append(cmds, m.loadHistory(ev.Peer))
		} else if ev.Kind == ipc.EventChatMessage {
			m.notice = "new message from " + who
		}
	case ipc.EventTransferOffer, ipc.EventTransferProgress, ipc.EventTransferDone,
		ipc.EventTransferFailed, ipc.EventTransferCancelled:
		cmds = append(cmds, m.loadTransfers())
		if ev.Transfer != nil && ev.Kind != ipc.EventTransferProgress {
			m.notice = transferNotice(ev.Kind, *ev.Transfer, who)
		}
	case ipc.EventClipboard:
		if c := ev.Clipboard; c != nil && c.Direction == ipc.DirectionIn {
			m.notice = fmt.Sprintf("clipboard from %s (%s)", who, humanBytes(uint64(max(c.Size, 0))))
		}
	}
	return m, tea.Batch(cmds...)
}

// requestPairing shows a pairing request (guarded), or queues it.
func (m Model) requestPairing(p ipc.PendingInfo) Model {
	if m.modal == nil {
		m.modal, m.guardUntil = &p, m.now().Add(modalGuard)
		return m
	}
	if m.modal.NodeID == p.NodeID || slices.ContainsFunc(m.queue, func(q ipc.PendingInfo) bool { return q.NodeID == p.NodeID }) {
		return m
	}
	m.queue = append(slices.Clone(m.queue), p)
	return m
}

func transferNotice(kind ipc.EventKind, t ipc.TransferInfo, who string) string {
	name := transferName(t)
	switch kind {
	case ipc.EventTransferOffer:
		return fmt.Sprintf("%s offers %s (%s): press 3, then a to accept", who, name, humanBytes(t.Size))
	case ipc.EventTransferDone:
		if t.Direction == ipc.DirectionIn {
			return "received " + name + ": " + Inline(t.Path)
		}
		return "sent " + name + " to " + who
	case ipc.EventTransferFailed:
		return name + " failed: " + Inline(t.Reason)
	}
	return name + " cancelled"
}

func displayName(alias, id string) string {
	if alias != "" {
		return Inline(alias)
	}
	return short(id)
}

func transferName(t ipc.TransferInfo) string {
	if t.IsDir {
		return Inline(t.Name) + "/"
	}
	return Inline(t.Name)
}
