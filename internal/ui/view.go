package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/hamonn/ghostlink/internal/ipc"
)

var (
	titleStyle  = lipgloss.NewStyle().Bold(true)
	activeTab   = lipgloss.NewStyle().Bold(true).Reverse(true).Padding(0, 1)
	inactiveTab = lipgloss.NewStyle().Padding(0, 1)
	dimStyle    = lipgloss.NewStyle().Faint(true)
	alertStyle  = lipgloss.NewStyle().Bold(true).Reverse(true)
	modalStyle  = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(1, 2)
)

// chromeRows is the screen height used by header, tabs, help and notice.
const chromeRows = 8

// View renders the UI.
func (m Model) View() string {
	var b strings.Builder
	b.WriteString(m.header())
	b.WriteString("\n")
	b.WriteString(m.tabs())
	b.WriteString("\n\n")
	if m.modal != nil {
		b.WriteString(m.modalView())
	} else {
		switch m.tab {
		case tabPeers:
			b.WriteString(m.peersView())
		case tabChat:
			b.WriteString(m.chatView())
		case tabTransfers:
			b.WriteString(m.transfersView())
		case tabInvite:
			b.WriteString(m.inviteView())
		}
	}
	b.WriteString("\n\n")
	b.WriteString(dimStyle.Render(m.help()))
	if m.notice != "" {
		b.WriteString("\n" + m.notice)
	}
	return b.String()
}

func (m Model) header() string {
	if m.disconnected {
		return alertStyle.Render(" DISCONNECTED from the daemon: press q to quit ")
	}
	clip := "clipboard n/a"
	if m.clip.Available {
		clip = "clipboard off"
		if m.clip.Enabled {
			clip = "clipboard on"
		}
	}
	node := "locked"
	if m.status.Unlocked {
		node = short(m.status.NodeID)
	}
	return fmt.Sprintf("%s  %s · %d/%d online · %s",
		titleStyle.Render("GhostLink"), node, m.status.Online, m.status.Peers, clip)
}

func (m Model) tabs() string {
	parts := make([]string, 0, tabCount)
	for i, name := range tabNames {
		if tab(i) == m.tab {
			parts = append(parts, activeTab.Render(name))
		} else {
			parts = append(parts, inactiveTab.Render(name))
		}
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, parts...)
}

func cursor(selected bool) string {
	if selected {
		return "› "
	}
	return "  "
}

// pad left-aligns s in a column of n cells (display width, not runes).
func pad(s string, n int) string {
	return lipgloss.NewStyle().Width(n).MaxWidth(n).Render(s)
}

func (m Model) peersView() string {
	ids := m.peerIDs()
	if len(ids) == 0 {
		return "No peers yet. Show your invite (press 4) and run `ghostlink pair` on the other device."
	}
	sel := selected(ids, m.selID)
	var b strings.Builder
	for i, p := range m.peers.Trusted {
		state := "○ offline"
		if p.Online {
			state = "● online "
		}
		fmt.Fprintf(&b, "%s%s  %s %s\n", cursor(i == sel), state, pad(displayName(p.Alias, p.NodeID), 16), short(p.NodeID))
	}
	for i, p := range m.peers.Pending {
		j := len(m.peers.Trusted) + i
		fmt.Fprintf(&b, "%s◌ pending  %s from %s; Enter to compare words\n", cursor(j == sel), pad(short(p.NodeID), 16), Inline(p.Remote))
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m Model) chatView() string {
	if m.chatPeer == "" {
		return "Pick a peer on the Peers tab (press 1) and press Enter."
	}
	width := m.width
	if width <= 0 {
		width = 80
	}
	wrap := lipgloss.NewStyle().Width(width)
	var rows []string
	for _, e := range m.history {
		label := "them: "
		suffix := ""
		if e.Direction == ipc.DirectionOut {
			label = "me:   "
			if e.Status != ipc.StatusDelivered {
				suffix = "  [" + e.Status + "]"
			}
		}
		// Continuation lines are indented under a bar, so a message cannot
		// fake a line that looks like the UI's own.
		lines := strings.Split(Printable(e.Text), "\n")
		for i := 1; i < len(lines); i++ {
			lines[i] = "             │ " + lines[i]
		}
		text := e.SentAt.Local().Format("15:04") + "  " + label + strings.Join(lines, "\n") + dimStyle.Render(suffix)
		rows = append(rows, strings.Split(wrap.Render(text), "\n")...)
	}
	if room := m.height - chromeRows - 4; room > 0 && len(rows) > room {
		rows = rows[len(rows)-room:]
	}
	prompt := "> " + Inline(string(m.input))
	switch {
	case m.pathMode:
		prompt = "file> " + Inline(string(m.pathInput)) + "█"
	case m.typing:
		prompt += "█"
	default:
		prompt = dimStyle.Render(prompt + " (Enter to type, f to send a file)")
	}
	return "Chat with " + m.chatName + "\n\n" + strings.Join(rows, "\n") + "\n\n" + prompt
}

func (m Model) transfersView() string {
	if len(m.transfers) == 0 {
		return "No transfers. Send with `ghostlink send <peer> <path>`."
	}
	sel := selected(m.transferIDs(), m.tselID)
	var b strings.Builder
	for i, t := range m.transfers {
		dir := "↓"
		if t.Direction == ipc.DirectionOut {
			dir = "↑"
		}
		progress := "-"
		if t.Size > 0 {
			progress = fmt.Sprintf("%d%%", min(t.Offset, t.Size)*100/t.Size)
		}
		state := Inline(t.State)
		if t.Reason != "" {
			state += " (" + Inline(t.Reason) + ")"
		}
		fmt.Fprintf(&b, "%s%s %s %s %5s of %-10s %s\n", cursor(i == sel), dir,
			pad(transferName(t), 24), pad(state, 10), progress, humanBytes(t.Size), short(t.Peer))
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m Model) inviteView() string {
	if m.invite == "" {
		return "Loading invite…"
	}
	intro := "Scan or copy this invite on the other device, then run `ghostlink pair <invite>` there:\n\n"
	qrWidth, qrHeight := lipgloss.Width(m.qr), lipgloss.Height(m.qr)
	if m.width > 0 && (qrWidth > m.width || qrHeight+chromeRows+4 > m.height) {
		return intro + "(terminal too small for the QR code: enlarge it, or copy the text below)\n\n" + m.invite
	}
	return intro + m.qr + "\n" + m.invite
}

func (m Model) modalView() string {
	p := m.modal
	body := fmt.Sprintf("Pairing request from %s (%s)\n\nCompare these words with the other device:\n\n    %s\n    %s\n\ny = they match    n = they don't    esc = decide later",
		short(p.NodeID), Inline(p.Remote), Inline(strings.Join(p.SAS.Words, " ")), Inline(p.SAS.Digits))
	if n := len(m.queue); n > 0 {
		body += fmt.Sprintf("\n\n%d more pairing request(s) waiting", n)
	}
	return modalStyle.Render(body)
}

func (m Model) help() string {
	switch {
	case m.modal != nil:
		return "y confirm · n reject · esc later"
	case m.pathMode:
		return "type a file or folder path (~ = home) · Enter send · Esc cancel"
	case m.typing:
		return "Enter send · Esc stop typing · Ctrl+C quit"
	}
	common := "1-4/Tab switch · C clipboard · q quit"
	switch m.tab {
	case tabPeers:
		return "↑/↓ select · Enter chat or pair · " + common
	case tabTransfers:
		return "↑/↓ select · a accept · c cancel · " + common
	case tabChat:
		return "Enter type · f send file · " + common
	}
	return common
}
