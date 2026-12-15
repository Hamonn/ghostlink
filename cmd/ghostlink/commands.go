package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/mdp/qrterminal/v3"
	"github.com/spf13/cobra"

	"github.com/hamonn/ghostlink/internal/config"
	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/daemon"
	"github.com/hamonn/ghostlink/internal/ipc"
	"github.com/hamonn/ghostlink/internal/ui"
)

// pairWait bounds how long `pair` waits for the other side to confirm. It
// matches the transport's verify timeout, after which the session drops.
const pairWait = 60 * time.Second

func newRootCmd(a *app) *cobra.Command {
	root := &cobra.Command{
		Use:           "ghostlink",
		Short:         "Serverless P2P messenger, clipboard sync and file transfer",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(a.out)
	root.SetErr(a.errOut)
	root.PersistentFlags().StringVar(&a.home, "home", "", "keep every GhostLink file under this directory (same as $GHOSTLINK_HOME)")
	root.AddCommand(
		initCmd(a), daemonCmd(a), unlockCmd(a), statusCmd(a), inviteCmd(a),
		pairCmd(a), acceptCmd(a), rejectCmd(a), peersCmd(a), revokeCmd(a), eventsCmd(a),
		msgCmd(a), historyCmd(a),
		sendCmd(a), transfersCmd(a), acceptFileCmd(a), cancelTransferCmd(a),
		clipboardCmd(a), tuiCmd(a),
	)
	return root
}

func initCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Create this device's identity (encrypted with a passphrase)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := a.paths()
			if err != nil {
				return err
			}
			if _, err := os.Stat(p.Keystore); err == nil {
				return fmt.Errorf("an identity already exists at %s", p.Keystore)
			} else if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			pw, err := a.newPassphrase()
			if err != nil {
				return err
			}
			defer clear(pw)
			id, err := crypto.GenerateIdentity(rand.Reader)
			if err != nil {
				return err
			}
			defer id.Wipe()
			if err := crypto.SaveIdentity(p.Keystore, id, pw, a.kdfOpts...); err != nil {
				return err
			}
			fmt.Fprintf(a.out, "Identity created.\nNode ID: %s\nKeystore: %s\n", id.NodeID(), p.Keystore)
			return nil
		},
	}
}

func daemonCmd(a *app) *cobra.Command {
	var unlock bool
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run the GhostLink node in the foreground",
		Long: "Run the GhostLink node. It starts locked; unlock it with `ghostlink unlock`,\n" +
			"with --unlock (asks for the passphrase now) or via $" + EnvPassphraseFile + ".",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := a.paths()
			if err != nil {
				return err
			}
			cfg, err := config.Load(p)
			if err != nil {
				return err
			}
			level, _ := cfg.SlogLevel()
			log := slog.New(slog.NewTextHandler(a.errOut, &slog.HandlerOptions{Level: level}))
			d, err := daemon.New(daemon.Options{Paths: p, Config: cfg, Logger: log, Clipboard: a.clipboard})
			if err != nil {
				return err
			}
			ln, err := ipc.Listen(p.Socket)
			if err != nil {
				return err
			}
			if unlock || a.env.Getenv(EnvPassphraseFile) != "" {
				if err := unlockLocal(a, d); err != nil {
					_ = ln.Close()
					return err
				}
			} else {
				log.Info("daemon started locked; run `ghostlink unlock`")
			}
			log.Info("listening for clients", "socket", p.Socket)
			return d.Run(cmd.Context(), ln)
		},
	}
	cmd.Flags().BoolVar(&unlock, "unlock", false, "ask for the passphrase and unlock at start")
	return cmd
}

func unlockLocal(a *app, d *daemon.Daemon) error {
	pw, err := a.passphrase("Passphrase: ")
	if err != nil {
		return err
	}
	defer clear(pw)
	return d.Unlock(pw)
}

func unlockCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "unlock",
		Short: "Unlock the running daemon's identity",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := a.client(cmd.Context())
			if err != nil {
				return err
			}
			defer c.Close()
			pw, err := a.passphrase("Passphrase: ")
			if err != nil {
				return err
			}
			defer clear(pw)
			if err := c.Call(cmd.Context(), ipc.MethodUnlock, ipc.UnlockParams{Passphrase: pw}, nil); err != nil {
				return err
			}
			fmt.Fprintln(a.out, "Unlocked.")
			return nil
		},
	}
}

// callCmd builds a command that performs one call and prints the result.
func callCmd(a *app, use, short string, args cobra.PositionalArgs, run func(ctx context.Context, c *ipc.Client, args []string) error) *cobra.Command {
	return &cobra.Command{
		Use: use, Short: short, Args: args,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, _, err := a.client(cmd.Context())
			if err != nil {
				return err
			}
			defer c.Close()
			return run(cmd.Context(), c, args)
		},
	}
}

func statusCmd(a *app) *cobra.Command {
	return callCmd(a, "status", "Show the daemon's state", cobra.NoArgs, func(ctx context.Context, c *ipc.Client, _ []string) error {
		var st ipc.StatusResult
		if err := c.Call(ctx, ipc.MethodStatus, nil, &st); err != nil {
			return err
		}
		switch {
		case !st.Initialized:
			fmt.Fprintln(a.out, "No identity yet: run `ghostlink init`.")
		case !st.Unlocked:
			fmt.Fprintln(a.out, "Locked: run `ghostlink unlock`.")
		default:
			fmt.Fprintf(a.out, "Node ID:   %s\nListening: %s\n", st.NodeID, st.ListenAddr)
			if st.PublicAddr != "" {
				fmt.Fprintf(a.out, "Public:    %s\n", st.PublicAddr)
			}
			fmt.Fprintf(a.out, "Peers:     %d trusted, %d online, %d awaiting confirmation\n", st.Peers, st.Online, st.Pending)
		}
		return nil
	})
}

func inviteCmd(a *app) *cobra.Command {
	var qr, copyIt bool
	cmd := callCmd(a, "invite", "Print an invite for another device to pair with", cobra.NoArgs, func(ctx context.Context, c *ipc.Client, _ []string) error {
		var res ipc.InviteResult
		if err := c.Call(ctx, ipc.MethodInvite, nil, &res); err != nil {
			return err
		}
		if qr {
			qrterminal.GenerateHalfBlock(res.Invite, qrterminal.L, a.out)
		}
		fmt.Fprintln(a.out, res.Invite)
		switch {
		case !copyIt:
			fmt.Fprintln(a.errOut, "Tip: `ghostlink invite --copy` puts the whole invite on the clipboard.")
		case a.copyText(ctx, res.Invite) != nil:
			fmt.Fprintln(a.errOut, "could not copy the invite (no clipboard available); copy the whole line above")
		default:
			fmt.Fprintln(a.errOut, "Invite copied to the clipboard: paste it into `ghostlink pair` on the other device.")
		}
		if res.Addrs == 0 {
			fmt.Fprintln(a.errOut, "warning: the invite has no LAN address (no usable interface, or listening on loopback);\n"+
				"the other device must pass this node's address with `ghostlink pair --addr host:port`")
		}
		return nil
	})
	cmd.Flags().BoolVar(&qr, "qr", true, "also print the invite as a QR code")
	cmd.Flags().BoolVar(&copyIt, "copy", false, "also put the invite on the clipboard")
	return cmd
}

func printSAS(a *app, sas ipc.SASInfo) {
	fmt.Fprintf(a.out, "\n    %s\n    %s\n\n", strings.Join(sas.Words, " "), sas.Digits)
}

func pairCmd(a *app) *cobra.Command {
	var addr, alias string
	cmd := &cobra.Command{
		Use:   "pair <invite>",
		Short: "Pair with the device that printed <invite>",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c, p, err := a.client(ctx)
			if err != nil {
				return err
			}
			defer c.Close()
			subCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			events, err := ipc.Subscribe(subCtx, p.Socket) // before pairing, so no event is missed
			if err != nil {
				return err
			}

			var res ipc.PairResult
			if err := c.Call(ctx, ipc.MethodPair, ipc.PairParams{Invite: args[0], Addr: addr}, &res); err != nil {
				return err
			}
			if res.AlreadyTrusted {
				fmt.Fprintf(a.out, "Already paired with %s.\n", res.Peer)
				return nil
			}
			fmt.Fprintf(a.out, "Connected to %s at %s.\nCompare these words with the other device:\n", res.Peer, res.Remote)
			printSAS(a, res.SAS)
			ok, err := a.confirm("Do they match exactly?")
			if err != nil {
				return err
			}
			if !ok {
				if err := c.Call(ctx, ipc.MethodReject, ipc.PeerRef{Peer: res.Peer}, nil); err != nil {
					fmt.Fprintf(a.errOut, "warning: could not close the pairing session: %v\n", err)
				}
				return errors.New("pairing rejected: the words did not match")
			}
			if err := c.Call(ctx, ipc.MethodConfirm, ipc.PeerRef{Peer: res.Peer, Alias: alias, SAS: &res.SAS}, nil); err != nil {
				return err
			}
			fmt.Fprintln(a.out, "Confirmed. Waiting for the other device (run `ghostlink accept` there)...")
			return waitPaired(ctx, a, events, res.Peer)
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "", "dial this host:port instead of the invite's addresses")
	cmd.Flags().StringVar(&alias, "alias", "", "local name for the peer")
	return cmd
}

func waitPaired(ctx context.Context, a *app, events <-chan ipc.Event, peer string) error {
	timeout := time.NewTimer(pairWait)
	defer timeout.Stop()
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				return errors.New("lost connection to the daemon")
			}
			if ev.Peer != peer {
				continue
			}
			switch ev.Kind {
			case ipc.EventPeerAuthenticated:
				fmt.Fprintf(a.out, "Paired with %s.\n", peer)
				return nil
			case ipc.EventPeerDisconnected:
				return errors.New("the other device rejected or dropped the pairing")
			}
		case <-timeout.C:
			return errors.New("the other device did not confirm in time; your side is saved, confirm there with `ghostlink accept`")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func acceptCmd(a *app) *cobra.Command {
	var alias string
	cmd := callCmd(a, "accept [peer]", "Confirm a device that is pairing with this one", cobra.MaximumNArgs(1), func(ctx context.Context, c *ipc.Client, args []string) error {
		pending, err := pickPending(ctx, c, args)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.out, "%s at %s wants to pair. Compare these words with the other device:\n", pending.NodeID, pending.Remote)
		printSAS(a, pending.SAS)
		ok, err := a.confirm("Do they match exactly?")
		if err != nil {
			return err
		}
		if !ok {
			if err := c.Call(ctx, ipc.MethodReject, ipc.PeerRef{Peer: pending.NodeID}, nil); err != nil {
				return err
			}
			return errors.New("pairing rejected: the words did not match")
		}
		if err := c.Call(ctx, ipc.MethodConfirm, ipc.PeerRef{Peer: pending.NodeID, Alias: alias, SAS: &pending.SAS}, nil); err != nil {
			return err
		}
		fmt.Fprintf(a.out, "Trusted %s.\n", pending.NodeID)
		return nil
	})
	cmd.Flags().StringVar(&alias, "alias", "", "local name for the peer")
	return cmd
}

// pickPending selects the pending pairing named by a NodeID prefix, or the
// only one when no argument is given.
func pickPending(ctx context.Context, c *ipc.Client, args []string) (ipc.PendingInfo, error) {
	var res ipc.PeersResult
	if err := c.Call(ctx, ipc.MethodPeers, nil, &res); err != nil {
		return ipc.PendingInfo{}, err
	}
	var matches []ipc.PendingInfo
	for _, p := range res.Pending {
		if len(args) == 0 || strings.HasPrefix(p.NodeID, args[0]) {
			matches = append(matches, p)
		}
	}
	switch {
	case len(matches) == 1:
		return matches[0], nil
	case len(matches) == 0:
		return ipc.PendingInfo{}, errors.New("no device is waiting to pair (run `ghostlink pair` on the other device first)")
	}
	return ipc.PendingInfo{}, fmt.Errorf("%d devices are waiting; name one by its node ID prefix", len(matches))
}

func rejectCmd(a *app) *cobra.Command {
	return callCmd(a, "reject <peer>", "Refuse a device that is pairing with this one", cobra.ExactArgs(1), func(ctx context.Context, c *ipc.Client, args []string) error {
		return c.Call(ctx, ipc.MethodReject, ipc.PeerRef{Peer: args[0]}, nil)
	})
}

func revokeCmd(a *app) *cobra.Command {
	return callCmd(a, "revoke <peer>", "Stop trusting a paired device", cobra.ExactArgs(1), func(ctx context.Context, c *ipc.Client, args []string) error {
		if err := c.Call(ctx, ipc.MethodRevoke, ipc.PeerRef{Peer: args[0]}, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.out, "Revoked.")
		return nil
	})
}

func peersCmd(a *app) *cobra.Command {
	return callCmd(a, "peers", "List paired and pending devices", cobra.NoArgs, func(ctx context.Context, c *ipc.Client, _ []string) error {
		var res ipc.PeersResult
		if err := c.Call(ctx, ipc.MethodPeers, nil, &res); err != nil {
			return err
		}
		if len(res.Trusted)+len(res.Pending) == 0 {
			fmt.Fprintln(a.out, "No peers yet: run `ghostlink invite` here and `ghostlink pair` on the other device.")
			return nil
		}
		w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "STATE\tALIAS\tNODE ID\tLAST SEEN")
		for _, p := range res.Trusted {
			state := "offline"
			if p.Online {
				state = "online"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", state, orDash(printable(p.Alias)), p.NodeID, lastSeen(p.LastSeen))
		}
		for _, p := range res.Pending {
			fmt.Fprintf(w, "pending\t-\t%s\t%s\n", p.NodeID, p.Remote)
		}
		return w.Flush()
	})
}

func eventsCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "events",
		Short: "Stream daemon events until interrupted",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := a.paths()
			if err != nil {
				return err
			}
			events, err := ipc.Subscribe(cmd.Context(), p.Socket)
			if err != nil {
				return err
			}
			for ev := range events {
				fmt.Fprintln(a.out, formatEvent(ev, time.Now()))
			}
			if cmd.Context().Err() != nil {
				return nil
			}
			return errors.New("daemon closed the event stream")
		},
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func lastSeen(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Local().Format(time.DateTime)
}

func peerLabel(peer, alias string) string {
	if alias != "" {
		return printable(alias)
	}
	return peer
}

// printable makes peer-supplied text safe to print (see ui.Printable).
func printable(s string) string { return ui.Printable(s) }

func formatEvent(ev ipc.Event, now time.Time) string {
	ts := now.Format(time.TimeOnly)
	who := peerLabel(ev.Peer, ev.Alias)
	switch {
	case ev.Kind == ipc.EventChatMessage && ev.Chat != nil:
		return fmt.Sprintf("%s %s: %s", ts, who, printable(ev.Chat.Text))
	case ev.Kind == ipc.EventChatStatus && ev.Chat != nil:
		return fmt.Sprintf("%s message %s to %s: %s", ts, shortID(ev.Chat.ID), who, ev.Chat.Status)
	case ev.Transfer != nil:
		return ts + " " + formatTransferEvent(ev.Kind, *ev.Transfer, who)
	case ev.Clipboard != nil:
		return ts + " " + formatClipboardEvent(*ev.Clipboard, who)
	}
	line := fmt.Sprintf("%s %s %s", ts, ev.Kind, ev.Peer)
	if ev.Alias != "" {
		line += " (" + printable(ev.Alias) + ")"
	}
	if ev.SAS != nil {
		line += " SAS: " + strings.Join(ev.SAS.Words, " ")
	}
	return line
}

func shortID(id string) string {
	const n = 8
	if len(id) > n {
		return id[:n]
	}
	return id
}

func msgCmd(a *app) *cobra.Command {
	return callCmd(a, "msg <peer> <text...>", "Send a chat message (queued until the peer is reachable)", cobra.MinimumNArgs(2),
		func(ctx context.Context, c *ipc.Client, args []string) error {
			var res ipc.ChatEntry
			text := strings.Join(args[1:], " ")
			if err := c.Call(ctx, ipc.MethodSend, ipc.SendParams{Peer: args[0], Text: text}, &res); err != nil {
				return err
			}
			// Delivery is asynchronous; watch `ghostlink events` or `history`.
			fmt.Fprintf(a.out, "Queued (%s); it is delivered as soon as the peer is reachable.\n", res.Status)
			return nil
		})
}

func historyCmd(a *app) *cobra.Command {
	var limit int
	cmd := callCmd(a, "history <peer>", "Show recent chat messages with a peer", cobra.ExactArgs(1),
		func(ctx context.Context, c *ipc.Client, args []string) error {
			var res ipc.HistoryResult
			if err := c.Call(ctx, ipc.MethodHistory, ipc.HistoryParams{Peer: args[0], Limit: limit}, &res); err != nil {
				return err
			}
			if len(res.Messages) == 0 {
				fmt.Fprintln(a.out, "No messages yet.")
				return nil
			}
			for _, m := range res.Messages {
				fmt.Fprintln(a.out, formatHistory(m))
			}
			return nil
		})
	cmd.Flags().IntVarP(&limit, "limit", "n", 50, "number of most recent messages to show")
	return cmd
}

func formatHistory(m ipc.ChatEntry) string {
	ts := m.SentAt.Local().Format("2006-01-02 15:04")
	if m.Direction == ipc.DirectionOut {
		suffix := ""
		if m.Status != ipc.StatusDelivered {
			suffix = "  [" + m.Status + "]"
		}
		return fmt.Sprintf("%s  me:   %s%s", ts, printable(m.Text), suffix)
	}
	return fmt.Sprintf("%s  them: %s", ts, printable(m.Text))
}

func sendCmd(a *app) *cobra.Command {
	return callCmd(a, "send <peer> <path>", "Send a file or directory (resumes if interrupted)", cobra.ExactArgs(2),
		func(ctx context.Context, c *ipc.Client, args []string) error {
			path, err := filepath.Abs(args[1])
			if err != nil {
				return err
			}
			var res ipc.TransferInfo
			if err := c.Call(ctx, ipc.MethodSendFile, ipc.SendFileParams{Peer: args[0], Path: path}, &res); err != nil {
				return err
			}
			fmt.Fprintf(a.out, "Queued %s (%s) as transfer %s; it starts when the peer is reachable and accepts.\n",
				displayName(res), humanBytes(res.Size), shortID(res.ID))
			return nil
		})
}

func transfersCmd(a *app) *cobra.Command {
	return callCmd(a, "transfers", "List pending, running and failed transfers", cobra.NoArgs,
		func(ctx context.Context, c *ipc.Client, _ []string) error {
			var res ipc.TransfersResult
			if err := c.Call(ctx, ipc.MethodTransfers, nil, &res); err != nil {
				return err
			}
			if len(res.Transfers) == 0 {
				fmt.Fprintln(a.out, "No transfers.")
				return nil
			}
			w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tDIR\tSTATE\tPROGRESS\tNAME\tPEER")
			for _, t := range res.Transfers {
				state := t.State
				if t.Reason != "" {
					state += " (" + printable(t.Reason) + ")"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", shortID(t.ID), t.Direction, state,
					progress(t), displayName(t), shortID(t.Peer))
			}
			return w.Flush()
		})
}

func acceptFileCmd(a *app) *cobra.Command {
	return callCmd(a, "accept-file <id>", "Accept an incoming file offer", cobra.ExactArgs(1),
		func(ctx context.Context, c *ipc.Client, args []string) error {
			if err := c.Call(ctx, ipc.MethodAcceptFile, ipc.TransferRef{ID: args[0]}, nil); err != nil {
				return err
			}
			fmt.Fprintln(a.out, "Accepted; watch progress with `ghostlink events` or `ghostlink transfers`.")
			return nil
		})
}

func cancelTransferCmd(a *app) *cobra.Command {
	return callCmd(a, "cancel <id>", "Decline, cancel or dismiss a transfer", cobra.ExactArgs(1),
		func(ctx context.Context, c *ipc.Client, args []string) error {
			if err := c.Call(ctx, ipc.MethodCancelTransfer, ipc.TransferRef{ID: args[0]}, nil); err != nil {
				return err
			}
			fmt.Fprintln(a.out, "Cancelled.")
			return nil
		})
}

func formatTransferEvent(kind ipc.EventKind, t ipc.TransferInfo, who string) string {
	name := displayName(t)
	switch kind {
	case ipc.EventTransferOffer:
		return fmt.Sprintf("%s offers %s (%s): `ghostlink accept-file %s` or `ghostlink cancel %s`",
			who, name, humanBytes(t.Size), shortID(t.ID), shortID(t.ID))
	case ipc.EventTransferProgress:
		return fmt.Sprintf("transfer %s %s: %s", shortID(t.ID), name, progress(t))
	case ipc.EventTransferDone:
		if t.Direction == ipc.DirectionIn {
			return fmt.Sprintf("received %s from %s: %s", name, who, printable(t.Path))
		}
		return fmt.Sprintf("sent %s to %s", name, who)
	case ipc.EventTransferFailed:
		return fmt.Sprintf("transfer %s %s failed: %s", shortID(t.ID), name, printable(t.Reason))
	}
	return fmt.Sprintf("transfer %s %s cancelled: %s", shortID(t.ID), name, printable(t.Reason))
}

func displayName(t ipc.TransferInfo) string {
	name := printable(t.Name)
	if t.IsDir {
		name += "/"
	}
	return name
}

func progress(t ipc.TransferInfo) string {
	if t.Size == 0 {
		return "-"
	}
	return fmt.Sprintf("%d%% of %s", t.Offset*100/t.Size, humanBytes(t.Size))
}

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func clipboardCmd(a *app) *cobra.Command {
	return callCmd(a, "clipboard [on|off]", "Show or switch clipboard sync with paired devices", cobra.MaximumNArgs(1),
		func(ctx context.Context, c *ipc.Client, args []string) error {
			var p ipc.ClipboardParams
			if len(args) == 1 {
				var on bool
				switch strings.ToLower(args[0]) {
				case "on":
					on = true
				case "off":
				default:
					return fmt.Errorf("expected on or off, got %q", args[0])
				}
				p.Enabled = &on
			}
			var st ipc.ClipboardStatus
			if err := c.Call(ctx, ipc.MethodClipboard, p, &st); err != nil {
				return err
			}
			switch {
			case !st.Available:
				fmt.Fprintln(a.out, "Clipboard sync is unavailable: no clipboard was found on this system.")
			case st.Enabled:
				fmt.Fprintf(a.out, "Clipboard sync is on (%s).\n", st.Backend)
			default:
				fmt.Fprintf(a.out, "Clipboard sync is off (%s). Turn it on with `ghostlink clipboard on`.\n", st.Backend)
			}
			if p.Enabled != nil && st.Available {
				fmt.Fprintln(a.out, "This lasts until the daemon restarts; set `clipboard: true` or `false` in config.yaml to keep it.")
			}
			return nil
		})
}

func formatClipboardEvent(c ipc.ClipboardInfo, who string) string {
	kind := "text"
	if c.MIME != "text/plain" {
		kind = "image"
	}
	if c.Direction == ipc.DirectionIn {
		return fmt.Sprintf("clipboard from %s (%s, %s)", who, kind, humanBytes(uint64(max(c.Size, 0)))) // #nosec G115 -- clamped to >= 0
	}
	return fmt.Sprintf("clipboard sent to %s (%s, %s)", who, kind, humanBytes(uint64(max(c.Size, 0)))) // #nosec G115 -- clamped to >= 0
}

func tuiCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "tui",
		Short: "Open the interactive terminal UI",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithCancel(cmd.Context())
			defer cancel()
			c, p, err := a.client(ctx)
			if err != nil {
				return err
			}
			defer c.Close()
			events, err := ipc.Subscribe(ctx, p.Socket)
			if err != nil {
				return err
			}
			prog := tea.NewProgram(ui.New(ctx, ui.NewIPCAPI(c), events),
				tea.WithAltScreen(), tea.WithContext(ctx), tea.WithInput(a.inReader()), tea.WithOutput(a.out))
			if _, err := prog.Run(); err != nil && !errors.Is(err, tea.ErrProgramKilled) {
				return err
			}
			return nil
		},
	}
}
