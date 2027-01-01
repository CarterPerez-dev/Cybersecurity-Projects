/*
©AngelaMos | 2026
shell.go

Shell emulation for the SSH honeypot

Provides a realistic bash-like terminal using golang.org/x/term
with a root prompt, Ubuntu MOTD banner on connect, and full
read-eval-print loop, and runs the single command of an exec request.
Every command is published to the event bus for analysis.

The terminal writes through the recorder, so a replay shows exactly
what the client saw, with prompts and typed commands. The client of an
exec request sees only output, and its recording adds the command line.

A new window size takes effect at the next prompt. Applying it at once
would mean waiting for the terminal, which blocks for as long as the
client does not read.

The terminal takes Ctrl-C for the end of input, but bash only drops the
line. The keys are therefore checked on their way to the terminal. It
also waits forever for the end of a key sequence that has filled its
buffer, and shows that by asking for zero bytes. That ends the shell.
*/

package sshd

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/session"
)

const (
	defaultCols = 80
	defaultRows = 24
	maxCols     = 1000
	maxRows     = 500

	keyInterrupt = 0x03
)

var errInterrupted = errors.New("interrupted")

type windowSize struct {
	cols int
	rows int
}

type recordedChannel struct {
	ssh.Channel
	keys     *bufio.Reader
	recorder *session.Recorder
}

func (c *recordedChannel) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, io.ErrShortBuffer
	}
	if _, err := c.keys.Peek(1); err != nil {
		return 0, err
	}

	pressed, _ := c.keys.Peek(min(len(p), c.keys.Buffered()))
	switch interrupt := bytes.IndexByte(pressed, keyInterrupt); interrupt {
	case -1:
		return c.keys.Read(p)
	case 0:
		_, _ = c.keys.Discard(1)
		return 0, errInterrupted
	default:
		return c.keys.Read(p[:interrupt])
	}
}

func (c *recordedChannel) Write(p []byte) (int, error) {
	n, err := c.Channel.Write(p)
	if n > 0 {
		c.recorder.WriteOutput(p[:n])
	}
	return n, err
}

type shell struct {
	client   io.Writer
	screen   *recordedChannel
	terminal *term.Terminal
	recorder *session.Recorder
	context  *CommandContext
	publish  func(line string) error
	size     atomic.Pointer[windowSize]
}

func newShell(
	ch ssh.Channel,
	v *visitor,
	hostname string,
	publish func(line string) error,
) *shell {
	screen := &recordedChannel{
		Channel: ch, keys: bufio.NewReader(ch), recorder: v.recorder,
	}

	return &shell{
		client:   ch,
		screen:   screen,
		terminal: term.NewTerminal(screen, ""),
		recorder: v.recorder,
		context: &CommandContext{
			FS:       NewFakeFS(hostname),
			Hostname: hostname,
			Username: v.conn.User(),
			CWD:      rootHome,
		},
		publish: publish,
	}
}

func (sh *shell) program(req *ssh.Request) func() {
	switch req.Type {
	case "shell":
		return sh.interact
	case "exec":
		return func() { sh.execute(textPayload(req.Payload)) }
	default:
		return nil
	}
}

func (sh *shell) resize(cols, rows uint32) {
	size := windowSize{
		cols: plausible(cols, defaultCols, maxCols),
		rows: plausible(rows, defaultRows, maxRows),
	}
	sh.size.Store(&size)
	sh.recorder.Resize(size.cols, size.rows)
}

func plausible(requested uint32, fallback, limit int) int {
	if requested == 0 {
		return fallback
	}
	return min(int(requested), limit)
}

func (sh *shell) prompt() string {
	return fmt.Sprintf(
		"%s@%s:%s# ",
		sh.context.Username, sh.context.Hostname, sh.context.CWD,
	)
}

func (sh *shell) interact() {
	now := time.Now().UTC()
	fmt.Fprintf(
		sh.screen, config.SSHMOTDTemplate,
		now.Format(dateTime),
		now.Add(-24*time.Hour).Format(loginTime),
	)

	for {
		sh.terminal.SetPrompt(sh.prompt())
		if size := sh.size.Load(); size != nil {
			_ = sh.terminal.SetSize(size.cols, size.rows)
		}

		line, err := sh.terminal.ReadLine()
		if errors.Is(err, errInterrupted) {
			sh.dropLine()
			continue
		}
		if err != nil && !errors.Is(err, term.ErrPasteIndicator) {
			return
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		sh.recorder.WriteInput([]byte(line + "\n"))
		if sh.publish(line) != nil {
			return
		}

		fmt.Fprint(
			sh.screen, crlf(DispatchCommand(line, sh.context)),
		)
		if sh.context.Exited {
			fmt.Fprint(sh.screen, "logout\r\n")
			return
		}
	}
}

func (sh *shell) dropLine() {
	fmt.Fprint(sh.screen, "^C\r\n")
	history := sh.terminal.History
	sh.terminal = term.NewTerminal(sh.screen, "")
	sh.terminal.History = history
}

func (sh *shell) execute(line string) {
	sh.recorder.WriteInput([]byte(line + "\n"))
	_ = sh.publish(line)

	output := DispatchCommand(line, sh.context)
	fmt.Fprint(sh.client, output)
	sh.recorder.WriteOutput(
		[]byte(sh.prompt() + crlf(line+"\n"+output)),
	)
}

func crlf(text string) string {
	return strings.ReplaceAll(text, "\n", "\r\n")
}
