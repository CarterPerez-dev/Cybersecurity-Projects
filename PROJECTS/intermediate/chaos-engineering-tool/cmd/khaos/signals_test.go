// ©AngelaMos | 2026
// signals_test.go

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/CarterPerez-dev/khaos/internal/cli"
	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/statedir"
)

const (
	actAsKhaos = "KHAOS_TEST_RUNS_MAIN"

	shopAPI  = "shop-api"
	patience = 20 * time.Second

	prompt = "khaos >"
	ctrlC  = "\x03"

	// Between keys the console asks its terminal where the cursor is, and it
	// drops what was typed ahead of the answer.
	noCursorQueries = "set cursor-position-probe off\n"
)

// TestMain lets a test start khaos itself, because what a signal does to it can
// only be seen from outside the process that receives it.
func TestMain(m *testing.M) {
	if os.Getenv(actAsKhaos) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

type shop struct {
	daemon *dockertest.Daemon
	state  statedir.Paths
	env    []string
}

func openShop(t *testing.T, before func(change string)) shop {
	t.Helper()

	daemon := &dockertest.Daemon{Before: before}
	daemon.Add(dockertest.Container(dockertest.ContainerID("a"), shopAPI))
	home := t.TempDir()
	settings := filepath.Join(home, "inputrc")
	if err := os.WriteFile(
		settings, []byte(noCursorQueries), 0o600,
	); err != nil {
		t.Fatal(err)
	}

	return shop{
		daemon: daemon,
		state:  statedir.Paths{Root: home},
		env: []string{
			actAsKhaos + "=1", "TERM=xterm", "NO_COLOR=1", "HOME=" + home,
			"INPUTRC=" + settings,
			statedir.EnvStateDir + "=" + home,
			dockerx.EnvDockerHost + "=" + daemon.Serve(t),
		},
	}
}

func (s shop) paused() bool {
	found, there := s.daemon.Find(shopAPI)

	return there && found.State.Paused
}

// asked stays true once it is. A run puts back what it changed, and a test that
// is held up for that long would never see it paused.
func (s shop) asked(change string) func() bool {
	return func() bool { return len(s.daemon.Calls("/"+change)) != 0 }
}

func (s shop) assertRestored(t *testing.T) {
	t.Helper()

	s.daemon.Settle()
	if s.paused() {
		t.Error("khaos is gone and the target is still paused")
	}

	live, err := journal.Outstanding(s.state.Journal())
	if err != nil || len(live) != 0 {
		t.Errorf("khaos is gone and still owes %v (%v)", live, err)
	}
}

func start(t *testing.T, khaos *exec.Cmd, env []string) <-chan struct{} {
	t.Helper()

	khaos.Env = env
	if err := khaos.Start(); err != nil {
		t.Fatal(err)
	}

	ended := make(chan struct{})
	go func() {
		_ = khaos.Wait()
		close(ended)
	}()
	t.Cleanup(func() {
		_ = khaos.Process.Kill()
		<-ended
	})

	return ended
}

func send(t *testing.T, khaos *exec.Cmd, sent syscall.Signal) {
	t.Helper()

	if err := khaos.Process.Signal(sent); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, ended <-chan struct{}, what string) {
	t.Helper()

	select {
	case <-ended:
	case <-time.After(patience):
		t.Fatalf("khaos is still running %s after %s", patience, what)
	}
}

func eventually(t *testing.T, what string, reached func() bool) {
	t.Helper()

	for limit := time.Now().Add(patience); !reached(); {
		if time.Now().After(limit) {
			t.Fatalf("no sign of %s within %s", what, patience)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func needsHangups(t *testing.T) {
	t.Helper()

	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("these tests were started with hangups ignored")
	}
}

func TestAHeldFaultIsRevertedWhateverStopsKhaos(t *testing.T) {
	needsHangups(t)

	for _, sent := range []syscall.Signal{
		syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP,
	} {
		t.Run(sent.String(), func(t *testing.T) {
			shop := openShop(t, nil)
			khaos := exec.Command(
				os.Args[0], "inject", inject.KindPause, shopAPI,
			)
			ended := start(t, khaos, shop.env)
			eventually(t, "the fault", shop.paused)

			send(t, khaos, sent)
			waitFor(t, ended, sent.String())

			shop.assertRestored(t)
			if code := khaos.ProcessState.ExitCode(); code != cli.CodeInterrupted {
				t.Errorf(
					"%s ended khaos with %s, want exit status %d",
					sent, khaos.ProcessState, cli.CodeInterrupted,
				)
			}
		})
	}
}

func TestAHangupItsParentIgnoredDoesNotStopKhaos(t *testing.T) {
	shop := openShop(t, nil)
	khaos := exec.Command(
		"/bin/sh", "-c", `trap "" HUP; exec "$0" "$@"`,
		os.Args[0], "inject", inject.KindPause, shopAPI,
	)
	ended := start(t, khaos, shop.env)
	eventually(t, "the fault", shop.paused)

	send(t, khaos, syscall.SIGHUP)
	select {
	case <-ended:
		t.Fatal("khaos under nohup stopped when the terminal went away")
	case <-time.After(time.Second):
	}
	if !shop.paused() {
		t.Fatal("khaos under nohup let go of its fault at a hangup")
	}

	send(t, khaos, syscall.SIGTERM)
	waitFor(t, ended, "SIGTERM")
	shop.assertRestored(t)
}

// `khaos ... 2>&1 | tee log` loses its reader to the same ctrl-c that stops
// khaos, and `khaos ... | head` loses it in the middle of a run.
func TestLosingTheReaderOfItsOutputDoesNotSkipTheRollback(t *testing.T) {
	service := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer good" {
				w.WriteHeader(http.StatusUnauthorized)
			}
		},
	))
	defer service.Close()

	for name, each := range map[string]struct {
		args        []string
		interrupted bool
	}{
		"together with an interrupt": {
			args:        []string{"inject", inject.KindPause, shopAPI},
			interrupted: true,
		},
		"in the middle of a run": {
			args: []string{
				"run", "network.dependency_outage", "--target", shopAPI,
				"--url", service.URL, "--token", "good",
				"--baseline-for", "1s", "--fault-for", "500ms",
				"--recover-for", "100ms", "--sample-every", "10ms",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			shop := openShop(t, nil)
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			khaos := exec.Command(os.Args[0], each.args...)
			khaos.Stdout, khaos.Stderr = writer, writer
			ended := start(t, khaos, shop.env)
			_ = writer.Close()
			eventually(t, "the fault", shop.asked("pause"))

			_ = reader.Close()
			if each.interrupted {
				send(t, khaos, syscall.SIGINT)
			}
			waitFor(t, ended, "its reader went away")

			shop.assertRestored(t)
			if !khaos.ProcessState.Exited() {
				t.Errorf("khaos was killed: %s", khaos.ProcessState)
			}
		})
	}
}

type console struct {
	khaos    *exec.Cmd
	ended    <-chan struct{}
	terminal *os.File

	mu   sync.Mutex
	seen bytes.Buffer
}

func pseudoTerminal(t *testing.T) (terminal, screen *os.File) {
	t.Helper()

	terminal, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo terminals here: %v", err)
	}
	t.Cleanup(func() { _ = terminal.Close() })

	screen, err = os.OpenFile(
		fmt.Sprintf("/dev/pts/%d", unlocked(t, terminal)),
		os.O_RDWR|unix.O_NOCTTY,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = screen.Close() })

	return terminal, screen
}

// openConsole runs khaos on a terminal of its own, as the leader of the session
// a hangup is sent to.
func openConsole(t *testing.T, shop shop) *console {
	t.Helper()

	terminal, screen := pseudoTerminal(t)
	defer func() { _ = screen.Close() }()

	khaos := exec.Command(os.Args[0])
	khaos.Stdin, khaos.Stdout, khaos.Stderr = screen, screen, screen
	khaos.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}

	out := &console{terminal: terminal, khaos: khaos}
	out.ended = start(t, khaos, shop.env)
	go out.read()
	out.await(t, prompt, 0)

	return out
}

// unlocked prepares the other end of a terminal and returns its number. It goes
// through SyscallConn because Fd would put the file in blocking mode, and then
// closing it waits for the read in progress and the hangup comes late.
func unlocked(t *testing.T, terminal *os.File) int {
	t.Helper()

	raw, err := terminal.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}

	number := 0
	var failure error
	if err := raw.Control(func(descriptor uintptr) {
		master := int(descriptor)
		number, failure = unix.IoctlGetInt(master, unix.TIOCGPTN)
		failure = errors.Join(
			failure,
			unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0),
			unix.IoctlSetWinsize(
				master, unix.TIOCSWINSZ, &unix.Winsize{Row: 50, Col: 200},
			),
		)
	}); err != nil {
		t.Fatal(err)
	}
	if failure != nil {
		t.Fatal(failure)
	}

	return number
}

func (c *console) read() {
	buffer := make([]byte, 4096)
	for {
		n, err := c.terminal.Read(buffer)
		if err != nil {
			return
		}
		c.mu.Lock()
		c.seen.Write(buffer[:n])
		c.mu.Unlock()
	}
}

func (c *console) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.seen.String()
}

func (c *console) await(t *testing.T, want string, from int) {
	t.Helper()

	eventually(t, fmt.Sprintf("%q on the console", want), func() bool {
		return strings.Contains(c.text()[from:], want)
	})
}

// types returns how much was on the screen before the line, so what follows can
// be told from what was already there.
func (c *console) types(line string) int {
	from := len(c.text())
	_, _ = io.WriteString(c.terminal, line+"\r")

	return from
}

func TestClosingTheTerminalRevertsWhatTheConsoleApplied(t *testing.T) {
	needsHangups(t)

	for name, before := range map[string]func(*testing.T, shop, *console){
		"while the fault is held": func(*testing.T, shop, *console) {},
		"while an interrupted fault is being reverted": func(
			t *testing.T, shop shop, c *console,
		) {
			_, _ = io.WriteString(c.terminal, ctrlC)
			eventually(t, "the revert", shop.asked("unpause"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			shop := openShop(t, func(change string) {
				if change == "unpause" {
					time.Sleep(500 * time.Millisecond)
				}
			})
			c := openConsole(t, shop)
			c.types("inject " + inject.KindPause + " " + shopAPI)
			eventually(t, "the fault", shop.paused)
			before(t, shop, c)

			if err := c.terminal.Close(); err != nil {
				t.Fatal(err)
			}
			waitFor(t, c.ended, "its terminal closed")
			shop.assertRestored(t)
		})
	}
}

func TestAnInterruptEndsOneConsoleCommandAndNotTheNext(t *testing.T) {
	c := openConsole(t, openShop(t, nil))

	c.await(t, "until you stop it", c.types("reap --interval 1s"))
	from := len(c.text())
	_, _ = io.WriteString(c.terminal, ctrlC)
	c.await(t, "stopped watching", from)

	c.await(t, "nothing outstanding", c.types("reclaim"))
}

func TestSIGTERMEndsAnIdleConsole(t *testing.T) {
	c := openConsole(t, openShop(t, nil))

	send(t, c.khaos, syscall.SIGTERM)
	waitFor(t, c.ended, "SIGTERM")
}
