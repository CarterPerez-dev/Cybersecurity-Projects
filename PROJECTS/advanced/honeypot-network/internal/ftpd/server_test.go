/*
©AngelaMos | 2026
server_test.go

Tests for the FTP honeypot, with commands that are sent line by line

startFTP sets an empty range of data ports, so the system picks a free one.
The test with a stranger connects from 127.0.0.2, and is skipped on a system
without that address.

Tests:
  Endless lines, deep paths and large uploads are cut off at their limits
  Data ports stay in the configured range, and only the client can use them
  An upload is kept with its hashes, and marked if it was cut short
  Silent and idle clients are dropped, and a stop waits for no transfer
  A client that hangs up loses no command, unless it has flooded the sensor

Connects to:
  server.go, handler.go, upload.go - the code under test
  service.go (testkit) - NewHarness() has all that the service needs
*/

package ftpd

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/testkit"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type client struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func startFTP(
	t *testing.T, configure ...func(h *testkit.Harness),
) (string, *testkit.Harness) {
	t.Helper()

	h := testkit.NewHarness(t)
	h.Config.FTP.Port = testkit.FreePort(t)
	h.Config.FTP.PassivePorts = config.PortRange{}
	for _, apply := range configure {
		apply(h)
	}
	svc := New(h.Config, h.Events, h.Logger, h.Tracker, h.Limiter)
	return h.Run(t, svc, h.Config.FTP.Port), h
}

func connect(t *testing.T, addr string) *client {
	t.Helper()

	conn := testkit.Dial(t, addr)
	c := &client{t: t, conn: conn, r: bufio.NewReader(conn)}
	require.Equal(t, config.FTPBanner, c.readLine())
	return c
}

func (c *client) readLine() string {
	c.t.Helper()

	line, err := c.r.ReadString('\n')
	require.NoError(c.t, err)
	return strings.TrimRight(line, "\r\n")
}

func (c *client) command(line string) string {
	c.t.Helper()

	_, err := io.WriteString(c.conn, line+"\r\n")
	require.NoError(c.t, err)
	return c.readLine()
}

func (c *client) login(password string) {
	c.t.Helper()

	c.command("USER anonymous")
	require.Equal(c.t,
		"230 User anonymous logged in", c.command("PASS "+password),
	)
}

func (c *client) enterPassive() (ip string, port int) {
	c.t.Helper()

	reply := c.command("PASV")
	var octets [4]int
	var high, low int
	_, err := fmt.Sscanf(
		reply, "227 Entering Passive Mode (%d,%d,%d,%d,%d,%d)",
		&octets[0], &octets[1], &octets[2], &octets[3], &high, &low,
	)
	require.NoError(c.t, err, reply)
	return fmt.Sprintf(
		"%d.%d.%d.%d", octets[0], octets[1], octets[2], octets[3],
	), high<<8 | low
}

func (c *client) enterExtendedPassive() int {
	c.t.Helper()

	reply := c.command("EPSV")
	var port int
	_, err := fmt.Sscanf(
		reply, "229 Entering Extended Passive Mode (|||%d|)", &port,
	)
	require.NoError(c.t, err, reply)
	return port
}

func (c *client) dialData(port int) net.Conn {
	c.t.Helper()
	return testkit.Dial(c.t, fmt.Sprintf("127.0.0.1:%d", port))
}

func (c *client) startUpload(name string) net.Conn {
	c.t.Helper()

	data := c.dialData(c.enterExtendedPassive())
	require.Equal(c.t,
		"150 Opening data connection", c.command("STOR "+name),
	)
	return data
}

func TestEndlessControlLineIsRefused(t *testing.T) {
	addr, _ := startFTP(t)

	c := connect(t, addr)
	chunk := bytes.Repeat([]byte("A"), 1<<20)
	for range 200 {
		if _, err := c.conn.Write(chunk); err != nil {
			break
		}
	}

	assert.Less(t, testkit.HeapInUse(), uint64(64<<20))
	assert.Equal(t,
		"500 Command line too long", c.readLine(),
	)
	connect(t, addr)
}

func TestLongestAllowedPathIsAccepted(t *testing.T) {
	addr, _ := startFTP(t)

	const linuxPathMax = 4096
	path := "/" + strings.Repeat("a", linuxPathMax-1)
	assert.Equal(t,
		"550 "+path+": No such file",
		connect(t, addr).command("SIZE "+path),
	)
}

func TestWorkingDirectoryCannotGrowWithoutLimit(t *testing.T) {
	addr, _ := startFTP(t)

	c := connect(t, addr)
	name := strings.Repeat("a", 1000)
	const depth = config.DefaultMaxPathLength / 1001
	for range depth {
		require.Equal(t,
			"250 CWD command successful", c.command("CWD "+name),
		)
	}

	assert.Equal(t,
		"550 "+name+": File name too long", c.command("CWD "+name),
	)
	assert.Equal(t,
		`257 "`+strings.Repeat("/"+name, depth)+`"`, c.command("PWD"),
	)
}

func TestEveryCommandIsCounted(t *testing.T) {
	addr, h := startFTP(t)
	ended := make(chan *types.Session, 1)
	h.Tracker.SetOnEnd(func(sess *types.Session) { ended <- sess })

	c := connect(t, addr)
	c.command("USER anonymous")
	c.command("PASS guest")
	c.command("NOOP")
	c.command("QUIT")

	assert.Equal(t, 4, (<-ended).CommandCount)
}

func TestPassivePortsStayInTheConfiguredRange(t *testing.T) {
	port := testkit.FreePort(t)
	addr, _ := startFTP(t, func(h *testkit.Harness) {
		h.Config.FTP.PassivePorts = config.PortRange{
			First: port, Last: port,
		}
	})
	first, second := connect(t, addr), connect(t, addr)

	_, offered := first.enterPassive()
	assert.Equal(t, port, offered)
	assert.Equal(t, port, first.enterExtendedPassive())
	assert.Equal(t,
		"425 Cannot open data connection", second.command("PASV"),
	)

	data := first.dialData(port)
	assert.Equal(t,
		"150 Opening data connection", first.command("LIST"),
	)
	listing, err := io.ReadAll(data)
	require.NoError(t, err)
	assert.Contains(t, string(listing), ".bashrc")
	assert.Equal(t, "226 Transfer complete", first.readLine())

	assert.Equal(t, port, second.enterExtendedPassive())
}

func TestPassiveModeNamesTheConfiguredAddress(t *testing.T) {
	for configured, want := range map[string]string{
		"":             "127.0.0.1",
		"203.0.113.10": "203.0.113.10",
		"vps.example":  "127.0.0.1",
	} {
		t.Run(configured, func(t *testing.T) {
			addr, _ := startFTP(t, func(h *testkit.Harness) {
				h.Config.FTP.PassiveIP = configured
			})
			ip, _ := connect(t, addr).enterPassive()
			assert.Equal(t, want, ip)
		})
	}
}

func TestExtendedPassiveModeIsAdvertised(t *testing.T) {
	addr, _ := startFTP(t)
	c := connect(t, addr)

	features := c.command("FEAT")
	for !strings.HasPrefix(features, "211 ") {
		features = c.readLine() + "\n" + features
	}
	assert.Contains(t, features, " EPSV\n")
	assert.Equal(t,
		"200 EPSV ALL command successful", c.command("EPSV ALL"),
	)
}

func TestDataConnectionMustComeFromTheSameClient(t *testing.T) {
	addr, h := startFTP(t)
	uploads := h.Bus.Subscribe(1, config.TopicFile)
	c := connect(t, addr)
	port := c.enterExtendedPassive()
	require.Contains(t, c.command("STOR bot.elf"), "150 ")

	stranger, err := (&net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)},
	}).Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Skip("needs a second loopback address")
	}
	require.NoError(t,
		stranger.SetDeadline(time.Now().Add(testkit.Timeout)),
	)
	testkit.RequireClosed(t, stranger)

	data := c.dialData(port)
	_, err = io.WriteString(data, "hello")
	require.NoError(t, err)
	require.NoError(t, data.Close())
	assert.Equal(t, "226 Transfer complete", c.readLine())
	assert.Equal(t,
		"hello", string(testkit.Next(t, uploads).File.Content),
	)
}

func TestUploadIsKeptWithItsHashes(t *testing.T) {
	addr, h := startFTP(t)
	uploads := h.Bus.Subscribe(1, config.TopicFile)
	c := connect(t, addr)
	c.login("guest")

	data := c.startUpload("notes.txt")
	_, err := io.WriteString(data, "hello")
	require.NoError(t, err)
	require.NoError(t, data.Close())
	require.Equal(t, "226 Transfer complete", c.readLine())

	const (
		sha256OfHello = "2cf24dba5fb0a30e26e83b2ac5b9e29e" +
			"1b161e5c1fa7425e73043362938b9824"
		md5OfHello = "5d41402abc4b2a76b9719d911017c592"
	)
	ev := testkit.Next(t, uploads)
	assert.Equal(t, types.EventFileUpload, ev.EventType)
	assert.JSONEq(t, `{
		"filename": "notes.txt", "size": 5, "truncated": false,
		"sha256": "`+sha256OfHello+`", "md5": "`+md5OfHello+`",
		"mime_type": "text/plain; charset=utf-8"
	}`, string(ev.ServiceData))
	assert.Equal(t, &types.CapturedFile{
		SessionID: ev.SessionID,
		Timestamp: ev.Timestamp,
		SourceIP:  "127.0.0.1",
		Service:   types.ServiceFTP,
		Filename:  "notes.txt",
		Size:      5,
		SHA256:    sha256OfHello,
		MD5:       md5OfHello,
		MimeType:  "text/plain; charset=utf-8",
		Content:   []byte("hello"),
	}, ev.File)
}

func TestOversizedUploadIsCutAndMarked(t *testing.T) {
	addr, h := startFTP(t)
	uploads := h.Bus.Subscribe(1, config.TopicFile)
	c := connect(t, addr)

	data := c.startUpload("big.bin")
	go func() {
		_, _ = data.Write(make([]byte, 2*config.DefaultMaxUploadSize))
	}()
	require.Equal(t, "226 Transfer complete", c.readLine())

	ev := testkit.Next(t, uploads)
	assert.Contains(t, string(ev.ServiceData), `"truncated":true`)
	assert.Len(t, ev.File.Content, config.DefaultMaxUploadSize)
}

func TestSilentUploadIsGivenUp(t *testing.T) {
	addr, h := startFTP(t, func(h *testkit.Harness) {
		h.Config.Timeouts.Transfer = testkit.Limit
	})
	uploads := h.Bus.Subscribe(1, config.TopicFile)
	c := connect(t, addr)

	data := c.startUpload("bot.elf")
	_, err := io.WriteString(data, "hel")
	require.NoError(t, err)
	require.Equal(t, "226 Transfer complete", c.readLine())

	ev := testkit.Next(t, uploads)
	assert.Contains(t, string(ev.ServiceData), `"truncated":true`)
	assert.Equal(t, "hel", string(ev.File.Content))
}

func TestShutdownDoesNotWaitForTransfers(t *testing.T) {
	for name, begin := range map[string]func(c *client){
		"client has yet to connect": func(c *client) {
			c.enterExtendedPassive()
			c.command("STOR bot.elf")
		},
		"client sends nothing": func(c *client) {
			c.startUpload("bot.elf")
		},
	} {
		t.Run(name, func(t *testing.T) {
			addr, h := startFTP(t)
			begin(connect(t, addr))

			start := time.Now()
			h.Stop()
			assert.Less(t, time.Since(start), dataConnectTimeout/2)
		})
	}
}

func TestHangingUpLosesNoCommand(t *testing.T) {
	addr, h := startFTP(t)
	const commands = 50
	sess := h.SendAndHangUp(
		t, addr, strings.Repeat("NOOP\r\n", commands),
	)
	assert.Equal(t, commands, sess.CommandCount)
}

func TestLostClientLeavesNoBacklog(t *testing.T) {
	addr, h := startFTP(t, func(h *testkit.Harness) {
		h.LimitEvents(t, 5*testkit.Tick, 20)
	})
	const commands = 1000
	sess := h.SendAndHangUp(
		t, addr, strings.Repeat("NOOP\r\n", commands),
	)
	assert.Less(t, sess.CommandCount, commands)
}

func TestSilentClientIsDropped(t *testing.T) {
	addr, _ := startFTP(t, func(h *testkit.Harness) {
		h.Config.Timeouts.Login = testkit.Limit
	})
	testkit.RequireClosed(t, testkit.Dial(t, addr))
}

func TestIdleClientIsDropped(t *testing.T) {
	addr, _ := startFTP(t, func(h *testkit.Harness) {
		h.Config.Timeouts.Idle = testkit.Limit
	})
	c := connect(t, addr)
	c.login("guest")
	testkit.RequireClosed(t, c.conn)
}

func TestBlankPasswordIsALogin(t *testing.T) {
	addr, h := startFTP(t, func(h *testkit.Harness) {
		h.Config.Timeouts.Login = testkit.Limit
	})
	logins := h.Bus.Subscribe(1, config.TopicAuth)
	c := connect(t, addr)
	c.login("")

	assert.JSONEq(t, `{
		"username": "anonymous", "password": "", "auth_method": "password"
	}`, string(testkit.Next(t, logins).ServiceData))
	time.Sleep(testkit.Limit * 3 / 2)
	assert.Equal(t, "200 OK", c.command("NOOP"))
}
