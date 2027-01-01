/*
©AngelaMos | 2026
server_test.go

Tests for the SMB honeypot over real connections

negotiate sends the request of an SMB2 client that offers the given
dialects, and returns the answer. No test sends an SMB1 request.

Tests:
  A request is published with the version of SMB and the offered dialects
  The answer picks 2.1, or else 2.0.2, and refuses a client with SMB 3 only
  It is marked as a reply and repeats the message ID of the request
  It has the current time and the ID of the server, which no other one has
  A request that is only four bytes long is answered as well
  A client that sends one byte at a time is dropped

Connects to:
  server.go, negotiate.go - the code under test
  service.go (testkit) - runs the honeypot and opens the connections
*/

package smbd

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/testkit"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

func startSMB(
	t *testing.T, configure ...func(h *testkit.Harness),
) (string, *testkit.Harness) {
	t.Helper()

	h := testkit.NewHarness(t)
	h.Config.SMB.Port = testkit.FreePort(t)
	for _, apply := range configure {
		apply(h)
	}
	svc := New(h.Config, h.Events, h.Logger, h.Tracker, h.Limiter)
	return h.Run(t, svc, h.Config.SMB.Port), h
}

func negotiate(
	t *testing.T, addr string, messageID uint64, dialects ...uint16,
) []byte {
	t.Helper()

	const headerAndFixedPart = 100
	request := make([]byte, headerAndFixedPart)
	copy(request, smb2Magic[:])
	binary.LittleEndian.PutUint64(request[24:], messageID)
	request[66] = byte(len(dialects))
	for _, dialect := range dialects {
		request = binary.LittleEndian.AppendUint16(request, dialect)
	}

	conn := testkit.Dial(t, addr)
	require.NoError(t, writeNBFrame(conn, request))
	reply, err := readNBFrame(conn)
	require.NoError(t, err)
	return reply
}

func TestNegotiateIsReported(t *testing.T) {
	addr, h := startSMB(t)
	scans := h.Bus.Subscribe(1, config.TopicScan)
	negotiate(t, addr, 0, 0x0202, 0x0311)

	ev := testkit.Next(t, scans)
	assert.Equal(t, types.EventScan, ev.EventType)
	assert.Equal(t, h.Config.SMB.Port, ev.DestPort)
	assert.JSONEq(t,
		`{"smb_version": 2, "dialects": ["0x0202", "0x0311"]}`,
		string(ev.ServiceData),
	)
}

func TestNegotiateReplyFitsTheRequest(t *testing.T) {
	const (
		success      = 0
		notSupported = 0xC00000BB
		messageID    = 0x0102030405060708
	)
	addr, _ := startSMB(t)

	for name, tt := range map[string]struct {
		offered []uint16
		status  uint32
		dialect uint16
	}{
		"up to SMB 3": {
			[]uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311},
			success, 0x0210,
		},
		"SMB 2.0 only":    {[]uint16{0x0202}, success, 0x0202},
		"SMB 3 only":      {[]uint16{0x0300, 0x0311}, notSupported, 0},
		"no dialect":      {nil, notSupported, 0},
		"SMB 3 and 2.0":   {[]uint16{0x0311, 0x0202}, success, 0x0202},
		"unknown and 2.1": {[]uint16{0xffff, 0x0210}, success, 0x0210},
	} {
		t.Run(name, func(t *testing.T) {
			reply := negotiate(t, addr, messageID, tt.offered...)
			header, body := reply[:64], reply[64:]

			assert.Equal(t, 2, detectVersion(reply))
			assert.Equal(t,
				tt.status, binary.LittleEndian.Uint32(header[8:]),
			)
			assert.EqualValues(t,
				1, binary.LittleEndian.Uint32(header[16:]),
				"clients drop a message that is not marked as a reply",
			)
			assert.EqualValues(t,
				messageID, binary.LittleEndian.Uint64(header[24:]),
			)
			if tt.status == success {
				assert.Equal(t,
					tt.dialect, binary.LittleEndian.Uint16(body[4:]),
				)
			}
		})
	}
}

func TestEveryServerHasItsOwnIdentity(t *testing.T) {
	server, _ := startSMB(t)
	other, _ := startSMB(t)
	guid := func(addr string) []byte {
		return negotiate(t, addr, 0, 0x0210)[64+8 : 64+24]
	}

	known := guid(server)
	assert.Equal(t, known, guid(server))
	assert.NotEqual(t, known, guid(other))
}

func TestReplyCarriesTheTime(t *testing.T) {
	const ticksPerSecond = 1e7

	addr, _ := startSMB(t)
	ticks := binary.LittleEndian.Uint64(
		negotiate(t, addr, 0, 0x0210)[64+40:],
	)
	epoch := time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	assert.WithinDuration(t,
		time.Now(), time.Unix(epoch+int64(ticks/ticksPerSecond), 0),
		testkit.Timeout,
	)
}

func TestShortestRequestIsAnswered(t *testing.T) {
	addr, _ := startSMB(t)
	conn := testkit.Dial(t, addr)
	require.NoError(t, writeNBFrame(conn, smb2Magic[:]))

	reply, err := readNBFrame(conn)
	require.NoError(t, err)
	assert.Equal(t, 2, detectVersion(reply))
}

func TestTricklingClientIsDropped(t *testing.T) {
	addr, _ := startSMB(t, func(h *testkit.Harness) {
		h.Config.Timeouts.Login = testkit.Limit
	})
	conn := testkit.Dial(t, addr)
	_, err := conn.Write([]byte{0, 0, 0xff, 0xff})
	require.NoError(t, err)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(testkit.Tick):
				_, _ = conn.Write([]byte{0})
			}
		}
	}()

	start := time.Now()
	_, _ = conn.Read(make([]byte, 1))
	assert.Less(t, time.Since(start), testkit.Timeout/2)
}
