/*
©AngelaMos | 2026
wall_test.go

Tests that no alert gets into the private network

The private receivers listen on 127.0.0.1 and must not see a single connection.
The tests replace what the network would do: nameserver answers for the DNS, and
publicly makes a public address lead to a server of the test. They belong to the
package itself, because only the client inside the sender has the wall.

Tests:
  Private and special addresses are refused, in each of their forms, and the
    public ones next to them are not
  A name that points into the private network by the time of the alert gets
    nothing, and is not tried again
  Neither does the target of a redirect
  With AllowPrivateHosts all of that is possible

Connects to:
  wall.go, sender.go - the code under test
*/

package webhook

import (
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
)

const publicAddress = "8.8.8.8"

func TestSender_RefusesAddressesThatAreNotPublic(t *testing.T) {
	t.Parallel()
	s := NewSender(Config{})
	for _, host := range []string{
		"0.0.0.0", "0.1.2.3", "10.0.0.1", "10.255.255.255",
		"100.64.0.1", "100.127.255.255", "127.0.0.1", "127.255.255.254",
		"169.254.169.254", "172.16.0.1", "172.31.255.255",
		"192.0.0.1", "192.0.0.170", "192.0.2.1", "192.88.99.1",
		"192.168.1.1", "198.18.0.1", "198.19.255.255", "198.51.100.7",
		"203.0.113.45", "224.0.0.1", "239.255.255.255", "240.0.0.1",
		"255.255.255.255",
		"[::]", "[::1]", "[::10.0.0.1]", "[::ffff:10.0.0.1]",
		"[::ffff:127.0.0.1]", "[64:ff9b::a00:1]", "[64:ff9b::169.254.169.254]",
		"[64:ff9b:1::a00:1]", "[100::1]", "[100:0:0:1::1]", "[2001::1]",
		"[2001:2::1]", "[2001:db8::1]", "[2002:a00:1::1]", "[3fff::1]",
		"[5f00::1]", "[fc00::1]", "[fd00::1]", "[fe80::1]", "[fe80::1%25eth0]",
		"[fec0::1]", "[ff02::1]", "localhost",
	} {
		t.Run(host, func(t *testing.T) {
			t.Parallel()
			require.ErrorIs(
				t,
				s.Validate(context.Background(), "http://"+host+":6379/x"),
				ErrBlockedHost,
			)
		})
	}
}

func TestSender_TakesPublicAddresses(t *testing.T) {
	t.Parallel()
	s := NewSender(Config{})
	for _, host := range []string{
		publicAddress, "1.1.1.1", "9.255.255.255", "11.0.0.0",
		"100.63.255.255", "100.128.0.0", "126.255.255.255", "128.0.0.0",
		"169.253.255.255", "169.255.0.0", "172.15.255.255", "172.32.0.0",
		"192.0.1.0", "192.167.255.255", "192.169.0.0", "198.17.255.255",
		"198.20.0.0", "223.255.255.255",
		"[2001:4860:4860::8888]", "[2606:4700:4700::1111]", "[2003::1]",
		"[64:ff9b::808:808]", "[::ffff:8.8.8.8]",
	} {
		t.Run(host, func(t *testing.T) {
			t.Parallel()
			require.NoError(
				t, s.Validate(context.Background(), "https://"+host+"/x"),
			)
		})
	}
}

type privateReceiver struct {
	*httptest.Server
	connections atomic.Int32
}

func newPrivateReceiver(t *testing.T) *privateReceiver {
	t.Helper()
	r := &privateReceiver{Server: httptest.NewUnstartedServer(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	)}
	r.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			r.connections.Add(1)
		}
	}
	r.Start()
	t.Cleanup(r.Close)
	return r
}

func (r *privateReceiver) port(t *testing.T) string {
	t.Helper()
	_, port, err := net.SplitHostPort(r.Listener.Addr().String())
	require.NoError(t, err)
	return port
}

type nameserver struct {
	mu      sync.Mutex
	answers []netip.Addr
	asked   int
}

func answerNames(t *testing.T, answers ...string) *nameserver {
	t.Helper()
	ns := &nameserver{}
	for _, answer := range answers {
		ns.answers = append(ns.answers, netip.MustParseAddr(answer))
	}
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go ns.answer(t, server)
			return client, nil
		},
	}
	t.Cleanup(func() { net.DefaultResolver = original })
	return ns
}

func (ns *nameserver) next() netip.Addr {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.asked++
	return ns.answers[min(ns.asked, len(ns.answers))-1]
}

func (ns *nameserver) lookups() int {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	return ns.asked
}

func (ns *nameserver) answer(t *testing.T, conn net.Conn) {
	const (
		headerLen     = 12
		typeAndClass  = 4
		typeA         = 1
		isAnswer      = 0x8180
		nameInHeader  = 0xc00c
		classInternet = 1
	)
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	var length uint16
	if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
		t.Errorf("read length: %v", err)
		return
	}
	query := make([]byte, length)
	if _, err := io.ReadFull(conn, query); err != nil {
		t.Errorf("read query: %v", err)
		return
	}
	end := headerLen
	for query[end] != 0 {
		end += 1 + int(query[end])
	}
	asked := binary.BigEndian.Uint16(query[end+1:])
	question := query[headerLen : end+1+typeAndClass]

	answers, record := uint16(0), []byte(nil)
	if asked == typeA {
		address := ns.next().As4()
		answers = 1
		for _, field := range []uint16{
			nameInHeader, typeA, classInternet, 0, 0, uint16(len(address)),
		} {
			record = binary.BigEndian.AppendUint16(record, field)
		}
		record = append(record, address[:]...)
	}
	header := query[:2:2]
	for _, field := range []uint16{isAnswer, 1, answers, 0, 0} {
		header = binary.BigEndian.AppendUint16(header, field)
	}
	reply := slices.Concat(header, question, record)
	message := binary.BigEndian.AppendUint16(
		nil, uint16(min(len(reply), math.MaxUint16)),
	)
	if _, err := conn.Write(append(message, reply...)); err != nil {
		t.Errorf("write: %v", err)
	}
}

func alertTo(url string) (event.NotifyInfo, *event.Event) {
	return event.NotifyInfo{TokenID: "tokwh01abcde", WebhookURL: url},
		&event.Event{ID: 7}
}

func TestSender_ANameThatChangesLeadsNowhere(t *testing.T) {
	receiver := newPrivateReceiver(t)
	names := answerNames(t, publicAddress, "127.0.0.1")
	info, evt := alertTo("http://changing.example:" + receiver.port(t) + "/x")

	err := NewSender(Config{
		MaxTries: 3, InitialInterval: time.Millisecond,
	}).Send(context.Background(), info, evt)

	require.ErrorIs(t, err, ErrBlockedHost)
	require.Zero(t, receiver.connections.Load(),
		"even a connection without a request says that a port is open")
	require.Equal(t, 2, names.lookups(), "another attempt would end the same")
}

func TestSender_ANameMayChangeWhereItIsAllowed(t *testing.T) {
	receiver := newPrivateReceiver(t)
	answerNames(t, "127.0.0.1")
	info, evt := alertTo("http://changing.example:" + receiver.port(t) + "/x")

	require.NoError(t, NewSender(Config{
		AllowPrivateHosts: true,
	}).Send(context.Background(), info, evt))

	require.Equal(t, int32(1), receiver.connections.Load())
}

func publicly(t *testing.T, s *Sender, server *httptest.Server) string {
	t.Helper()
	const address = publicAddress + ":80"
	transport, ok := s.httpClient.Transport.(*http.Transport)
	require.True(t, ok)
	dial := transport.DialContext
	transport.DialContext = func(
		ctx context.Context, network, target string,
	) (net.Conn, error) {
		if target == address {
			return net.Dial(network, server.Listener.Addr().String())
		}
		return dial(ctx, network, target)
	}
	return "http://" + address
}

func TestSender_ARedirectLeadsNowherePrivate(t *testing.T) {
	t.Parallel()
	receiver := newPrivateReceiver(t)
	var asked atomic.Int32
	front := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked.Add(1)
			http.Redirect(w, r, receiver.URL, http.StatusTemporaryRedirect)
		}),
	)
	t.Cleanup(front.Close)
	s := NewSender(Config{MaxTries: 3, InitialInterval: time.Millisecond})
	info, evt := alertTo(publicly(t, s, front) + "/hook")

	require.ErrorIs(
		t, s.Send(context.Background(), info, evt), ErrBlockedHost,
	)

	require.Equal(t, int32(1), asked.Load())
	require.Zero(t, receiver.connections.Load())
}
