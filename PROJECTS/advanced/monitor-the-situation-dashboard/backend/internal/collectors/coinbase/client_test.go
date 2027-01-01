/*
©AngelaMos | 2026
client_test.go

Tests for the WebSocket client, against a local server in place of Coinbase

fakeServer waits for two subscriptions and then sends its frames. With several
sessions each connection gets the next one, and hangs up after it unless it is
the last. loadFixture reads a message from testdata and sets its time to now, or
the client would refuse the price as too old.

Tests:
  Dial subscribes to the ticker of the products and to the heartbeats
  Every price of a snapshot is read
  A ticker without a product, a price or a volume is unusable
  The time in a heartbeat is read

Connects to:
  client.go - the code under test
  collector_test.go, readloop_test.go - use fakeServer and loadFixture as well
*/

package coinbase_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/coinbase"
)

type fakeServer struct {
	t        *testing.T
	sessions [][][]byte
	received []string
	mu       sync.Mutex
	srv      *httptest.Server
}

func newFakeServer(t *testing.T, frames ...[]byte) *fakeServer {
	t.Helper()
	return newServerWithSessions(t, frames)
}

func newServerWithSessions(t *testing.T, sessions ...[][]byte) *fakeServer {
	t.Helper()
	fs := &fakeServer{t: t, sessions: sessions}
	fs.srv = httptest.NewServer(http.HandlerFunc(fs.handle))
	t.Cleanup(fs.srv.Close)
	return fs
}

func (fs *fakeServer) URL() string {
	return "ws" + strings.TrimPrefix(fs.srv.URL, "http")
}

func (fs *fakeServer) Received() []string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	out := make([]string, len(fs.received))
	copy(out, fs.received)
	return out
}

func (fs *fakeServer) handle(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()

	fs.mu.Lock()
	frames, isLast := fs.sessions[0], len(fs.sessions) == 1
	if !isLast {
		fs.sessions = fs.sessions[1:]
	}
	fs.mu.Unlock()

	for i := 0; i < 2; i++ {
		_, msg, err := conn.Read(ctx)
		if err != nil {
			return
		}
		fs.mu.Lock()
		fs.received = append(fs.received, string(msg))
		fs.mu.Unlock()
	}

	for _, frame := range frames {
		if err := conn.Write(ctx, websocket.MessageText, frame); err != nil {
			return
		}
	}
	if isLast {
		<-conn.CloseRead(ctx).Done()
	}
}

var sentAt = regexp.MustCompile(`"timestamp": "[^"]+"`)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	recorded, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	require.Regexp(t, sentAt, string(recorded))
	return sentAt.ReplaceAll(recorded, fmt.Appendf(nil,
		`"timestamp": %q`, time.Now().UTC().Format(time.RFC3339Nano)))
}

func TestClient_DialSubscribesTickerAndHeartbeats(t *testing.T) {
	fs := newFakeServer(t,
		loadFixture(t, "subscriptions.json"),
		loadFixture(t, "ticker.json"),
	)

	d := coinbase.NewWSDialer(coinbase.DialerConfig{
		URL:        fs.URL(),
		ProductIDs: []string{"BTC-USD", "ETH-USD"},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := d.Dial(ctx)
	require.NoError(t, err)
	defer conn.Close()

	frame, err := conn.ReadFrame(ctx)
	require.NoError(t, err)
	require.Equal(t, coinbase.FrameTypeSubscriptions, frame.Kind)

	frame, err = conn.ReadFrame(ctx)
	require.NoError(t, err)
	require.Equal(t, coinbase.FrameTypeTicker, frame.Kind)
	require.Len(t, frame.Tickers, 1)
	require.Equal(t, "BTC-USD", frame.Tickers[0].ProductID)
	require.Equal(t, "60000.49", frame.Tickers[0].Price.String())

	require.Eventually(t, func() bool {
		recv := fs.Received()
		if len(recv) < 2 {
			return false
		}
		var subTicker, subHB struct {
			Type       string   `json:"type"`
			ProductIDs []string `json:"product_ids"`
			Channel    string   `json:"channel"`
		}
		if err := json.Unmarshal([]byte(recv[0]), &subTicker); err != nil {
			return false
		}
		if err := json.Unmarshal([]byte(recv[1]), &subHB); err != nil {
			return false
		}
		return subTicker.Type == "subscribe" &&
			subTicker.Channel == "ticker" &&
			len(subTicker.ProductIDs) == 2 &&
			subHB.Type == "subscribe" &&
			subHB.Channel == "heartbeats"
	}, time.Second, 20*time.Millisecond)
}

func readFirstFrame(t *testing.T, frame []byte) (coinbase.Frame, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := coinbase.NewWSDialer(coinbase.DialerConfig{
		URL: newFakeServer(t, frame).URL(),
	}).Dial(ctx)
	require.NoError(t, err)
	defer conn.Close()
	return conn.ReadFrame(ctx)
}

func TestClient_ReadsEveryTickerOfASnapshot(t *testing.T) {
	one := loadFixture(t, "snapshot.json")
	const ticker = `{"product_id":"ETH-USD","price":"3000","volume_24_h":"9"}`
	two := bytes.Replace(one,
		[]byte(`"tickers": [`), []byte(`"tickers": [`+ticker+`,`), 1)
	for want, answer := range map[string][]byte{
		"BTC-USD 60000.5":               one,
		"ETH-USD 3000, BTC-USD 60000.5": two,
	} {
		frame, err := readFirstFrame(t, answer)
		require.NoError(t, err)
		require.Equal(t, coinbase.FrameTypeSnapshot, frame.Kind)
		tickers := []string{}
		for _, tk := range frame.Tickers {
			tickers = append(tickers, tk.ProductID+" "+tk.Price.String())
		}
		require.Equal(t, want, strings.Join(tickers, ", "))
	}
}

func TestClient_ATickerWithoutProductPriceOrVolumeIsUnusable(t *testing.T) {
	usual := string(loadFixture(t, "ticker.json"))
	for complete, incomplete := range map[string]string{
		`"product_id"`:        `"product"`,
		`"price"`:             `"last_price"`,
		`"price": "60000.49"`: `"price": "0"`,
		`"volume_24_h"`:       `"volume"`,
	} {
		_, err := readFirstFrame(t,
			[]byte(strings.ReplaceAll(usual, complete, incomplete)))
		require.ErrorIs(t, err, coinbase.ErrFrameUnusable, incomplete)
		require.ErrorContains(t, err, incomplete)
	}
}

func TestClient_DecodeHeartbeatExposesCurrentTime(t *testing.T) {
	fs := newFakeServer(t,
		loadFixture(t, "subscriptions.json"),
		loadFixture(t, "heartbeats.json"),
	)

	d := coinbase.NewWSDialer(
		coinbase.DialerConfig{URL: fs.URL(), ProductIDs: []string{"BTC-USD"}},
	)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := d.Dial(ctx)
	require.NoError(t, err)
	defer conn.Close()

	for {
		frame, err := conn.ReadFrame(ctx)
		require.NoError(t, err)
		if frame.Kind == coinbase.FrameTypeHeartbeats {
			require.False(t, frame.HeartbeatTime.IsZero())
			return
		}
	}
}
