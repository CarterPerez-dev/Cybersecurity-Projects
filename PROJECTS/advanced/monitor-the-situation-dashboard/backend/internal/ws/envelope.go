/*
©AngelaMos | 2026
envelope.go

Builds the message in which an event is sent to the browsers

The message is a JSON object with the topic as ch, the payload as data and the
time of sending as ts. The payload has to be JSON already, because it is copied
as it is. Without one, data is null.

Key exports:
  EncodeEnvelope - Returns the message

Connects to:
  hub.go - encodes each event once for all connections
  ws.ts - reads the message in the browser
*/

package ws

import (
	"bytes"
	"encoding/json"
	"time"
)

func EncodeEnvelope(channel string, payload []byte) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(`{"ch":`)
	chRaw, err := json.Marshal(channel)
	if err != nil {
		return nil, err
	}
	buf.Write(chRaw)
	buf.WriteString(`,"data":`)
	if len(payload) == 0 {
		buf.WriteString("null")
	} else {
		buf.Write(payload)
	}
	buf.WriteString(`,"ts":`)
	tsRaw, err := json.Marshal(time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	buf.Write(tsRaw)
	buf.WriteByte('}')
	return buf.Bytes(), nil
}
