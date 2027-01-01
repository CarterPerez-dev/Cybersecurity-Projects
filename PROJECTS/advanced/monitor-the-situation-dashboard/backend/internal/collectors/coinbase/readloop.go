/*
©AngelaMos | 2026
readloop.go

Loop that reads a connection and hands every frame to a handler

The frames of all channels share one row of sequence numbers, which starts over
with every connection. A gap in it is logged and nothing more, because the next
ticker message carries the whole price again. ReadLoop runs until the context,
the connection or the handler ends it, and returns the reason as an error.

Connects to:
  collector.go - runs it for every connection
  client.go - ReadFrame() returns the frames
  sequencer.go - Observe() notices a gap
*/

package coinbase

import (
	"context"
	"log/slog"
)

type FrameHandler func(ctx context.Context, f Frame) error

func ReadLoop(
	ctx context.Context,
	conn *Conn,
	logger *slog.Logger,
	handler FrameHandler,
) error {
	seq := NewSequencer()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		frame, err := conn.ReadFrame(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}

		if seq.Observe(frame.SequenceNum) {
			logger.Warn("coinbase seq gap (non-fatal)",
				"channel_kind", frame.Kind,
				"seq", frame.SequenceNum,
			)
		}

		if err := handler(ctx, frame); err != nil {
			return err
		}
	}
}
