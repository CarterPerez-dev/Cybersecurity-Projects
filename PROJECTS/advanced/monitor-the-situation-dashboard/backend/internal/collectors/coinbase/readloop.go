/*
©AngelaMos | 2026
readloop.go

Loop that reads a connection and hands every frame to a handler

A gap in the sequence numbers is logged and nothing more, because the next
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
	seq *Sequencer,
	handler FrameHandler,
) error {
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

		switch frame.Kind {
		case FrameTypeUnknown, FrameTypeSubscriptions:
		case FrameTypeSnapshot:
			seq.Reset()
			_ = seq.Observe(frame.SequenceNum)
		case FrameTypeTicker, FrameTypeHeartbeats:
			if seq.Observe(frame.SequenceNum) {
				slog.Default().Warn("coinbase seq gap (non-fatal)",
					"channel_kind", frame.Kind,
					"seq", frame.SequenceNum,
				)
			}
		}

		if err := handler(ctx, frame); err != nil {
			return err
		}
	}
}
