/*
©AngelaMos | 2026
server.go

SSH honeypot service accepting all authentication attempts

Emulates an OpenSSH server with accept-all password and public key
callbacks. After authentication, provides an interactive shell with
a fake filesystem and command execution. Publishes connections, logins,
commands, and TCP tunnel requests to the event bus. A connection over
the rate limit of its address is closed without an event. Uses the SSH
server version banner from config to avoid honeypot fingerprinting.

Clients ask whether a public key would do before they prove that they
have its private half. Only the proof is a login. PublicKeyCallback
answers the question, and VerifiedPublicKeyCallback gets the proof.

One connection can hold a limited number of sessions. A session keeps
its slot until the client confirms the close, because the SSH library
stores up to 2 MiB of unread input for the channel until then.

The library queues 16 requests per channel and stops reading from the
connection when a queue is full. A shell or command therefore runs next
to the loop that takes the requests, and that loop never waits for it.
A loop that ends early still empties its queue, or the library would
never notice that the connection is closed.

A client over its event budget waits for its answers, and an answer that
cannot be sent shows that the client has left. A request may also ask
for no reply. Then nothing shows whether anybody is still there, so such
a request ends the connection once the budget is used up.
*/

package sshd

import (
	"context"
	"strings"
	"sync"

	"github.com/rs/zerolog"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sync/errgroup"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/netutil"
	"github.com/CarterPerez-dev/hive/internal/ratelimit"
	"github.com/CarterPerez-dev/hive/internal/session"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type SSHService struct {
	cfg      *config.Config
	events   *event.Publisher
	logger   zerolog.Logger
	tracker  *session.Tracker
	limiter  *ratelimit.IPLimiter
	hostkeys []ssh.Signer
}

func New(
	cfg *config.Config,
	events *event.Publisher,
	logger *zerolog.Logger,
	tracker *session.Tracker,
	limiter *ratelimit.IPLimiter,
	hostkeys []ssh.Signer,
) *SSHService {
	return &SSHService{
		cfg:      cfg,
		events:   events,
		logger:   logger.With().Str("service", "ssh").Logger(),
		tracker:  tracker,
		limiter:  limiter,
		hostkeys: hostkeys,
	}
}

func (s *SSHService) Name() string { return "ssh" }

func (s *SSHService) Start(ctx context.Context) error {
	return netutil.ListenAndServe(
		ctx, s.cfg.Addr(s.cfg.SSH.Port),
		netutil.Timeouts{
			Login: s.cfg.Timeouts.Login,
			Idle:  s.cfg.SSH.Timeout,
		},
		s.logger, s.handleConnection,
	)
}

type visitor struct {
	conn     ssh.Conn
	sess     *types.Session
	recorder *session.Recorder
}

func (s *SSHService) handleConnection(
	ctx context.Context, conn *netutil.Conn,
) {
	srcIP, srcPort := types.RemoteAddr(conn)
	if !s.limiter.Allow(srcIP) {
		return
	}

	sess := s.tracker.Start(
		s.cfg.Sensor.ID, types.ServiceSSH,
		srcIP, srcPort, s.cfg.SSH.Port,
	)
	defer s.tracker.End(sess.ID)

	_ = s.events.Publish(ctx, event.New(sess, types.EventConnect, nil))
	defer func() {
		_ = s.events.Publish(
			ctx, event.New(sess, types.EventDisconnect, nil),
		)
	}()

	sshConn, chans, reqs, err := ssh.NewServerConn(
		conn, s.serverConfig(ctx, sess),
	)
	if err != nil {
		return
	}
	defer func() { _ = sshConn.Close() }()

	conn.LoginDone()
	s.tracker.SetLogin(
		sess.ID, true, sshConn.User(),
		string(sshConn.ClientVersion()),
	)

	v := &visitor{
		conn: sshConn,
		sess: sess,
		recorder: session.NewRecorder(
			sess.ID, srcIP, s.cfg.Sensor.ID,
			defaultCols, defaultRows,
		),
	}
	defer s.saveRecording(v)

	var requests sync.WaitGroup
	defer requests.Wait()
	requests.Go(func() { s.handleGlobalRequests(ctx, reqs, v) })

	s.handleChannels(ctx, chans, v)
}

func (s *SSHService) serverConfig(
	ctx context.Context, sess *types.Session,
) *ssh.ServerConfig {
	record := func(c ssh.ConnMetadata, proof map[string]string) {
		proof["username"] = c.User()
		proof["client_version"] = string(c.ClientVersion())
		_ = s.events.Publish(ctx, event.New(
			sess, types.EventLoginSuccess, proof,
		))
	}

	cfg := &ssh.ServerConfig{
		ServerVersion: s.cfg.SSH.Banner,
		PasswordCallback: func(
			c ssh.ConnMetadata, password []byte,
		) (*ssh.Permissions, error) {
			record(c, map[string]string{
				"auth_method": "password",
				"password":    string(password),
			})
			return &ssh.Permissions{}, nil
		},
		PublicKeyCallback: func(
			ssh.ConnMetadata, ssh.PublicKey,
		) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
		VerifiedPublicKeyCallback: func(
			c ssh.ConnMetadata, key ssh.PublicKey,
			permissions *ssh.Permissions, _ string,
		) (*ssh.Permissions, error) {
			record(c, map[string]string{
				"auth_method": "publickey",
				"public_key": strings.TrimSpace(
					string(ssh.MarshalAuthorizedKey(key)),
				),
				"fingerprint": ssh.FingerprintSHA256(key),
			})
			return permissions, nil
		},
	}
	for _, key := range s.hostkeys {
		cfg.AddHostKey(key)
	}
	return cfg
}

func (s *SSHService) handleGlobalRequests(
	ctx context.Context,
	reqs <-chan *ssh.Request,
	v *visitor,
) {
	defer netutil.Recover(s.logger)
	defer ssh.DiscardRequests(reqs)

	for req := range reqs {
		if req.Type == "tcpip-forward" && s.publishTunnel(
			replyContext(ctx, req), v.sess, req.Type, req.Payload,
		) != nil {
			_ = v.conn.Close()
			return
		}
		_ = req.Reply(false, nil)
	}
}

func replyContext(
	ctx context.Context, req *ssh.Request,
) context.Context {
	if req.WantReply {
		return ctx
	}

	ended, end := context.WithCancel(ctx)
	end()
	return ended
}

func (s *SSHService) handleChannels(
	ctx context.Context,
	chans <-chan ssh.NewChannel,
	v *visitor,
) {
	sessions := new(errgroup.Group)
	sessions.SetLimit(config.DefaultMaxSSHSessions)
	defer func() { _ = sessions.Wait() }()
	defer discardChannels(chans)

	for newChan := range chans {
		switch kind := newChan.ChannelType(); kind {
		case "session":
			started := sessions.TryGo(func() error {
				defer netutil.Recover(s.logger)
				s.handleSession(ctx, newChan, v)
				return nil
			})
			if !started {
				_ = newChan.Reject(
					ssh.ConnectionFailed, "open failed",
				)
			}
		case "direct-tcpip":
			if s.publishTunnel(
				ctx, v.sess, kind, newChan.ExtraData(),
			) != nil {
				_ = v.conn.Close()
				return
			}
			_ = newChan.Reject(
				ssh.Prohibited, "not allowed",
			)
		default:
			_ = newChan.Reject(
				ssh.UnknownChannelType, "unknown",
			)
		}
	}
}

func discardChannels(chans <-chan ssh.NewChannel) {
	for range chans {
	}
}

func (s *SSHService) handleSession(
	ctx context.Context,
	newChan ssh.NewChannel,
	v *visitor,
) {
	ch, reqs, err := newChan.Accept()
	if err != nil {
		return
	}

	ctx, gone := context.WithCancel(ctx)
	sh := newShell(ch, v, s.cfg.SSH.Hostname, func(line string) error {
		return s.publishCommand(ctx, v.sess, line)
	})

	var running sync.WaitGroup
	defer running.Wait()
	defer ssh.DiscardRequests(reqs)
	defer gone()

	started := false
	for req := range reqs {
		if req.Type == "subsystem" && s.publishCommand(
			replyContext(ctx, req), v.sess,
			"subsystem "+textPayload(req.Payload),
		) != nil {
			_ = v.conn.Close()
			return
		}

		program := sh.program(req)
		if program == nil || started {
			_ = req.Reply(handleRequest(req, sh), nil)
			continue
		}

		started = true
		_ = req.Reply(true, nil)
		running.Go(func() {
			defer netutil.Recover(s.logger)
			defer func() { _ = ch.Close() }()
			program()
			_, _ = ch.SendRequest(
				"exit-status", false, ssh.Marshal(
					struct{ Code uint32 }{uint32(sh.context.ExitCode)},
				),
			)
		})
	}
}

func handleRequest(req *ssh.Request, sh *shell) bool {
	switch req.Type {
	case "pty-req":
		var pty struct {
			Term string
			Cols uint32
			Rows uint32
			Rest []byte `ssh:"rest"`
		}
		_ = ssh.Unmarshal(req.Payload, &pty)
		sh.resize(pty.Cols, pty.Rows)
		return true

	case "window-change":
		var window struct {
			Cols uint32
			Rows uint32
			Rest []byte `ssh:"rest"`
		}
		_ = ssh.Unmarshal(req.Payload, &window)
		sh.resize(window.Cols, window.Rows)
		return true

	case "env":
		return true

	default:
		return false
	}
}

func textPayload(payload []byte) string {
	var message struct {
		Text string
		Rest []byte `ssh:"rest"`
	}
	_ = ssh.Unmarshal(payload, &message)
	return message.Text
}

func (s *SSHService) saveRecording(v *visitor) {
	if v.recorder.EventCount() == 0 {
		return
	}

	if _, err := v.recorder.Save(s.cfg.Log.ReplayDir); err != nil {
		s.logger.Error().Err(err).
			Str("session_id", v.sess.ID).
			Msg("failed to save session recording")
	}
}

func (s *SSHService) publishCommand(
	ctx context.Context, sess *types.Session, command string,
) error {
	s.tracker.IncrCommandCount(sess.ID)

	return s.events.Publish(ctx, event.New(
		sess, types.EventCommand, map[string]string{
			"command":          command,
			eventFieldHostname: s.cfg.SSH.Hostname,
		},
	))
}

func (s *SSHService) publishTunnel(
	ctx context.Context,
	sess *types.Session,
	kind string,
	payload []byte,
) error {
	var endpoint struct {
		Host string
		Port uint32
		Rest []byte `ssh:"rest"`
	}
	_ = ssh.Unmarshal(payload, &endpoint)

	return s.events.Publish(ctx, event.New(
		sess, types.EventExploit, map[string]any{
			"tunnel": kind,
			"host":   endpoint.Host,
			"port":   endpoint.Port,
		},
		"lateral-movement", "mitre:T1021.004",
	))
}
