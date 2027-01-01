/*
©AngelaMos | 2026
handler.go

FTP command handler and data channel management for the honeypot

Implements the FTP control protocol with USER/PASS authentication,
PASV and EPSV data channels for directory listings, and STOR upload
capture limited to 1MB per file. Presents a realistic ProFTPD
environment with fake directory listings that mirror an Ubuntu server
layout. CWD accepts any directory, but only / has entries. The state of
the login is kept but never checked, so commands also work without one.

Data ports come from a configured range, because a container has to
publish them in advance. EPSV names only the port, while PASV also
names an address, which behind NAT is not the one the client can reach.
*/

package ftpd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	stateInit = iota
	stateUser
	stateAuth
)

const (
	dataConnectTimeout = 10 * time.Second
	dataConnFailed     = "Cannot open data connection"
)

type ftpConn struct {
	ctrl            net.Conn
	reader          *bufio.Reader
	state           int
	username        string
	cwd             string
	binary          bool
	passiveIP       net.IP
	passivePorts    config.PortRange
	transferTimeout time.Duration
	passive         *net.TCPListener
}

func (s *FTPService) newConn(conn net.Conn) *ftpConn {
	return &ftpConn{
		ctrl: conn,
		reader: bufio.NewReaderSize(
			conn, config.DefaultMaxLineLength,
		),
		cwd:             "/",
		passiveIP:       s.passiveIP,
		passivePorts:    s.cfg.FTP.PassivePorts,
		transferTimeout: s.cfg.Timeouts.Transfer,
	}
}

func (f *ftpConn) reply(code int, msg string) {
	fmt.Fprintf(f.ctrl, "%d %s\r\n", code, msg)
}

func (f *ftpConn) readLine() (string, string, error) {
	raw, err := f.reader.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		f.reply(500, "Command line too long")
	}
	if err != nil {
		return "", "", err
	}

	line := strings.TrimRight(string(raw), "\r\n")
	parts := strings.SplitN(line, " ", 2)
	cmd := strings.ToUpper(parts[0])

	arg := ""
	if len(parts) > 1 {
		arg = parts[1]
	}

	return cmd, arg, nil
}

type cmdResult struct {
	cmd      string
	arg      string
	quit     bool
	loggedIn bool
	upload   *upload
}

func (f *ftpConn) dispatch(
	ctx context.Context, cmd, arg string,
) cmdResult {
	res := cmdResult{cmd: cmd, arg: arg}

	switch cmd {
	case "USER":
		f.username = arg
		f.state = stateUser
		f.reply(
			331, "Password required for "+arg,
		)

	case "PASS":
		f.state = stateAuth
		f.reply(
			230, "User "+f.username+" logged in",
		)
		res.loggedIn = true

	case "SYST":
		f.reply(215, "UNIX Type: L8")

	case "FEAT":
		fmt.Fprintf(
			f.ctrl,
			"211-Features:\r\n"+
				" EPSV\r\n"+
				" PASV\r\n"+
				" UTF8\r\n"+
				" SIZE\r\n"+
				"211 End\r\n",
		)

	case "PWD", "XPWD":
		f.reply(
			257,
			fmt.Sprintf(`"%s"`, f.cwd),
		)

	case "CWD", "XCWD":
		target := resolveFTPPath(arg, f.cwd)
		if len(target) > config.DefaultMaxPathLength {
			f.reply(550, arg+": File name too long")
			break
		}
		f.cwd = target
		f.reply(250, "CWD command successful")

	case "CDUP":
		f.cwd = parentFTPPath(f.cwd)
		f.reply(250, "CWD command successful")

	case "TYPE":
		f.binary = strings.ToUpper(arg) == "I"
		f.reply(200, "Type set")

	case "PASV":
		f.enterPassive()

	case "EPSV":
		f.enterExtendedPassive(arg)

	case "LIST", "NLST":
		f.transfer(ctx, func(data net.Conn) {
			fmt.Fprint(data, fakeDirListing(f.cwd))
		})

	case "RETR":
		f.closePassive()
		f.reply(
			550,
			arg+": No such file or directory",
		)

	case "STOR":
		f.transfer(ctx, func(data net.Conn) {
			res.upload = readUpload(data)
		})

	case "SIZE":
		f.reply(550, arg+": No such file")

	case "MDTM":
		f.reply(550, arg+": No such file")

	case "MKD", "XMKD":
		f.reply(
			257,
			fmt.Sprintf(`"%s" created`, arg),
		)

	case "RMD", "XRMD", "DELE":
		f.reply(250, "OK")

	case "RNFR":
		f.reply(350, "Awaiting new name")

	case "RNTO":
		f.reply(250, "Rename successful")

	case "NOOP":
		f.reply(200, "OK")

	case "HELP":
		f.reply(214, "No help available")

	case "QUIT":
		f.reply(221, "Goodbye")
		res.quit = true

	default:
		f.reply(502, "Command not implemented")
	}

	return res
}

func (f *ftpConn) enterPassive() {
	port, ok := f.listenPassive()
	if !ok {
		f.reply(425, dataConnFailed)
		return
	}

	ip := f.passiveIP
	if ip == nil {
		ip = localIPv4(f.ctrl)
	}
	f.reply(227, fmt.Sprintf(
		"Entering Passive Mode (%d,%d,%d,%d,%d,%d)",
		ip[0], ip[1], ip[2], ip[3], port/256, port%256,
	))
}

func (f *ftpConn) enterExtendedPassive(arg string) {
	if strings.EqualFold(arg, "ALL") {
		f.reply(200, "EPSV ALL command successful")
		return
	}

	port, ok := f.listenPassive()
	if !ok {
		f.reply(425, dataConnFailed)
		return
	}
	f.reply(229, fmt.Sprintf(
		"Entering Extended Passive Mode (|||%d|)", port,
	))
}

func (f *ftpConn) listenPassive() (int, bool) {
	f.closePassive()

	ports := f.passivePorts
	for port := ports.First; port <= ports.Last; port++ {
		listener, err := net.ListenTCP(
			"tcp", &net.TCPAddr{Port: port},
		)
		if err != nil {
			continue
		}
		f.passive = listener
		if addr, ok := listener.Addr().(*net.TCPAddr); ok {
			return addr.Port, true
		}
	}
	return 0, false
}

func (f *ftpConn) closePassive() {
	if f.passive != nil {
		_ = f.passive.Close()
		f.passive = nil
	}
}

func localIPv4(conn net.Conn) net.IP {
	if addr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		if ip := addr.IP.To4(); ip != nil {
			return ip
		}
	}
	return net.IPv4(127, 0, 0, 1).To4()
}

func (f *ftpConn) transfer(
	ctx context.Context, exchange func(data net.Conn),
) {
	if f.passive == nil {
		f.reply(425, "Use PASV first")
		return
	}
	f.reply(150, "Opening data connection")

	data := f.acceptData(ctx)
	if data == nil {
		f.reply(425, dataConnFailed)
		return
	}

	stop := context.AfterFunc(ctx, func() { _ = data.Close() })
	exchange(data)
	stop()
	_ = data.Close()

	f.reply(226, "Transfer complete")
}

func (f *ftpConn) acceptData(ctx context.Context) net.Conn {
	defer f.closePassive()

	listener := f.passive
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	_ = listener.SetDeadline(time.Now().Add(dataConnectTimeout))

	client, _ := types.RemoteAddr(f.ctrl)
	for {
		data, err := listener.Accept()
		if err != nil {
			return nil
		}
		if ip, _ := types.RemoteAddr(data); ip == client {
			_ = data.SetDeadline(time.Now().Add(f.transferTimeout))
			return data
		}
		_ = data.Close()
	}
}

func fakeDirListing(cwd string) string {
	now := time.Now()
	month := now.AddDate(0, -1, 0).Format("Jan 02 15:04")
	old := now.AddDate(0, -6, 0).Format("Jan 02 15:04")

	lines := []string{
		fmt.Sprintf(
			"drwxr-xr-x 2 root root 4096 %s .",
			month,
		),
		fmt.Sprintf(
			"drwxr-xr-x 3 root root 4096 %s ..",
			month,
		),
	}

	if cwd == "/" {
		lines = append(lines,
			fmt.Sprintf(
				"drwxr-xr-x 2 root root 4096 %s bin",
				month,
			),
			fmt.Sprintf(
				"drwxr-xr-x 5 root root 4096 %s etc",
				month,
			),
			fmt.Sprintf(
				"drwxr-xr-x 3 root root 4096 %s home",
				month,
			),
			fmt.Sprintf(
				"drwxr-xr-x 2 root root 4096 %s tmp",
				month,
			),
			fmt.Sprintf(
				"drwxr-xr-x 8 root root 4096 %s var",
				month,
			),
			fmt.Sprintf(
				"-rw-r--r-- 1 root root  220 %s .bashrc",
				old,
			),
		)
	}

	return strings.Join(lines, "\r\n") + "\r\n"
}

func resolveFTPPath(path, cwd string) string {
	if strings.HasPrefix(path, "/") {
		return cleanFTPPath(path)
	}
	if cwd == "/" {
		return cleanFTPPath("/" + path)
	}
	return cleanFTPPath(cwd + "/" + path)
}

func parentFTPPath(path string) string {
	if path == "/" {
		return "/"
	}
	parts := strings.Split(path, "/")
	if len(parts) <= 2 {
		return "/"
	}
	return strings.Join(parts[:len(parts)-1], "/")
}

func cleanFTPPath(path string) string {
	parts := strings.Split(path, "/")
	var clean []string
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			if len(clean) > 0 {
				clean = clean[:len(clean)-1]
			}
			continue
		}
		clean = append(clean, p)
	}
	if len(clean) == 0 {
		return "/"
	}
	return "/" + strings.Join(clean, "/")
}
