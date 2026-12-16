package remotehelper

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"relaycat/internal/singbox"
)

// verifyProxyWithSingBox performs a real end-to-end check through the running
// server: a transient local sing-box SOCKS client authenticates with the first
// active SIP023 user and tunnels both a TCP echo and a UDP echo. This proves
// the deployed config, SS2022 user keys, TCP and UDP relay all work.
func (s *Server) verifyProxyWithSingBox(ctx context.Context, cfg *singbox.ServerConfig, host string) (VerifyOutcome, error) {
	in := cfg.Inbounds[0]
	if len(in.Users) == 0 {
		return VerifyOutcome{Listener: true, Note: "no active users; listener-only verification"}, nil
	}
	user := in.Users[0]
	composite := in.Password + ":" + user.Password
	secrets := []string{in.Password, user.Password, composite}
	defer zero([]byte(composite))

	tcpEcho, tcpAddr, err := startTCPEcho()
	if err != nil {
		return VerifyOutcome{}, fmt.Errorf("start tcp echo: %w", err)
	}
	defer tcpEcho.Close()
	udpEcho, udpAddr, err := startUDPEcho()
	if err != nil {
		return VerifyOutcome{}, fmt.Errorf("start udp echo: %w", err)
	}
	defer udpEcho.Close()

	socksPort, err := freeTCPPort()
	if err != nil {
		return VerifyOutcome{}, err
	}
	runDir := s.Paths.RunDir
	if runDir == "" {
		runDir = os.TempDir()
	}
	tmpDir, err := os.MkdirTemp(runDir, "relaycat-verify-")
	if err != nil {
		return VerifyOutcome{}, fmt.Errorf("create verification directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	clientConfig := map[string]any{
		"log": map[string]any{"level": "error", "timestamp": false},
		"inbounds": []map[string]any{{
			"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socksPort,
		}},
		"outbounds": []map[string]any{{
			"type": "shadowsocks", "tag": "proxy",
			"server": host, "server_port": in.ListenPort,
			"method": in.Method, "password": composite,
		}},
		"route": map[string]any{"final": "proxy"},
	}
	rawCfg, err := json.Marshal(clientConfig)
	if err != nil {
		return VerifyOutcome{}, err
	}
	defer zero(rawCfg)
	clientPath := filepath.Join(tmpDir, "client.json")
	if err := os.WriteFile(clientPath, rawCfg, 0o600); err != nil {
		return VerifyOutcome{}, fmt.Errorf("write verification client config: %w", err)
	}

	verifyCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(verifyCtx, s.Paths.SingBoxBin, "run", "-c", clientPath)
	var out limitedBuffer
	out.limit = 8192
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		return VerifyOutcome{}, fmt.Errorf("start verification client: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}()

	socksAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
	if err := waitForSOCKS(verifyCtx, socksAddr, done); err != nil {
		msg := singbox.SanitizeOutput(out.Bytes(), secrets)
		if msg != "" {
			return VerifyOutcome{}, fmt.Errorf("%w (client output: %s)", err, msg)
		}
		return VerifyOutcome{}, err
	}

	result := VerifyOutcome{Listener: true, Proxy: true}
	if err := tcpThroughSOCKS(socksAddr, tcpAddr); err != nil {
		return VerifyOutcome{}, fmt.Errorf("TCP proxy verification failed: %w", err)
	}
	result.TCP = true
	if err := udpThroughSOCKS(socksAddr, udpAddr); err != nil {
		return VerifyOutcome{}, fmt.Errorf("UDP proxy verification failed: %w", err)
	}
	result.UDP = true
	return result, nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			b.buf.Write(p[:remaining])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte { return b.buf.Bytes() }

func freeTCPPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func startTCPEcho() (net.Listener, *net.TCPAddr, error) {
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		return nil, nil, err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(conn, io.LimitReader(conn, 4096))
			}(c)
		}
	}()
	return l, l.Addr().(*net.TCPAddr), nil
}

func startUDPEcho() (net.PacketConn, *net.UDPAddr, error) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		return nil, nil, err
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc, pc.LocalAddr().(*net.UDPAddr), nil
}

func waitForSOCKS(ctx context.Context, addr string, done <-chan error) error {
	deadline := time.Now().Add(6 * time.Second)
	for {
		select {
		case err := <-done:
			if err == nil {
				return errors.New("verification client exited before SOCKS was ready")
			}
			return fmt.Errorf("verification client exited before SOCKS was ready: %v", err)
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("verification client SOCKS port did not become ready")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func socksGreeting(conn net.Conn) error {
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		return fmt.Errorf("SOCKS5 greeting rejected: %v", reply)
	}
	return nil
}

func readSOCKSAddr(r io.Reader, atyp byte, first []byte) (string, int, error) {
	var host string
	switch atyp {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		host = net.IP(buf).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		buf := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		host = string(buf)
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		host = net.IP(buf).String()
	default:
		return "", 0, fmt.Errorf("unsupported SOCKS5 address type %d", atyp)
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", 0, err
	}
	_ = first
	return host, int(binary.BigEndian.Uint16(p[:])), nil
}

func readSOCKSReply(r io.Reader) (string, int, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return "", 0, err
	}
	if head[0] != 0x05 {
		return "", 0, fmt.Errorf("unexpected SOCKS version %d", head[0])
	}
	if head[1] != 0x00 {
		return "", 0, fmt.Errorf("SOCKS5 request failed with reply code %d", head[1])
	}
	return readSOCKSAddr(r, head[3], nil)
}

func tcpThroughSOCKS(proxyAddr string, target *net.TCPAddr) error {
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := socksGreeting(conn); err != nil {
		return err
	}
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, target.IP.To4()...)
	req = binary.BigEndian.AppendUint16(req, uint16(target.Port))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	if _, _, err := readSOCKSReply(conn); err != nil {
		return err
	}
	payload := []byte("relaycat-tcp-probe-" + strconv.FormatInt(time.Now().UnixNano(), 10))
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return fmt.Errorf("read TCP echo: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return errors.New("TCP echo payload mismatch")
	}
	return nil
}

func udpThroughSOCKS(proxyAddr string, target *net.UDPAddr) error {
	control, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return err
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(10 * time.Second))
	if err := socksGreeting(control); err != nil {
		return err
	}
	if _, err := control.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	relayHost, relayPort, err := readSOCKSReply(control)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(relayHost); ip == nil || ip.IsUnspecified() {
		relayHost = "127.0.0.1"
	}
	relayAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(relayHost, strconv.Itoa(relayPort)))
	if err != nil {
		return err
	}
	udp, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		return err
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(10 * time.Second))
	payload := []byte("relaycat-udp-probe-" + strconv.FormatInt(time.Now().UnixNano(), 10))
	packet := []byte{0x00, 0x00, 0x00, 0x01}
	packet = append(packet, target.IP.To4()...)
	packet = binary.BigEndian.AppendUint16(packet, uint16(target.Port))
	packet = append(packet, payload...)
	if _, err := udp.Write(packet); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, err := udp.Read(buf)
	if err != nil {
		return fmt.Errorf("read UDP relay response: %w", err)
	}
	if n < 10 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
		return errors.New("malformed SOCKS5 UDP response header")
	}
	atyp := buf[3]
	var offset int
	switch atyp {
	case 0x01:
		offset = 4 + 4 + 2
	case 0x04:
		offset = 4 + 16 + 2
	case 0x03:
		if n < 5 {
			return errors.New("short SOCKS5 UDP response")
		}
		offset = 4 + 1 + int(buf[4]) + 2
	default:
		return fmt.Errorf("unsupported UDP response address type %d", atyp)
	}
	if n <= offset {
		return errors.New("empty SOCKS5 UDP response payload")
	}
	if !bytes.Equal(buf[offset:n], payload) {
		return errors.New("UDP echo payload mismatch")
	}
	return nil
}
