package upstream

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrNoCandidate = errors.New("no upstream proxy candidate available")
	ErrUnsupportedScheme = errors.New("unsupported upstream proxy scheme")
	ErrProxyAuth = errors.New("upstream proxy authentication failed")
	ErrProxyRejected = errors.New("upstream proxy rejected CONNECT")
)

type Proxy struct {
	ID string
	GroupID string
	Protocol string
	Host string
	Port uint16
	Username string
	Password string

	// Selection metadata is supplied by the group-scoped registry.
	Enabled bool
	Healthy bool
	Quarantined bool
	Weight int
	ActiveConnections int
	MaxConnections int
	SelectionsInWindow int64
}

// Selector must return only a candidate owned by groupID and honor exclusions.
type Selector interface {
	Select(ctx context.Context, groupID string) (Proxy, error)
}

type AttemptObserver interface {
	UpstreamAttemptFailed(ctx context.Context, groupID, proxyID string, err error)
	UpstreamAttemptSucceeded(ctx context.Context, groupID, proxyID string)
}

// AttemptMetricsObserver receives one event for every selected upstream attempt.
// Duration covers TCP connection plus proxy negotiation/CONNECT establishment.
type AttemptMetricsObserver interface {
	UpstreamAttemptCompleted(ctx context.Context, groupID, proxyID, chainID string, attempt int, result, failureCategory string, duration time.Duration)
}

type ConnectionTracker interface {
	ConnectionOpened(groupID,proxyID string)
	ConnectionClosed(groupID,proxyID string)
}

type stickyIdentityKey struct{}

// WithStickyIdentity attaches a stable, non-secret identity to a connection
// selection. Use the inbound credential ID/username, never its password.
func WithStickyIdentity(ctx context.Context, identity string) context.Context {
	return context.WithValue(ctx, stickyIdentityKey{}, identity)
}

func StickyIdentity(ctx context.Context) string {
	identity, _ := ctx.Value(stickyIdentityKey{}).(string)
	return identity
}

type excludedProxyIDsKey struct{}

// WithExcludedProxyIDs prevents a failed candidate from being selected again
// during the same connection-establishment retry cycle.
func WithExcludedProxyIDs(ctx context.Context, ids []string) context.Context {
	copyIDs := append([]string(nil), ids...)
	return context.WithValue(ctx, excludedProxyIDsKey{}, copyIDs)
}

func ExcludedProxyIDs(ctx context.Context) map[string]struct{} {
	ids, _ := ctx.Value(excludedProxyIDsKey{}).([]string)
	out := make(map[string]struct{}, len(ids))
	for _, id := range ids { out[id] = struct{}{} }
	return out
}

type Dialer struct {
	Selector Selector
	ConnectTimeout time.Duration
	TLSConfig *tls.Config
	MaxAttempts int
	AttemptsForGroup func(ctx context.Context,groupID string) int
	ConnectTimeoutForGroup func(ctx context.Context,groupID string) time.Duration
	Observer AttemptObserver
	MetricsObserver AttemptMetricsObserver
	Tracker ConnectionTracker
}

// DialContext retries only while establishing a new upstream tunnel. Once this
// method returns a connection, no payload has been replayed or retried.
func (d *Dialer) DialContext(ctx context.Context, groupID, network, address string) (net.Conn, error) {
	if d == nil || d.Selector == nil { return nil, ErrNoCandidate }
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	targetHost, targetPort, err := net.SplitHostPort(address)
	if err != nil || targetHost == "" || strings.ContainsAny(targetHost, "\x00\r\n\t ") {
		return nil, errors.New("invalid target host or address")
	}
	portNumber, portErr := strconv.Atoi(targetPort)
	if portErr != nil || portNumber < 1 || portNumber > 65535 {
		return nil, errors.New("invalid target port")
	}
	attempts := d.MaxAttempts
	if d.AttemptsForGroup != nil {
		if configured:=d.AttemptsForGroup(ctx,groupID);configured>0 { attempts=configured }
	}
	if attempts <= 0 { attempts = 3 }
	attemptDialer:=*d
	if d.ConnectTimeoutForGroup!=nil {
		if configured:=d.ConnectTimeoutForGroup(ctx,groupID);configured>0 { attemptDialer.ConnectTimeout=configured }
	}
	excluded := make([]string, 0, attempts)
	var chainBytes [16]byte
	chainID := ""
	if _, err := rand.Read(chainBytes[:]); err == nil { chainID = hex.EncodeToString(chainBytes[:]) }
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil { return nil, err }
		attemptCtx := WithExcludedProxyIDs(ctx, excluded)
		p, selectErr := d.Selector.Select(attemptCtx, groupID)
		if selectErr != nil {
			if lastErr != nil { return nil, fmt.Errorf("all upstream attempts failed: %w", lastErr) }
			return nil, selectErr
		}
		if p.ID == "" || p.GroupID != groupID || p.Host == "" || p.Port == 0 {
			return nil, errors.New("selector returned an invalid or cross-group upstream")
		}
		attemptStarted := time.Now()
		conn, dialErr := attemptDialer.dialSelected(attemptCtx, p, address)
		attemptDuration := time.Since(attemptStarted)
		metrics := d.MetricsObserver
		if metrics == nil {
			metrics, _ = d.Observer.(AttemptMetricsObserver)
		}
		if metrics != nil {
			result, category := "connected", ""
			if dialErr != nil {
				result = "failed"
				category = classifyAttemptFailure(dialErr)
			}
			metrics.UpstreamAttemptCompleted(ctx, groupID, p.ID, chainID, attempt+1, result, category, attemptDuration)
		}
		if dialErr == nil {
			if d.Observer != nil {
				if _, ok := d.Observer.(AttemptMetricsObserver); !ok { d.Observer.UpstreamAttemptSucceeded(ctx, groupID, p.ID) }
			}
			if d.Tracker != nil {
				d.Tracker.ConnectionOpened(groupID,p.ID)
				conn=&trackedConn{Conn:conn,tracker:d.Tracker,groupID:groupID,proxyID:p.ID}
			}
			return conn, nil
		}
		lastErr = dialErr
		excluded = append(excluded, p.ID)
		if d.Observer != nil {
			if _, ok := d.Observer.(AttemptMetricsObserver); !ok { d.Observer.UpstreamAttemptFailed(ctx, groupID, p.ID, dialErr) }
		}
	}
	return nil, fmt.Errorf("upstream connection failed after %d attempts: %w", len(excluded), lastErr)
}

func classifyAttemptFailure(err error) string {
	if errors.Is(err, ErrProxyAuth) { return "upstream_authentication" }
	if errors.Is(err, context.DeadlineExceeded) { return "upstream_timeout" }
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() { return "upstream_timeout" }
	return "upstream_connect"
}

type ProbeResult struct {
	Reachable bool
	Negotiated bool
	Egress bool
	Latency time.Duration
	FailureCategory string
}

// ProbeEndpoint checks only TCP reachability of the upstream proxy endpoint.
func (d *Dialer) ProbeEndpoint(ctx context.Context, p Proxy) ProbeResult {
	started := time.Now()
	conn, err := d.connectProxy(ctx, p)
	result := ProbeResult{Latency:time.Since(started)}
	if err != nil {
		result.FailureCategory = "proxy_connect"
		return result
	}
	_ = conn.Close()
	result.Reachable = true
	return result
}

// ProbeEgress performs the real upstream protocol handshake and CONNECT to an
// explicit operator-configured target. It never sends application payload.
func (d *Dialer) ProbeEgress(ctx context.Context, p Proxy, target string) ProbeResult {
	started := time.Now()
	conn, err := d.dialSelected(ctx, p, target)
	result := ProbeResult{Latency:time.Since(started)}
	if err != nil {
		result.FailureCategory = "proxy_negotiation_or_egress"
		if errors.Is(err, ErrProxyAuth) { result.FailureCategory = "proxy_authentication" }
		return result
	}
	_ = conn.Close()
	result.Reachable = true
	result.Negotiated = true
	result.Egress = true
	return result
}

func (d *Dialer) dialSelected(ctx context.Context, p Proxy, address string) (net.Conn, error) {
	switch strings.ToLower(p.Protocol) {
	case "socks5":
		return d.dialSOCKS5(ctx, p, address)
	case "http":
		return d.dialHTTP(ctx, p, address, false)
	case "https":
		return d.dialHTTP(ctx, p, address, true)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedScheme, p.Protocol)
	}
}

func (d *Dialer) connectProxy(ctx context.Context, p Proxy) (net.Conn, error) {
	timeout := d.ConnectTimeout
	if timeout <= 0 { timeout = 10 * time.Second }
	return (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext(
		ctx, "tcp", net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))),
	)
}

func (d *Dialer) deadline(ctx context.Context, conn net.Conn) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		timeout := d.ConnectTimeout
		if timeout <= 0 { timeout = 10 * time.Second }
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
}

func (d *Dialer) dialSOCKS5(ctx context.Context, p Proxy, target string) (net.Conn, error) {
	conn, err := d.connectProxy(ctx, p)
	if err != nil { return nil, fmt.Errorf("connect to SOCKS5 upstream: %w", err) }
	ok := false
	defer func() { if !ok { _ = conn.Close() } }()
	d.deadline(ctx, conn)
	defer conn.SetDeadline(time.Time{})

	method := byte(0)
	if p.Username != "" || p.Password != "" { method = 2 }
	if _, err = conn.Write([]byte{5, 1, method}); err != nil { return nil, err }
	var methodReply [2]byte
	if _, err = io.ReadFull(conn, methodReply[:]); err != nil { return nil, err }
	if methodReply[0] != 5 || methodReply[1] == 255 { return nil, errors.New("SOCKS5 upstream rejected authentication methods") }
	if methodReply[1] == 2 {
		if p.Username == "" || p.Password == "" || len(p.Username) > 255 || len(p.Password) > 255 { return nil, errors.New("SOCKS5 upstream username/password are missing or too long") }
		auth := []byte{1, byte(len(p.Username))}
		auth = append(auth, p.Username...)
		auth = append(auth, byte(len(p.Password)))
		auth = append(auth, p.Password...)
		if _, err = conn.Write(auth); err != nil { return nil, err }
		var authReply [2]byte
		if _, err = io.ReadFull(conn, authReply[:]); err != nil { return nil, err }
		if authReply[0] != 1 || authReply[1] != 0 { return nil, ErrProxyAuth }
	} else if methodReply[1] != 0 {
		return nil, fmt.Errorf("unsupported SOCKS5 auth method %d", methodReply[1])
	} else if p.Username != "" || p.Password != "" {
		return nil, errors.New("SOCKS5 upstream ignored configured credentials")
	}

	host, portText, err := net.SplitHostPort(target)
	if err != nil { return nil, fmt.Errorf("invalid target address: %w", err) }
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 { return nil, errors.New("invalid target port") }
	request, err := socks5Request(host, uint16(port))
	if err != nil { return nil, err }
	if _, err = conn.Write(request); err != nil { return nil, err }
	var reply [4]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil { return nil, err }
	if reply[0] != 5 { return nil, errors.New("invalid SOCKS5 upstream response") }
	if reply[1] != 0 { return nil, fmt.Errorf("SOCKS5 upstream CONNECT failed with code %d", reply[1]) }
	if err = discardBoundAddress(conn, reply[3]); err != nil { return nil, err }
	ok = true
	return conn, nil
}

func socks5Request(host string, port uint16) ([]byte, error) {
	var b []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			b = append([]byte{5, 1, 0, 1}, ip4...)
		} else {
			b = append([]byte{5, 1, 0, 4}, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 { return nil, errors.New("invalid SOCKS5 target domain") }
		b = append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	}
	return binary.BigEndian.AppendUint16(b, port), nil
}

func discardBoundAddress(r io.Reader, atyp byte) error {
	n := 0
	switch atyp {
	case 1: n = net.IPv4len
	case 4: n = net.IPv6len
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(r, size[:]); err != nil { return err }
		n = int(size[0])
	default: return fmt.Errorf("unknown SOCKS5 address type %d", atyp)
	}
	_, err := io.CopyN(io.Discard, r, int64(n+2))
	return err
}

func (d *Dialer) dialHTTP(ctx context.Context, p Proxy, target string, secure bool) (net.Conn, error) {
	conn, err := d.connectProxy(ctx, p)
	if err != nil { return nil, fmt.Errorf("connect to HTTP upstream: %w", err) }
	ok := false
	defer func() { if !ok { _ = conn.Close() } }()
	d.deadline(ctx, conn)
	defer func() { if conn != nil { _ = conn.SetDeadline(time.Time{}) } }()
	if secure {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if d.TLSConfig != nil { cfg = d.TLSConfig.Clone() }
		if cfg.ServerName == "" { cfg.ServerName = p.Host }
		tlsConn := tls.Client(conn, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil { return nil, fmt.Errorf("HTTPS proxy TLS handshake: %w", err) }
		conn = tlsConn
	}
	var request strings.Builder
	fmt.Fprintf(&request, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if p.Username != "" || p.Password != "" {
		encoded := base64.StdEncoding.EncodeToString([]byte(p.Username + ":" + p.Password))
		fmt.Fprintf(&request, "Proxy-Authorization: Basic %s\r\n", encoded)
	}
	request.WriteString("Proxy-Connection: Keep-Alive\r\n\r\n")
	if _, err := io.WriteString(conn, request.String()); err != nil { return nil, err }
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil { return nil, fmt.Errorf("read HTTP CONNECT response: %w", err) }
	if response.StatusCode == http.StatusProxyAuthRequired { return nil, ErrProxyAuth }
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: status %d", ErrProxyRejected, response.StatusCode)
	}
	ok = true
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

type trackedConn struct {
	net.Conn
	tracker ConnectionTracker
	groupID string
	proxyID string
	closeOnce sync.Once
}

func (c *trackedConn) Close() error {
	err:=c.Conn.Close()
	c.closeOnce.Do(func(){c.tracker.ConnectionClosed(c.groupID,c.proxyID)})
	return err
}

func (c *trackedConn) CloseWrite() error {
	if closer,ok:=c.Conn.(interface{CloseWrite() error});ok{return closer.CloseWrite()}
	return nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (c *bufferedConn) CloseWrite() error {
	if closer,ok:=c.Conn.(interface{CloseWrite() error});ok{return closer.CloseWrite()}
	return nil
}

// ParseProxyURL accepts only protocols with a native dialer implementation.
func ParseProxyURL(raw string) (Proxy, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil { return Proxy{}, err }
	if u.Opaque!=""||u.RawQuery!=""||u.Fragment!=""||u.Path!="" {
		return Proxy{}, errors.New("proxy URI must not contain opaque data, path, query, or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "socks5" && scheme != "http" && scheme != "https" {
		return Proxy{}, fmt.Errorf("%w: %s", ErrUnsupportedScheme, scheme)
	}
	host := u.Hostname()
	if host == "" { return Proxy{}, errors.New("proxy host is required") }
	portText := u.Port()
	if portText == "" {
		if scheme == "http" { portText = "80" } else if scheme == "https" { portText = "443" } else { return Proxy{}, errors.New("SOCKS5 port is required") }
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 { return Proxy{}, errors.New("invalid proxy port") }
	p := Proxy{Protocol: scheme, Host: host, Port: uint16(port)}
	if u.User != nil {
		p.Username = u.User.Username()
		p.Password, _ = u.User.Password()
		if len(p.Username)>1024||len(p.Password)>1024{return Proxy{},errors.New("proxy credentials exceed supported length")}
	}
	return p, nil
}
