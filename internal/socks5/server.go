package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/upstream"
)

const (
	version5       = 0x05
	methodNoAuth   = 0x00
	methodUserPass = 0x02
	methodReject   = 0xff
	authVersion    = 0x01
	cmdConnect     = 0x01
	repSucceeded   = 0x00
	repGeneralFail = 0x01
	repNotAllowed  = 0x02
	repNetworkFail = 0x03
	repHostFail    = 0x04
	repRefused     = 0x05
	repCommand     = 0x07
	repAddressType = 0x08
)

var (
	ErrAuthentication = errors.New("SOCKS5 authentication failed")
	ErrNoDialer       = errors.New("SOCKS5 upstream dialer is not configured")
)

// Authenticator validates gateway credentials and returns the isolated group
// selected by those credentials. Implementations must reject unknown or
// disabled credentials; callers must not provide a default-group fallback.
type Authenticator interface {
	Authenticate(ctx context.Context, username, password string) (groupID string, err error)
}

// Dialer establishes a connection to the requested destination through an
// upstream selected exclusively from groupID.
type Dialer interface {
	DialContext(ctx context.Context, groupID, network, address string) (net.Conn, error)
}

type ConnectionLimiter interface {
	Acquire(groupID string) (release func(), allowed bool)
}

type AuthGuard interface {
	Allow(source string) bool
	Failure(source string)
	Success(source string)
}

type Server struct {
	Authenticator Authenticator
	Dialer        Dialer
	Limiter       ConnectionLimiter
	AuthGuard     AuthGuard
	MaxConcurrentHandshakes int
	handshakeSlots chan struct{}
	activeMu sync.Mutex
	active map[net.Conn]struct{}
	tunnels map[net.Conn]ActiveTunnel
	paused bool
	HandshakeTimeout time.Duration
	// RelayTimeout is an idle timeout refreshed by successful reads and writes.
	// Zero disables the relay idle timeout.
	RelayTimeout time.Duration
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	if s.Authenticator == nil || s.Dialer == nil {
		return ErrNoDialer
	}
	handshakeLimit:=s.MaxConcurrentHandshakes
	if handshakeLimit<=0{handshakeLimit=256}
	s.handshakeSlots=make(chan struct{},handshakeLimit)
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
			s.closeActive()
		case <-done:
		}
	}()
	defer close(done)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		if !s.track(ctx,conn) {
			_ = conn.Close()
			continue
		}
		select {
		case s.handshakeSlots<-struct{}{}:
		default:
			s.untrack(conn)
			_ = conn.Close()
			continue
		}
		var releaseOnce sync.Once
		releaseHandshake:=func(){releaseOnce.Do(func(){<-s.handshakeSlots})}
		go func() {
			defer conn.Close()
			defer s.untrack(conn)
			_ = s.handle(ctx, conn,releaseHandshake)
		}()
	}
}


func (s *Server) track(ctx context.Context,conn net.Conn)bool {
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	if ctx.Err()!=nil || s.paused{return false}
	if s.active==nil{s.active=make(map[net.Conn]struct{})}
	s.active[conn]=struct{}{}
	return true
}


type GatewayStatus struct {
	Paused bool `json:"paused"`
	ActiveConnections int `json:"active_connections"`
}

// ActiveTunnel describes a successfully established SOCKS5 CONNECT session.
// It deliberately excludes inbound usernames and upstream credentials.
type ActiveTunnel struct {
	GroupID string `json:"group_id"`
	ClientAddress string `json:"client_address"`
	Destination string `json:"destination"`
	UpstreamAddress string `json:"upstream_address"`
	ConnectedAt time.Time `json:"connected_at"`
	DurationSeconds float64 `json:"duration_seconds"`
	EstablishmentLatencyMS float64 `json:"establishment_latency_ms"`
}

func (s *Server) trackTunnel(client net.Conn, groupID, destination, upstreamAddress string, establishmentLatency time.Duration) {
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	if s.tunnels == nil { s.tunnels = make(map[net.Conn]ActiveTunnel) }
	clientAddress := ""
	if client.RemoteAddr() != nil { clientAddress = client.RemoteAddr().String() }
	s.tunnels[client] = ActiveTunnel{
		GroupID:groupID, ClientAddress:clientAddress, Destination:destination,
		UpstreamAddress:upstreamAddress, ConnectedAt:time.Now().UTC(),
		EstablishmentLatencyMS:float64(establishmentLatency)/float64(time.Millisecond),
	}
}

func (s *Server) untrackTunnel(client net.Conn) {
	s.activeMu.Lock()
	delete(s.tunnels, client)
	s.activeMu.Unlock()
}

// ActiveTunnels returns a point-in-time snapshot of established CONNECT sessions.
func (s *Server) ActiveTunnels() []ActiveTunnel {
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	now := time.Now()
	result := make([]ActiveTunnel, 0, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		tunnel.DurationSeconds = now.Sub(tunnel.ConnectedAt).Seconds()
		result = append(result, tunnel)
	}
	sort.Slice(result, func(i,j int) bool { return result[i].ConnectedAt.Before(result[j].ConnectedAt) })
	return result
}

func (s *Server) Status() GatewayStatus {
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	return GatewayStatus{Paused:s.paused,ActiveConnections:len(s.active)}
}
func (s *Server) Pause() GatewayStatus {
	s.activeMu.Lock()
	s.paused=true
	status:=GatewayStatus{Paused:true,ActiveConnections:len(s.active)}
	s.activeMu.Unlock()
	return status
}
func (s *Server) Resume() GatewayStatus {
	s.activeMu.Lock()
	s.paused=false
	status:=GatewayStatus{Paused:false,ActiveConnections:len(s.active)}
	s.activeMu.Unlock()
	return status
}
func (s *Server) Drain(ctx context.Context) (GatewayStatus,error) {
	s.Pause()
	ticker:=time.NewTicker(50*time.Millisecond)
	defer ticker.Stop()
	for {
		status:=s.Status()
		if status.ActiveConnections==0{return status,nil}
		select {
		case <-ctx.Done():
			s.closeActive()
			return s.Status(),ctx.Err()
		case <-ticker.C:
		}
	}
}

func (s *Server) untrack(conn net.Conn) {
	s.activeMu.Lock()
	delete(s.active,conn)
	s.activeMu.Unlock()
}

func (s *Server) closeActive() {
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	for conn:=range s.active{_ = conn.Close();delete(s.active,conn);delete(s.tunnels,conn)}
}

func (s *Server) handle(parent context.Context, client net.Conn,releaseHandshake func()) error {
	defer releaseHandshake()
	timeout := s.HandshakeTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = client.SetDeadline(time.Now().Add(timeout))
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	source:=client.RemoteAddr().String()
	if host,_,splitErr:=net.SplitHostPort(source);splitErr==nil{source=host}
	if s.AuthGuard!=nil&&!s.AuthGuard.Allow(source){return errors.New("SOCKS5 authentication temporarily rate limited")}
	groupID, identity, err := s.authenticate(ctx, client)
	if err != nil {
		if s.AuthGuard!=nil{s.AuthGuard.Failure(source)}
		return err
	}
	if s.AuthGuard!=nil{s.AuthGuard.Success(source)}
	ctx = upstream.WithStickyIdentity(ctx, identity)
	host, port, err := readConnectRequest(client)
	if err != nil {
		return err
	}
	// Handshake deadlines and handshake slots must not constrain the tunnel
	// while upstream connection attempts or the TCP relay are active.
	_ = client.SetDeadline(time.Time{})
	releaseHandshake()
	if s.Limiter != nil {
		release, allowed := s.Limiter.Acquire(groupID)
		if !allowed {
			_ = writeReply(client, repNotAllowed, nil)
			return errors.New("group or global connection limit reached")
		}
		defer release()
	}
	connectStarted := time.Now()
	upstream, err := s.Dialer.DialContext(ctx, groupID, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		_ = writeReply(client, mapDialError(err), nil)
		return err
	}
	defer upstream.Close()
	upstreamAddress := ""
	if address := upstream.RemoteAddr(); address != nil { upstreamAddress = address.String() }
	s.trackTunnel(client, groupID, net.JoinHostPort(host, strconv.Itoa(int(port))), upstreamAddress, time.Since(connectStarted))
	defer s.untrackTunnel(client)
	// The gateway does not expose the upstream proxy's local socket address
	// as the target's bound address; return the protocol's unspecified address.
	if err := writeReply(client, repSucceeded, nil); err != nil {
		return err
	}
	return relay(client, upstream, s.RelayTimeout)
}

func (s *Server) authenticate(ctx context.Context, conn net.Conn) (string, string, error) {
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return "", "", err
	}
	if header[0] != version5 || header[1] == 0 {
		_, _ = conn.Write([]byte{version5, methodReject})
		return "", "", fmt.Errorf("invalid SOCKS5 greeting")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", "", err
	}
	hasUserPass := false
	for _, method := range methods {
		if method == methodUserPass {
			hasUserPass = true
			break
		}
	}
	if !hasUserPass {
		_, _ = conn.Write([]byte{version5, methodReject})
		return "", "", ErrAuthentication
	}
	if _, err := conn.Write([]byte{version5, methodUserPass}); err != nil {
		return "", "", err
	}

	var authHeader [2]byte
	if _, err := io.ReadFull(conn, authHeader[:]); err != nil {
		return "", "", err
	}
	if authHeader[0] != authVersion || authHeader[1] == 0 {
		_, _ = conn.Write([]byte{authVersion, 0x01})
		return "", "", ErrAuthentication
	}
	username := make([]byte, int(authHeader[1]))
	if _, err := io.ReadFull(conn, username); err != nil {
		return "", "", err
	}
	var passwordLen [1]byte
	if _, err := io.ReadFull(conn, passwordLen[:]); err != nil {
		return "", "", err
	}
	if passwordLen[0] == 0 {
		_, _ = conn.Write([]byte{authVersion, 0x01})
		return "", "", ErrAuthentication
	}
	password := make([]byte, int(passwordLen[0]))
	if _, err := io.ReadFull(conn, password); err != nil {
		return "", "", err
	}
	groupID, err := s.Authenticator.Authenticate(ctx, string(username), string(password))
	identity := string(username)
	// Clear credential buffers as soon as authentication has completed.
	clear(username)
	clear(password)
	if err != nil || groupID == "" {
		_, _ = conn.Write([]byte{authVersion, 0x01})
		return "", "", ErrAuthentication
	}
	_, err = conn.Write([]byte{authVersion, 0x00})
	return groupID, identity, err
}

func readConnectRequest(conn net.Conn) (string, uint16, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return "", 0, err
	}
	if header[0] != version5 {
		_ = writeReply(conn, repGeneralFail, nil)
		return "", 0, fmt.Errorf("invalid SOCKS5 request version")
	}
	if header[1] != cmdConnect {
		_ = writeReply(conn, repCommand, nil)
		return "", 0, fmt.Errorf("unsupported SOCKS5 command %d", header[1])
	}
	if header[2] != 0 {
		_ = writeReply(conn, repGeneralFail, nil)
		return "", 0, fmt.Errorf("invalid SOCKS5 reserved byte")
	}

	var host string
	switch header[3] {
	case 0x01:
		address := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(conn, address); err != nil {
			return "", 0, err
		}
		host = net.IP(address).String()
	case 0x03:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return "", 0, err
		}
		if length[0] == 0 {
			_ = writeReply(conn, repAddressType, nil)
			return "", 0, fmt.Errorf("empty SOCKS5 domain")
		}
		domain := make([]byte, int(length[0]))
		if _, err := io.ReadFull(conn, domain); err != nil {
			return "", 0, err
		}
		host = string(domain)
		if strings.ContainsAny(host,"\x00\r\n\t ") {
			_ = writeReply(conn, repAddressType, nil)
			return "", 0, fmt.Errorf("invalid SOCKS5 domain characters")
		}
	case 0x04:
		address := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(conn, address); err != nil {
			return "", 0, err
		}
		host = net.IP(address).String()
	default:
		_ = writeReply(conn, repAddressType, nil)
		return "", 0, fmt.Errorf("unsupported SOCKS5 address type %d", header[3])
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(conn, portBytes[:]); err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(portBytes[:])
	if port == 0 {
		_ = writeReply(conn, repHostFail, nil)
		return "", 0, fmt.Errorf("SOCKS5 destination port cannot be zero")
	}
	return host, port, nil
}

func writeReply(conn net.Conn, reply byte, bound net.Addr) error {
	var atyp byte = 0x01
	var address []byte = []byte{0, 0, 0, 0}
	var port uint16
	if tcp, ok := bound.(*net.TCPAddr); ok && tcp != nil {
		if ip4 := tcp.IP.To4(); ip4 != nil {
			address = ip4
			atyp = 0x01
		} else if ip6 := tcp.IP.To16(); ip6 != nil {
			address = ip6
			atyp = 0x04
		}
		if tcp.Port > 0 && tcp.Port <= 65535 {
			port = uint16(tcp.Port)
		}
	}
	response := []byte{version5, reply, 0x00, atyp}
	response = append(response, address...)
	response = binary.BigEndian.AppendUint16(response, port)
	_, err := conn.Write(response)
	return err
}

func mapDialError(err error) byte {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return repHostFail
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return repRefused
	}
	if errors.Is(err, syscall.ENETUNREACH) {
		return repNetworkFail
	}
	return repGeneralFail
}

type idleTimeoutConn struct {
	net.Conn
	timeout time.Duration
}

func (c *idleTimeoutConn) Read(p []byte) (int, error) {
	if c.timeout > 0 { _ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout)) }
	return c.Conn.Read(p)
}

func (c *idleTimeoutConn) Write(p []byte) (int, error) {
	if c.timeout > 0 { _ = c.Conn.SetWriteDeadline(time.Now().Add(c.timeout)) }
	return c.Conn.Write(p)
}

func relay(client, upstream net.Conn, timeout time.Duration) error {
	clientSide := net.Conn(client)
	upstreamSide := net.Conn(upstream)
	if timeout > 0 {
		clientSide = &idleTimeoutConn{Conn:client, timeout:timeout}
		upstreamSide = &idleTimeoutConn{Conn:upstream, timeout:timeout}
	}
	type result struct { err error }
	done := make(chan result, 2)
	copyHalf := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- result{err:err}
	}
	go copyHalf(upstreamSide, clientSide)
	go copyHalf(clientSide, upstreamSide)
	first := <-done
	if first.err != nil {
		_ = client.Close()
		_ = upstream.Close()
	}
	second := <-done
	if first.err != nil { return first.err }
	return second.err
}
