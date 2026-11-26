package socks5

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

type testAuthenticator struct{}

func (testAuthenticator) Authenticate(_ context.Context, username, password string) (string, error) {
	if username == "group-a-user" && password == "secret" {
		return "group-a", nil
	}
	return "", ErrAuthentication
}

type testDialer struct{ target string }

func (d testDialer) DialContext(_ context.Context, groupID, network, _ string) (net.Conn, error) {
	if groupID != "group-a" || network != "tcp" {
		return nil, ErrAuthentication
	}
	return net.Dial("tcp", d.target)
}

func TestAuthenticatedConnectRelaysBytes(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer echo.Close()
	go func() {
		conn, err := echo.Accept()
		if err != nil { return }
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	gateway, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer gateway.Close()
	server := &Server{Authenticator:testAuthenticator{}, Dialer:testDialer{target:echo.Addr().String()}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func(){ _ = server.Serve(ctx, gateway) }()

	client, err := net.Dial("tcp", gateway.Addr().String())
	if err != nil { t.Fatal(err) }
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3*time.Second))

	// Negotiate username/password authentication.
	if _, err := client.Write([]byte{version5, 1, methodUserPass}); err != nil { t.Fatal(err) }
	var methodReply [2]byte
	if _, err := io.ReadFull(client, methodReply[:]); err != nil { t.Fatal(err) }
	if methodReply != [2]byte{version5, methodUserPass} { t.Fatalf("unexpected method reply: %v", methodReply) }

	// Authenticate.
	auth := []byte{authVersion, byte(len("group-a-user"))}
	auth = append(auth, "group-a-user"...)
	auth = append(auth, byte(len("secret")))
	auth = append(auth, "secret"...)
	if _, err := client.Write(auth); err != nil { t.Fatal(err) }
	var authReply [2]byte
	if _, err := io.ReadFull(client, authReply[:]); err != nil { t.Fatal(err) }
	if authReply != [2]byte{authVersion, 0} { t.Fatalf("unexpected auth reply: %v", authReply) }

	// CONNECT to the echo fixture.
	host, portText, _ := net.SplitHostPort(echo.Addr().String())
	ip := net.ParseIP(host).To4()
	port, _ := strconv.Atoi(portText)
	request := []byte{version5, cmdConnect, 0x00, 0x01}
	request = append(request, ip...)
	request = binary.BigEndian.AppendUint16(request, uint16(port))
	if _, err := client.Write(request); err != nil { t.Fatal(err) }
	var reply [10]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil { t.Fatal(err) }
	if reply[1] != repSucceeded { t.Fatalf("CONNECT failed: %v", reply) }

	payload := []byte("real relay path")
	if _, err := client.Write(payload); err != nil { t.Fatal(err) }
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(client, got); err != nil { t.Fatal(err) }
	if string(got) != string(payload) { t.Fatalf("echo mismatch: %q", got) }
}

func TestRejectsNoAuthenticationMethod(t *testing.T) {
	server := &Server{Authenticator:testAuthenticator{}, Dialer:testDialer{}}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	done := make(chan error, 1)
	go func(){ _, _, err := server.authenticate(context.Background(), left); done <- err }()
	_, _ = right.Write([]byte{version5, 1, methodNoAuth})
	var reply [2]byte
	if _, err := io.ReadFull(right, reply[:]); err != nil { t.Fatal(err) }
	if reply != [2]byte{version5, methodReject} { t.Fatalf("unexpected rejection: %v", reply) }
	if err := <-done; err == nil { t.Fatal("expected authentication failure") }
}

func TestPauseResumeAndDrainGatewaySessions(t *testing.T) {
	server:=&Server{}
	client,peer:=net.Pipe()
	defer peer.Close()
	if !server.track(context.Background(),client) { t.Fatal("expected active connection to be tracked") }
	paused:=server.Pause()
	if !paused.Paused || paused.ActiveConnections!=1 { t.Fatalf("pause status=%+v",paused) }
	rejected,rejectedPeer:=net.Pipe()
	defer rejectedPeer.Close()
	if server.track(context.Background(),rejected) { t.Fatal("paused gateway admitted a new session") }
	_ = rejected.Close()
	resumed:=server.Resume()
	if resumed.Paused || resumed.ActiveConnections!=1 { t.Fatalf("resume status=%+v",resumed) }
	ctx,cancel:=context.WithTimeout(context.Background(),30*time.Millisecond)
	defer cancel()
	status,err:=server.Drain(ctx)
	if err==nil { t.Fatal("expected timeout with active connection") }
	if !status.Paused || status.ActiveConnections!=0 { t.Fatalf("drain status=%+v",status) }
	if _,err:=client.Write([]byte("x"));err==nil { t.Fatal("active socket was not force-closed") }
}

func TestDrainWithNoActiveSessionsReturnsPaused(t *testing.T) {
	server:=&Server{}
	status,err:=server.Drain(context.Background())
	if err!=nil { t.Fatalf("drain without active sessions failed: %v",err) }
	if !status.Paused || status.ActiveConnections!=0 { t.Fatalf("unexpected drained status: %+v",status) }
	if server.track(context.Background(),&testTrackedConn{}) { t.Fatal("gateway admitted connection after successful drain") }
}

type testTrackedConn struct{}
func (*testTrackedConn) Read([]byte)(int,error){return 0,io.EOF}
func (*testTrackedConn) Write(p []byte)(int,error){return len(p),nil}
func (*testTrackedConn) Close()error{return nil}
func (*testTrackedConn) LocalAddr()net.Addr{return &net.TCPAddr{}}
func (*testTrackedConn) RemoteAddr()net.Addr{return &net.TCPAddr{}}
func (*testTrackedConn) SetDeadline(time.Time)error{return nil}
func (*testTrackedConn) SetReadDeadline(time.Time)error{return nil}
func (*testTrackedConn) SetWriteDeadline(time.Time)error{return nil}


func TestActiveTunnelSnapshotTracksEstablishedSessionsOnly(t *testing.T) {
	server := &Server{}
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	server.trackTunnel(client, "group-safe-id", "example.com:443", "127.0.0.1:1080", 125*time.Millisecond)
	tunnels := server.ActiveTunnels()
	if len(tunnels) != 1 { t.Fatalf("tunnel count=%d want=1", len(tunnels)) }
	got := tunnels[0]
	if got.GroupID != "group-safe-id" || got.Destination != "example.com:443" || got.UpstreamAddress != "127.0.0.1:1080" {
		t.Fatalf("unexpected tunnel metadata: %+v", got)
	}
	if got.ConnectedAt.IsZero() || got.DurationSeconds < 0 || got.EstablishmentLatencyMS != 125 { t.Fatalf("invalid tunnel timing: %+v", got) }
	server.untrackTunnel(client)
	if remaining := server.ActiveTunnels(); len(remaining) != 0 { t.Fatalf("tunnel remained after close: %+v", remaining) }
}


func TestForcedCloseClearsTunnelInventory(t *testing.T) {
	server := &Server{}
	client, peer := net.Pipe()
	defer peer.Close()
	if !server.track(context.Background(), client) { t.Fatal("client was not tracked") }
	server.trackTunnel(client, "group-a", "example.com:443", "127.0.0.1:1080", 20*time.Millisecond)
	server.closeActive()
	if got := len(server.ActiveTunnels()); got != 0 { t.Fatalf("active tunnels after close=%d want=0", got) }
	if got := server.Status().ActiveConnections; got != 0 { t.Fatalf("active connections after close=%d want=0", got) }
	_ = client.Close()
}
