package upstream

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fixedSelector struct { proxy Proxy }
func (s fixedSelector) Select(_ context.Context, groupID string) (Proxy, error) {
	if groupID != "group-1" { return Proxy{}, ErrNoCandidate }
	p := s.proxy
	if p.GroupID == "" { p.GroupID = groupID }
	return p, nil
}

type recordedAttempt struct {
	proxyID string
	attempt int
	result string
	category string
	chainID string
	duration time.Duration
}
type metricsRecorder struct { events []recordedAttempt }
func (m *metricsRecorder) UpstreamAttemptCompleted(_ context.Context, _ string, proxyID, chainID string, attempt int, result, category string, duration time.Duration) {
	m.events = append(m.events, recordedAttempt{proxyID:proxyID,attempt:attempt,result:result,category:category,chainID:chainID,duration:duration})
}

type candidateSequence struct { proxies []Proxy }
func (s candidateSequence) Select(ctx context.Context, groupID string) (Proxy, error) {
	excluded := ExcludedProxyIDs(ctx)
	for _, p := range s.proxies {
		if p.GroupID == groupID {
			if _, skip := excluded[p.ID]; !skip { return p, nil }
		}
	}
	return Proxy{}, ErrNoCandidate
}

func startEcho(t *testing.T) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil { return }
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portText)
	return ln, net.JoinHostPort(host, strconv.Itoa(port))
}

func TestParseProxyURL(t *testing.T) {
	p, err := ParseProxyURL("socks5://alice:p%40ss@[::1]:1080")
	if err != nil { t.Fatal(err) }
	if p.Protocol != "socks5" || p.Host != "::1" || p.Port != 1080 || p.Username != "alice" || p.Password != "p@ss" {
		t.Fatalf("unexpected parsed proxy: %#v", p)
	}
	if _, err := ParseProxyURL("vless://example.com:443"); err == nil { t.Fatal("expected unsupported scheme") }
}

func TestSOCKS5UpstreamConnectAndRelay(t *testing.T) {
	echo, target := startEcho(t)
	defer echo.Close()
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer upstream.Close()
	go func() {
		c, err := upstream.Accept()
		if err != nil { return }
		defer c.Close()
		var greeting [3]byte
		if _, err := io.ReadFull(c, greeting[:]); err != nil { return }
		_, _ = c.Write([]byte{5, 0})
		var req [5]byte
		if _, err := io.ReadFull(c, req[:]); err != nil { return }
		if req[0] != 5 || req[1] != 1 || req[3] != 3 { return }
		domain := make([]byte, int(req[4]))
		if _, err := io.ReadFull(c, domain); err != nil { return }
		var portBytes [2]byte
		if _, err := io.ReadFull(c, portBytes[:]); err != nil { return }
		if string(domain) != "example.test" { return }
		targetPort := binary.BigEndian.Uint16(portBytes[:])
		host, _, _ := net.SplitHostPort(target)
		targetConn, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(targetPort))))
		if err != nil { return }
		defer targetConn.Close()
		_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
		go io.Copy(targetConn, c)
		_, _ = io.Copy(c, targetConn)
	}()
	proxyHost, proxyPortText, _ := net.SplitHostPort(upstream.Addr().String())
	proxyPort, _ := strconv.Atoi(proxyPortText)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	closedAddr := closed.Addr().(*net.TCPAddr)
	_ = closed.Close()
	metrics := &metricsRecorder{}
	d := &Dialer{
		Selector:candidateSequence{proxies:[]Proxy{
			{ID:"bad", GroupID:"group-1", Protocol:"socks5", Host:"127.0.0.1", Port:uint16(closedAddr.Port)},
			{ID:"p1", GroupID:"group-1", Protocol:"socks5", Host:proxyHost, Port:uint16(proxyPort)},
		}},
		MaxAttempts:2,
		MetricsObserver:metrics,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "group-1", "tcp", "example.test:"+strconv.Itoa(func() int { _, p, _ := net.SplitHostPort(target); n, _ := strconv.Atoi(p); return n }()))
	if err != nil { t.Fatal(err) }
	defer conn.Close()
	if _, err := io.WriteString(conn, "socks5 relay"); err != nil { t.Fatal(err) }
	buf := make([]byte, len("socks5 relay"))
	if _, err := io.ReadFull(conn, buf); err != nil { t.Fatal(err) }
	if string(buf) != "socks5 relay" { t.Fatalf("unexpected echo %q", buf) }
	if len(metrics.events) != 2 { t.Fatalf("recorded %d attempt metrics, want 2: %#v", len(metrics.events), metrics.events) }
	if metrics.events[0].proxyID != "bad" || metrics.events[0].attempt != 1 || metrics.events[0].result != "failed" || metrics.events[0].duration <= 0 || metrics.events[0].chainID == "" {
		t.Fatalf("first failed attempt was not attributed: %#v", metrics.events[0])
	}
	if metrics.events[1].proxyID != "p1" || metrics.events[1].attempt != 2 || metrics.events[1].result != "connected" || metrics.events[1].duration <= 0 || metrics.events[1].chainID == "" || metrics.events[0].chainID != metrics.events[1].chainID {
		t.Fatalf("successful retry was not attributed: %#v", metrics.events[1])
	}
}

func TestHTTPConnectUpstreamAndRelay(t *testing.T) {
	echo, target := startEcho(t)
	defer echo.Close()
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer proxy.Close()
	go func() {
		c, err := proxy.Accept()
		if err != nil { return }
		defer c.Close()
		reader := bufio.NewReader(c)
		req, err := http.ReadRequest(reader)
		if err != nil { return }
		if req.Method != http.MethodConnect || req.Host != target { return }
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		host, portText, _ := net.SplitHostPort(target)
		targetConn, err := net.Dial("tcp", net.JoinHostPort(host, portText))
		if err != nil { return }
		defer targetConn.Close()
		go io.Copy(targetConn, reader)
		_, _ = io.Copy(c, targetConn)
	}()
	host, portText, _ := net.SplitHostPort(proxy.Addr().String())
	port, _ := strconv.Atoi(portText)
	d := &Dialer{Selector:fixedSelector{proxy:Proxy{ID:"p2", Protocol:"http", Host:host, Port:uint16(port)}}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "group-1", "tcp", target)
	if err != nil { t.Fatal(err) }
	defer conn.Close()
	if _, err := io.WriteString(conn, "http connect relay"); err != nil { t.Fatal(err) }
	buf := make([]byte, len("http connect relay"))
	if _, err := io.ReadFull(conn, buf); err != nil { t.Fatal(err) }
	if !strings.EqualFold(string(buf), "http connect relay") { t.Fatalf("unexpected echo %q", buf) }
}

func TestSelectorCannotBeUsedForAnotherGroup(t *testing.T) {
	d := &Dialer{Selector:fixedSelector{proxy:Proxy{ID:"p", Protocol:"socks5", Host:"127.0.0.1", Port:1080}}}
	if _, err := d.DialContext(context.Background(), "other-group", "tcp", "example.com:443"); err == nil {
		t.Fatal("expected group-scoped selector rejection")
	}
}

func TestProbeEndpointSeparatesTCPReachability(t *testing.T) {
	ln, err := net.Listen("tcp","127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer ln.Close()
	go func(){ c,err:=ln.Accept(); if err==nil { _=c.Close() } }()
	host,portText,_:=net.SplitHostPort(ln.Addr().String())
	port,_:=strconv.Atoi(portText)
	d:=&Dialer{ConnectTimeout:time.Second}
	result:=d.ProbeEndpoint(context.Background(),Proxy{ID:"p",Protocol:"socks5",Host:host,Port:uint16(port)})
	if !result.Reachable || result.Negotiated || result.Egress {
		t.Fatalf("endpoint probe should only report TCP reachability: %#v",result)
	}
}
