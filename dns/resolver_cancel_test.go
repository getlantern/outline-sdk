// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package dns

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/transport"
	"golang.org/x/net/dns/dnsmessage"
)

// queryCancelled queries r with a context that is cancelled, with no
// deadline, once received reports the server got the query, and fails unless
// the query returns soon after.
func queryCancelled(t *testing.T, r Resolver, received <-chan struct{}) {
	t.Helper()
	q, err := NewQuestion("example.com.", dnsmessage.TypeA)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		_, err := r.Query(ctx, *q)
		errc <- err
	}()
	select {
	case <-received:
		cancel()
	case err := <-errc:
		t.Fatalf("the query ended before the server got it: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the server never got the query")
	}
	select {
	case err := <-errc:
		// Waiting for the answer when cancelled, and ended by the deadline
		// the cancellation set.
		require.ErrorIs(t, err, ErrReceive)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("the query was still waiting for an answer long after its context was cancelled")
	}
}

// A resolver that never answers mustn't hold a query whose context is
// cancelled without a deadline, as DNS-over-TLS and -TCP did.
func TestStreamResolverCancelledWithoutDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	received := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// The query's two-byte length prefix arrives first.
		if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
			return
		}
		close(received)
		io.Copy(io.Discard, conn)
	}()
	queryCancelled(t, NewTCPResolver(&transport.TCPDialer{}, ln.Addr().String()), received)
}

func TestUDPResolverCancelledWithoutDeadline(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()
	received := make(chan struct{})
	go func() {
		if _, _, err := pc.ReadFrom(make([]byte, 512)); err == nil {
			close(received)
		}
	}()
	queryCancelled(t, NewUDPResolver(&transport.UDPDialer{}, pc.LocalAddr().String()), received)
}

// A DNS-over-HTTPS resolver closes an idle connection before the dialer's
// first TCP keepalive probe, rather than holding it until the server does.
func TestHTTPSResolverClosesIdleConnections(t *testing.T) {
	// net.Dialer's default keepalive idle time.
	const keepAliveIdle = 15 * time.Second
	synctest.Test(t, func(t *testing.T) {
		ln := newPipeListener()
		closed := make(chan struct{})
		var once sync.Once
		srv := &http.Server{
			// The handler runs off the test goroutine, so it reports errors with
			// t.Errorf and http.Error rather than require.
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wire, err := answerDNS(r.Body)
				if err != nil {
					t.Errorf("DoH handler: %v", err)
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/dns-message")
				w.Write(wire)
			}),
			ConnState: func(_ net.Conn, state http.ConnState) {
				if state == http.StateClosed {
					once.Do(func() { close(closed) })
				}
			},
		}
		go srv.Serve(ln)
		defer srv.Close()

		r := NewHTTPSResolver(ln, "doh.test:80", "http://doh.test/dns-query")
		q, err := NewQuestion("example.com.", dnsmessage.TypeA)
		require.NoError(t, err)
		_, err = r.Query(context.Background(), *q)
		require.NoError(t, err)
		select {
		case <-closed:
		case <-time.After(keepAliveIdle):
			t.Fatalf("the resolver kept its idle connection open for %v", keepAliveIdle)
		}
	})
}

// pipeListener is a [net.Listener] that is also a [transport.StreamDialer]:
// each dial returns one end of a [net.Pipe] and Accept the other, so it works
// inside a synctest bubble.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) DialStream(ctx context.Context, _ string) (transport.StreamConn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return pipeStreamConn{client}, nil
	case <-l.done:
		client.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		client.Close()
		return nil, ctx.Err()
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// pipeStreamConn makes a [net.Pipe] end a [transport.StreamConn]; a pipe has
// no half-close, so either half closes it whole.
type pipeStreamConn struct{ net.Conn }

func (c pipeStreamConn) CloseRead() error  { return c.Close() }
func (c pipeStreamConn) CloseWrite() error { return c.Close() }

// answerDNS answers the DNS query in body with one A record.
func answerDNS(body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	var req dnsmessage.Message
	if err := req.Unpack(data); err != nil {
		return nil, err
	}
	resp, err := newMessageResponse(req, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}, 60)
	if err != nil {
		return nil, err
	}
	return resp.Pack()
}

// A DNS-over-TLS resolver whose handshake fails closes the TCP connection
// it dialed, rather than leaving it to the server.
func TestTLSResolverClosesConnectionOnHandshakeFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	closed := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Not TLS, so the client's handshake fails at once.
		conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		io.Copy(io.Discard, conn)
		close(closed)
	}()
	q, err := NewQuestion("example.com.", dnsmessage.TypeA)
	require.NoError(t, err)
	_, err = NewTLSResolver(&transport.TCPDialer{}, ln.Addr().String(), "dns.example").Query(context.Background(), *q)
	require.Error(t, err)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the resolver left the connection of a failed handshake open")
	}
}
