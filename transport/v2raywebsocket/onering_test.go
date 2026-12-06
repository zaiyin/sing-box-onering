//go:build with_utls

package v2raywebsocket

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/ws"
)

type oneRingLocalDialer struct {
	address     string
	destination M.Socksaddr
}

func (d *oneRingLocalDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.destination = destination
	conn, err := (&net.Dialer{}).DialContext(ctx, network, d.address)
	if err == nil {
		conn.SetDeadline(time.Now().Add(3 * time.Second))
	}
	return conn, err
}

func (d *oneRingLocalDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

func TestOneRingWebSocket(t *testing.T) {
	for _, name := range []string{"default-host", "explicit-host", "early-data"} {
		t.Run(name, func(t *testing.T) {
			hosts := make(chan string, 1)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hosts <- r.Host
				early, err := base64.RawURLEncoding.DecodeString(r.Header.Get("X-Early-Data"))
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				conn, _, _, err := ws.UpgradeHTTP(r, w)
				if err != nil {
					return
				}
				defer conn.Close()
				websocket := NewConn(conn, nil, ws.StateServerSide)
				payload := early
				if len(payload) == 0 {
					payload = make([]byte, 4)
					if _, err := io.ReadFull(websocket, payload); err != nil {
						return
					}
				}
				websocket.Write(payload)
			}))
			defer server.Close()
			origin := server.Certificate().DNSNames[0]
			config, err := tls.NewUTLSClient(context.Background(), nil, "cover.test", option.OutboundTLSOptions{
				ServerName: "onering:" + origin + ":cover.test",
				UTLS:       &option.OutboundUTLSOptions{Enabled: true},
				Certificate: []string{string(pem.EncodeToMemory(&pem.Block{
					Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
				}))},
			})
			if err != nil {
				t.Fatal(err)
			}
			dialer := &oneRingLocalDialer{address: server.Listener.Addr().String()}
			options := option.V2RayWebsocketOptions{Path: "/ws"}
			wantHost := origin
			if name == "explicit-host" {
				wantHost = "explicit.test"
				options.Headers = badoption.HTTPHeader{"host": []string{wantHost}}
			} else if name == "early-data" {
				options.MaxEarlyData = 1024
				options.EarlyDataHeaderName = "X-Early-Data"
			}
			destination := M.ParseSocksaddr("cover.test:443")
			transport, err := NewClient(context.Background(), dialer, destination, options, config)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := transport.DialContext(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			payload := make([]byte, 4)
			if _, err := io.ReadFull(conn, payload); err != nil || string(payload) != "ping" {
				t.Fatalf("echo: %q %v", payload, err)
			}
			if got := <-hosts; got != wantHost {
				t.Errorf("Host %q, want %q", got, wantHost)
			}
			if dialer.destination != destination {
				t.Errorf("dial destination %v, want %v", dialer.destination, destination)
			}
			if options.Headers != nil && options.Headers["Host"] != nil {
				t.Fatal("caller headers mutated")
			}
		})
	}
}
