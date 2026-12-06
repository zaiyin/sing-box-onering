//go:build with_utls

package tls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"

	utls "github.com/metacubex/utls"
)

func TestParseOneRing(t *testing.T) {
	origin, cover, enabled, err := ParseOneRing("onering:origin.example.com:cover.example.com")
	if err != nil || !enabled || origin != "origin.example.com" || cover != "cover.example.com" {
		t.Fatalf("parse: %q %q %v %v", origin, cover, enabled, err)
	}
	if _, _, enabled, err := ParseOneRing("example.com"); enabled || err != nil {
		t.Fatalf("plain name: %v %v", enabled, err)
	}
	for _, name := range []string{"onering:", "onering:a", "onering:a:b:c", "onering:127.0.0.1:c.test", "onering:-bad:c.test", "onering:bad name:c.test", "onering:o.test:", "onering:o.test:bad..test"} {
		if _, _, enabled, err := ParseOneRing(name); !enabled || err == nil {
			t.Errorf("accepted malformed name %q", name)
		}
	}
}

func TestOneRingClientHelloBytes(t *testing.T) {
	config, err := NewUTLSClient(context.Background(), nil, "cover.test", option.OutboundTLSOptions{
		ServerName: "onering:origin.test:cover.test",
		UTLS:       &option.OutboundUTLSOptions{Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	config = config.Clone()
	if config.ServerName() != "onering:origin.test:cover.test" {
		t.Fatal("clone lost OneRing marker")
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	conn, err := config.Client(left)
	if err != nil {
		t.Fatal(err)
	}
	uconn := conn.(*utlsConnWrapper).UConn
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	raw := uconn.HandshakeState.Hello.Raw
	if len(raw) < 40 || raw[0] != 1 {
		t.Fatalf("invalid ClientHello: %x", raw)
	}
	body := raw[4:]
	pos := 34
	pos += 1 + int(body[pos])
	length := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	var ciphers []uint16
	for i := 0; i < length; i += 2 {
		ciphers = append(ciphers, binary.BigEndian.Uint16(body[pos+i:]))
	}
	if !reflect.DeepEqual(ciphers, []uint16{0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xc030, 0xcca8}) {
		t.Fatalf("cipher order: %x", ciphers)
	}
	pos += length
	pos += 1 + int(body[pos])
	end := pos + 2 + int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	exts := make(map[uint16][]byte)
	var order []uint16
	for pos < end {
		id := binary.BigEndian.Uint16(body[pos:])
		length := int(binary.BigEndian.Uint16(body[pos+2:]))
		exts[id] = body[pos+4 : pos+4+length]
		order = append(order, id)
		pos += 4 + length
	}
	if pos != len(body) || !reflect.DeepEqual(order, []uint16{0xff00, 0, 10, 11, 13, 43, 51, 16, 23, 35}) {
		t.Fatalf("extension order: %x", order)
	}
	for id, name := range map[uint16]string{0xff00: "cover.test", 0: "origin.test"} {
		want := make([]byte, 5+len(name))
		binary.BigEndian.PutUint16(want, uint16(3+len(name)))
		binary.BigEndian.PutUint16(want[3:], uint16(len(name)))
		copy(want[5:], name)
		if !bytes.Equal(exts[id], want) {
			t.Errorf("extension %x: got %x want %x", id, exts[id], want)
		}
	}
	if !bytes.Equal(exts[16], []byte("\x00\x09\x08http/1.1")) {
		t.Errorf("ALPN: %x", exts[16])
	}
	if !bytes.Equal(exts[10], []byte{0, 6, 0, 29, 0, 23, 0, 24}) {
		t.Errorf("groups: %x", exts[10])
	}
	if len(exts[51]) != 38 || binary.BigEndian.Uint16(exts[51][2:]) != 29 {
		t.Errorf("key share: %x", exts[51])
	}
}

func TestOneRingOptionConflicts(t *testing.T) {
	for name, mutate := range map[string]func(*option.OutboundTLSOptions){
		"disable_sni":  func(o *option.OutboundTLSOptions) { o.DisableSNI = true },
		"reality":      func(o *option.OutboundTLSOptions) { o.Reality = &option.OutboundRealityOptions{Enabled: true} },
		"ech":          func(o *option.OutboundTLSOptions) { o.ECH = &option.OutboundECHOptions{Enabled: true} },
		"cipher":       func(o *option.OutboundTLSOptions) { o.CipherSuites = []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"} },
		"curve":        func(o *option.OutboundTLSOptions) { o.CurvePreferences = []option.CurvePreference{option.X25519} },
		"old_tls":      func(o *option.OutboundTLSOptions) { o.MinVersion = "1.1" },
		"reversed_tls": func(o *option.OutboundTLSOptions) { o.MinVersion, o.MaxVersion = "1.3", "1.2" },
		"malformed":    func(o *option.OutboundTLSOptions) { o.ServerName = "onering:broken" },
	} {
		t.Run(name, func(t *testing.T) {
			o := option.OutboundTLSOptions{ServerName: "onering:origin.test:cover.test", UTLS: &option.OutboundUTLSOptions{Enabled: true}}
			mutate(&o)
			if _, err := NewUTLSClient(context.Background(), nil, "cover.test", o); err == nil {
				t.Fatal("conflicting option accepted")
			}
		})
	}
	if _, err := NewSTDClient(context.Background(), nil, "cover.test", option.OutboundTLSOptions{ServerName: "onering:origin.test:cover.test"}); err == nil {
		t.Fatal("standard TLS accepted OneRing")
	}
	if err := validateOneRingTLS(&utls.Config{EncryptedClientHelloConfigList: []byte{1}}); err == nil {
		t.Fatal("ECH accepted")
	}
}

func TestOneRingHandshakeEndToEnd(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			server.TLS = &tls.Config{MinVersion: version, MaxVersion: version, NextProtos: []string{"http/1.1"}}
			server.StartTLS()
			defer server.Close()
			origin := server.Certificate().DNSNames[0]
			certificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			for _, name := range []string{"trusted", "untrusted", "wrong-host"} {
				t.Run(name, func(t *testing.T) {
					o := option.OutboundTLSOptions{ServerName: "onering:" + origin + ":cover.test", UTLS: &option.OutboundUTLSOptions{Enabled: true}}
					if name != "untrusted" {
						o.Certificate = []string{certificate}
					}
					if name == "wrong-host" {
						o.ServerName = "onering:wrong.test:cover.test"
					}
					if version == tls.VersionTLS12 {
						o.MaxVersion = "1.2"
					} else {
						o.MinVersion = "1.3"
					}
					config, err := NewUTLSClient(context.Background(), nil, "cover.test", o)
					if err != nil {
						t.Fatal(err)
					}
					tcp, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 3*time.Second)
					if err != nil {
						t.Fatal(err)
					}
					defer tcp.Close()
					conn, err := config.Client(tcp)
					if err != nil {
						t.Fatal(err)
					}
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					err = conn.HandshakeContext(ctx)
					if name == "trusted" {
						if err != nil {
							t.Fatal(err)
						}
						state := conn.ConnectionState()
						if state.Version != version || state.ServerName != origin || state.NegotiatedProtocol != "http/1.1" || len(state.VerifiedChains) == 0 {
							t.Fatalf("unexpected state: %+v", state)
						}
					} else if err == nil {
						t.Fatal("certificate verification did not reject connection")
					} else if name == "wrong-host" {
						var hostnameErr x509.HostnameError
						if !errors.As(err, &hostnameErr) {
							t.Fatalf("expected hostname error, got %v", err)
						}
					} else {
						var authorityErr x509.UnknownAuthorityError
						if !errors.As(err, &authorityErr) {
							t.Fatalf("expected unknown authority error, got %v", err)
						}
					}
				})
			}
		})
	}
}
