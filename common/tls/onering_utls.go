//go:build with_utls

package tls

import (
	"encoding/binary"
	"fmt"
	"net"

	utls "github.com/metacubex/utls"
)

func validateOneRingTLS(config *utls.Config) error {
	if len(config.EncryptedClientHelloConfigList) != 0 {
		return fmt.Errorf("OneRing cannot be combined with ECH")
	}
	if config.MinVersion != 0 && config.MinVersion < utls.VersionTLS12 || config.MinVersion > utls.VersionTLS13 ||
		config.MaxVersion != 0 && (config.MaxVersion < utls.VersionTLS12 || config.MaxVersion > utls.VersionTLS13) {
		return fmt.Errorf("OneRing requires TLS 1.2 or TLS 1.3")
	}
	if config.MaxVersion != 0 && config.MinVersion > config.MaxVersion {
		return fmt.Errorf("OneRing TLS minimum exceeds maximum")
	}
	if len(config.CipherSuites) != 0 || len(config.CurvePreferences) != 0 {
		return fmt.Errorf("OneRing uses a fixed cipher and curve profile; remove custom cipher_suites and curve_preferences")
	}
	return nil
}

// Recovered from the original upgradeTls at 0xfa95e0: SNI-like cover payload
// in private extension 0xff00 precedes the real origin SNI. Neither name is
// hidden; this is not ECH.
func oneRingSpec(origin, cover string, config *utls.Config) *utls.ClientHelloSpec {
	payload := make([]byte, 5+len(cover))
	binary.BigEndian.PutUint16(payload, uint16(3+len(cover)))
	payload[2] = 0 // host_name
	binary.BigEndian.PutUint16(payload[3:], uint16(len(cover)))
	copy(payload[5:], cover)
	versions := []uint16{utls.VersionTLS13, utls.VersionTLS12}
	minVersion, maxVersion := uint16(utls.VersionTLS12), uint16(utls.VersionTLS13)
	if config.MinVersion == utls.VersionTLS13 {
		minVersion = utls.VersionTLS13
		versions = []uint16{utls.VersionTLS13}
	}
	if config.MaxVersion == utls.VersionTLS12 {
		maxVersion = utls.VersionTLS12
		versions = []uint16{utls.VersionTLS12}
	}
	return &utls.ClientHelloSpec{
		TLSVersMin:         minVersion,
		TLSVersMax:         maxVersion,
		CipherSuites:       []uint16{0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xc030, 0xcca8},
		CompressionMethods: []uint8{0},
		Extensions: []utls.TLSExtension{
			&utls.GenericExtension{Id: 0xff00, Data: payload},
			&utls.SNIExtension{ServerName: origin},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501}},
			&utls.SupportedVersionsExtension{Versions: versions},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519}}},
			&utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&utls.ExtendedMasterSecretExtension{},
			&utls.SessionTicketExtension{},
		},
	}
}

// oneRingUConn wraps a OneRing handshake on top of the given uTLS config;
// certificate verification and pinning callbacks stay untouched.
func oneRingUConn(conn net.Conn, config *utls.Config, cover string) (*utls.UConn, error) {
	if err := validateOneRingTLS(config); err != nil {
		return nil, err
	}
	if !oneRingDomain(config.ServerName) || !oneRingDomain(cover) {
		return nil, fmt.Errorf("OneRing origin and cover must be DNS names")
	}
	config.NextProtos = []string{"http/1.1"}
	cn := utls.UClient(conn, config, utls.HelloCustom)
	if err := cn.ApplyPreset(oneRingSpec(config.ServerName, cover, config)); err != nil {
		return nil, fmt.Errorf("OneRing ClientHello: %w", err)
	}
	return cn, nil
}
