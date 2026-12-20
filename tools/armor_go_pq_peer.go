// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

// armor_go_pq_peer is a one-shot, standard-library-only TLS peer for the Armor
// ML-DSA interop harness. It creates a fresh synthetic identity for every run.
package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"time"
)

const alpn = "irc"

var appEcho = []byte("armor-go-pq-peer-echo\n")

type keyVariant struct {
	name   string
	params mldsa.Parameters
	scheme tls.SignatureScheme
	cert   x509.SignatureAlgorithm
}

var variants = map[string]keyVariant{
	"mldsa44": {name: "mldsa44", params: mldsa.MLDSA44(), scheme: tls.MLDSA44, cert: x509.MLDSA44},
	"mldsa65": {name: "mldsa65", params: mldsa.MLDSA65(), scheme: tls.MLDSA65, cert: x509.MLDSA65},
	"mldsa87": {name: "mldsa87", params: mldsa.MLDSA87(), scheme: tls.MLDSA87, cert: x509.MLDSA87},
}

type report struct {
	Role                    string `json:"role"`
	Version                 uint16 `json:"version"`
	CipherSuite             uint16 `json:"cipher_suite"`
	CurveID                 uint16 `json:"curve_id"`
	ALPN                    string `json:"alpn"`
	ServerName              string `json:"server_name"`
	HandshakeComplete       bool   `json:"handshake_complete"`
	HelloRetryRequest       bool   `json:"hello_retry_request"`
	DidResume               bool   `json:"did_resume"`
	PeerCertificateCount    int    `json:"peer_certificate_count"`
	VerifiedChainCount      int    `json:"verified_chain_count"`
	LocalCertificateCount   int    `json:"local_certificate_count"`
	LocalCertificateMatches bool   `json:"local_certificate_matches"`
	SignatureID             uint16 `json:"signature_id"`
	SignatureName           string `json:"signature_name"`
	EchoVerified            bool   `json:"echo_verified"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "armor_go_pq_peer:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: armor_go_pq_peer server|client ...")
	}
	switch args[0] {
	case "server":
		if len(args) != 5 {
			return errors.New("usage: armor_go_pq_peer server <listen-address> <root.pem> <expect-hrr> <mldsa44|mldsa65|mldsa87>")
		}
		expectHRR, err := strconv.ParseBool(args[3])
		if err != nil {
			return errors.New("invalid HRR expectation")
		}
		variant, ok := variants[args[4]]
		if !ok {
			return errors.New("unsupported server ML-DSA scheme")
		}
		return runServer(args[1], args[2], expectHRR, variant)
	case "client":
		if len(args) != 4 {
			return errors.New("usage: armor_go_pq_peer client <server-address> <armor-root.pem> <mldsa44|mldsa65|mldsa87|decline>")
		}
		return runClient(args[1], args[2], args[3])
	default:
		return errors.New("unknown peer role")
	}
}

func runServer(address, rootPath string, expectHRR bool, variant keyVariant) error {
	if err := requireLoopbackAddress(address); err != nil {
		return err
	}
	identity, rootDER, err := newServerIdentity(variant)
	if err != nil {
		return err
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	if err := os.WriteFile(rootPath, rootPEM, 0o600); err != nil {
		return err
	}

	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	if tcp, ok := listener.(*net.TCPListener); ok {
		if err := tcp.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
			return err
		}
	}
	fmt.Println("LISTENING")

	raw, err := listener.Accept()
	if err != nil {
		return err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))

	conn := tls.Server(raw, &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{identity},
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{alpn},
		SessionTicketsDisabled: true,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}
	state := conn.ConnectionState()
	if err := validateState(state, expectHRR); err != nil {
		return err
	}
	if len(state.PeerCertificates) != 0 {
		return errors.New("unexpected client certificate")
	}
	if len(state.LocalCertificate) != 1 || !bytes.Equal(state.LocalCertificate[0], identity.Certificate[0]) {
		return errors.New("server certificate observation mismatch")
	}
	return writeReport(reportFromState("server", state, variant.scheme, len(state.PeerCertificates), len(state.VerifiedChains),
		len(state.LocalCertificate), true, false))
}

func runClient(address, rootPath, requestedVariant string) error {
	if err := requireLoopbackAddress(address); err != nil {
		return err
	}
	rootPEM, err := os.ReadFile(rootPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return errors.New("invalid Armor root certificate")
	}

	config := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		ServerName:             "localhost",
		RootCAs:                roots,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{alpn},
		SessionTicketsDisabled: true,
	}
	var expectedLocalDER []byte
	var expectedScheme tls.SignatureScheme
	if requestedVariant != "decline" {
		variant, ok := variants[requestedVariant]
		if !ok {
			return errors.New("unsupported client ML-DSA scheme")
		}
		identity, leafDER, err := newClientIdentity(variant)
		if err != nil {
			return err
		}
		config.Certificates = []tls.Certificate{identity}
		expectedLocalDER = leafDER
		expectedScheme = variant.scheme
	}

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))

	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}
	state := conn.ConnectionState()
	if err := validateState(state, false); err != nil {
		return err
	}
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return errors.New("Armor identity was not verified")
	}
	if err := state.PeerCertificates[0].VerifyHostname("localhost"); err != nil {
		return errors.New("Armor certificate name was not verified")
	}
	localMatches := len(expectedLocalDER) == 0 && len(state.LocalCertificate) == 0
	if len(expectedLocalDER) != 0 {
		localMatches = len(state.LocalCertificate) == 1 && bytes.Equal(state.LocalCertificate[0], expectedLocalDER)
	}
	if !localMatches {
		return errors.New("local certificate observation mismatch")
	}

	if _, err := conn.Write(appEcho); err != nil {
		return err
	}
	got := make([]byte, len(appEcho))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, appEcho) {
		return errors.New("Armor echo mismatch")
	}
	_ = conn.Close()

	variantName := requestedVariant
	if requestedVariant == "decline" {
		variantName = "none"
	}
	return writeReport(reportFromState("client-"+variantName, state, expectedScheme, len(state.PeerCertificates),
		len(state.VerifiedChains), len(state.LocalCertificate), localMatches, true))
}

func newServerIdentity(variant keyVariant) (tls.Certificate, []byte, error) {
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          serialNumber(),
		Subject:               pkix.Name{CommonName: "Armor Go fixture CA"},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.MLDSA65,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.PublicKey(), caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	leafKey, err := mldsa.GenerateKey(variant.params)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:       serialNumber(),
		Subject:            pkix.Name{CommonName: "localhost"},
		DNSNames:           []string{"localhost"},
		NotBefore:          time.Now().Add(-5 * time.Minute),
		NotAfter:           time.Now().Add(2 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.MLDSA65,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, leafKey.PublicKey(), caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	identity := tls.Certificate{
		Certificate:                  [][]byte{leafDER},
		PrivateKey:                   leafKey,
		Leaf:                         leaf,
		SupportedSignatureAlgorithms: []tls.SignatureScheme{variant.scheme},
	}
	return identity, caDER, nil
}

func requireLoopbackAddress(address string) error {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("invalid loopback address")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("peer address must be numeric loopback")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("invalid loopback port")
	}
	return nil
}

func newClientIdentity(variant keyVariant) (tls.Certificate, []byte, error) {
	key, err := mldsa.GenerateKey(variant.params)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serialNumber(),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    variant.cert,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey(), key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{
		Certificate:                  [][]byte{leafDER},
		PrivateKey:                   key,
		Leaf:                         leaf,
		SupportedSignatureAlgorithms: []tls.SignatureScheme{variant.scheme},
	}, leafDER, nil
}

func serialNumber() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 120)
	value, err := rand.Int(rand.Reader, limit)
	if err != nil || value.Sign() == 0 {
		return big.NewInt(time.Now().UnixNano())
	}
	return value
}

func validateState(state tls.ConnectionState, expectHRR bool) error {
	if !state.HandshakeComplete || state.Version != tls.VersionTLS13 {
		return errors.New("incomplete or non-TLS-1.3 handshake")
	}
	if state.CurveID != tls.X25519MLKEM768 {
		return errors.New("wrong negotiated key exchange")
	}
	if state.NegotiatedProtocol != alpn || state.ServerName != "localhost" {
		return errors.New("wrong ALPN or server name")
	}
	if state.HelloRetryRequest != expectHRR {
		return errors.New("unexpected HelloRetryRequest state")
	}
	if state.DidResume {
		return errors.New("unexpected resumed handshake")
	}
	switch state.CipherSuite {
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256:
		return nil
	default:
		return errors.New("unexpected TLS 1.3 cipher suite")
	}
}

func reportFromState(role string, state tls.ConnectionState, scheme tls.SignatureScheme, peerCerts, verifiedChains, localCerts int, localMatch, echoOK bool) report {
	return report{
		Role:                    role,
		Version:                 state.Version,
		CipherSuite:             state.CipherSuite,
		CurveID:                 uint16(state.CurveID),
		ALPN:                    state.NegotiatedProtocol,
		ServerName:              state.ServerName,
		HandshakeComplete:       state.HandshakeComplete,
		HelloRetryRequest:       state.HelloRetryRequest,
		DidResume:               state.DidResume,
		PeerCertificateCount:    peerCerts,
		VerifiedChainCount:      verifiedChains,
		LocalCertificateCount:   localCerts,
		LocalCertificateMatches: localMatch,
		SignatureID:             uint16(scheme),
		SignatureName:           signatureName(scheme),
		EchoVerified:            echoOK,
	}
}

func signatureName(scheme tls.SignatureScheme) string {
	switch scheme {
	case tls.MLDSA44:
		return "mldsa44"
	case tls.MLDSA65:
		return "mldsa65"
	case tls.MLDSA87:
		return "mldsa87"
	default:
		return "none"
	}
}

func writeReport(value report) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = fmt.Println(string(encoded))
	return err
}
