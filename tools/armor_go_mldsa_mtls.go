// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

// armor_go_mldsa_mtls is a one-shot standard-library TLS 1.3 mTLS server for
// armor_mldsa_client_interop.py. It verifies a client certificate against an
// injected disposable root, checks the exact leaf and hostname, and reverses
// one loopback application line.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"time"
)

const appEcho = "armor-mldsa-client-echo\n"

type report struct {
	Role                   string `json:"role"`
	Version                uint16 `json:"version"`
	CipherSuite            uint16 `json:"cipher_suite"`
	CurveID                uint16 `json:"curve_id"`
	ALPN                   string `json:"alpn"`
	ServerName             string `json:"server_name"`
	HandshakeComplete      bool   `json:"handshake_complete"`
	HelloRetryRequest      bool   `json:"hello_retry_request"`
	DidResume              bool   `json:"did_resume"`
	PeerCertificateCount   int    `json:"peer_certificate_count"`
	VerifiedChainCount     int    `json:"verified_chain_count"`
	PeerCertificateMatches bool   `json:"peer_certificate_matches"`
	PeerHostnameVerified   bool   `json:"peer_hostname_verified"`
	EchoVerified           bool   `json:"echo_verified"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "armor_go_mldsa_mtls:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 6 || args[0] != "server" {
		return errors.New("usage: armor_go_mldsa_mtls server <listen-address> <server-root.der> <client-root.pem> <client-leaf.der> <expect-hrr>")
	}
	address, serverRootPath := args[1], args[2]
	clientRootPath, clientLeafPath := args[3], args[4]
	expectHRR, err := strconv.ParseBool(args[5])
	if err != nil {
		return errors.New("invalid HRR expectation")
	}
	if err := requireLoopbackAddress(address); err != nil {
		return err
	}

	identity, serverRootDER, err := newServerIdentity()
	if err != nil {
		return errors.New("cannot generate server identity")
	}
	if err := os.WriteFile(serverRootPath, serverRootDER, 0o600); err != nil {
		return errors.New("cannot write server trust root")
	}
	rootPEM, err := os.ReadFile(clientRootPath)
	if err != nil {
		return errors.New("cannot read client trust root")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return errors.New("invalid client trust root")
	}
	expectedLeaf, err := os.ReadFile(clientLeafPath)
	if err != nil || len(expectedLeaf) == 0 {
		return errors.New("cannot read expected client leaf")
	}

	listener, err := net.Listen("tcp", address)
	if err != nil {
		return errors.New("cannot listen on loopback")
	}
	defer listener.Close()
	if tcp, ok := listener.(*net.TCPListener); ok {
		if err := tcp.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
			return errors.New("cannot set listener deadline")
		}
	}
	fmt.Printf("LISTENING %s\n", listener.Addr().String())

	raw, err := listener.Accept()
	if err != nil {
		return errors.New("loopback accept failed")
	}
	defer raw.Close()
	if err := raw.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return errors.New("cannot set connection deadline")
	}

	conn := tls.Server(raw, &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{identity},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              roots,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{"irc"},
		SessionTicketsDisabled: true,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		return errors.New("mutual TLS handshake failed")
	}
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 || !state.HandshakeComplete || state.DidResume ||
		state.HelloRetryRequest != expectHRR || state.NegotiatedProtocol != "irc" ||
		state.ServerName != "localhost" {
		return errors.New("unexpected TLS session state")
	}
	if len(state.PeerCertificates) != 1 || len(state.VerifiedChains) != 1 ||
		!bytes.Equal(state.PeerCertificates[0].Raw, expectedLeaf) {
		return errors.New("verified client leaf mismatch")
	}
	if err := state.PeerCertificates[0].VerifyHostname("client.armor.test"); err != nil {
		return errors.New("verified client hostname mismatch")
	}

	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil || !bytes.Equal(line, []byte(appEcho)) {
		return errors.New("client application line mismatch")
	}
	reversed := reverseLine(line)
	if err := writeAll(conn, reversed); err != nil {
		return errors.New("application reversal write failed")
	}

	value := report{
		Role:                   "server",
		Version:                state.Version,
		CipherSuite:            state.CipherSuite,
		CurveID:                uint16(state.CurveID),
		ALPN:                   state.NegotiatedProtocol,
		ServerName:             state.ServerName,
		HandshakeComplete:      state.HandshakeComplete,
		HelloRetryRequest:      state.HelloRetryRequest,
		DidResume:              state.DidResume,
		PeerCertificateCount:   len(state.PeerCertificates),
		VerifiedChainCount:     len(state.VerifiedChains),
		PeerCertificateMatches: true,
		PeerHostnameVerified:   true,
		EchoVerified:           true,
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return errors.New("cannot encode report")
	}
	fmt.Println(string(encoded))
	return nil
}

func newServerIdentity() (tls.Certificate, []byte, error) {
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          serialNumber(),
		Subject:               pkix.Name{CommonName: "Armor Go ML-DSA mTLS root"},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.MLDSA65,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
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
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, rootCert, leafKey.Public(), rootKey)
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
		SupportedSignatureAlgorithms: []tls.SignatureScheme{tls.MLDSA65},
	}
	return identity, rootDER, nil
}

func serialNumber() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 120)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil || serial.Sign() == 0 {
		return big.NewInt(time.Now().UnixNano())
	}
	return serial
}

func reverseLine(line []byte) []byte {
	body := bytes.TrimSuffix(line, []byte{'\n'})
	if len(body) > 0 && body[len(body)-1] == '\r' {
		body = body[:len(body)-1]
	}
	result := make([]byte, len(body)+1)
	for index := range body {
		result[index] = body[len(body)-1-index]
	}
	result[len(result)-1] = '\n'
	return result
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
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
	if err != nil || port < 0 || port > 65535 {
		return errors.New("invalid loopback port")
	}
	return nil
}
