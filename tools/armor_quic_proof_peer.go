// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

// armor_quic_proof_peer is a disposable quic-go server for Armor's QUIC
// certificate-proof interoperability harness. It creates fresh in-memory
// issuer and server keys for each process. The client reads the public root
// and, for status refusal controls, a known-good response.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/ocsp"
)

const (
	alpn          = "armor-test"
	requestBytes  = "armor-request"
	responseBytes = "armor-response"
	proofTimeout  = 25 * time.Second
	streamTimeout = 12 * time.Second
)

type proofVariant struct {
	id     uint16
	name   string
	scheme tls.SignatureScheme
}

var proofVariants = map[uint16]proofVariant{
	0x0807: {id: 0x0807, name: "ed25519", scheme: tls.Ed25519},
	0x0403: {id: 0x0403, name: "ecdsa-p256", scheme: tls.ECDSAWithP256AndSHA256},
	0x0804: {id: 0x0804, name: "rsa-pss-rsae-sha256", scheme: tls.PSSWithSHA256},
	0x0904: {id: 0x0904, name: "mldsa44", scheme: tls.MLDSA44},
	0x0905: {id: 0x0905, name: "mldsa65", scheme: tls.MLDSA65},
	0x0906: {id: 0x0906, name: "mldsa87", scheme: tls.MLDSA87},
}

type helloReport struct {
	Seen             bool     `json:"seen"`
	ServerName       string   `json:"server_name"`
	SignatureSchemes []uint16 `json:"signature_schemes"`
	SupportedCurves  []uint16 `json:"supported_curves"`
	SupportedProtos  []string `json:"supported_protocols"`
	OCSPRequested    bool     `json:"ocsp_requested"`
	IssuerOffers     int      `json:"issuer_offers"`
}

type peerReport struct {
	Role                     string      `json:"role"`
	Mode                     string      `json:"mode"`
	TransportMode            string      `json:"transport_mode"`
	ProofSchemeID            uint16      `json:"proof_scheme_id"`
	ProofName                string      `json:"proof_name"`
	IssuerFamily             string      `json:"issuer_family"`
	OCSPMode                 string      `json:"ocsp_mode"`
	OCSPStaplePresent        bool        `json:"ocsp_staple_present"`
	VerifySourceAddressCalls int32       `json:"verify_source_address_calls"`
	ClientHello              helloReport `json:"client_hello"`
	AcceptedConnection       bool        `json:"accepted_connection"`
	HandshakeComplete        bool        `json:"handshake_complete"`
	TLSVersion               uint16      `json:"tls_version"`
	CipherSuite              uint16      `json:"cipher_suite"`
	CurveID                  uint16      `json:"curve_id"`
	ALPN                     string      `json:"alpn"`
	ServerName               string      `json:"server_name"`
	DidResume                bool        `json:"did_resume"`
	Used0RTT                 bool        `json:"used_0rtt"`
	QUICVersion              uint32      `json:"quic_version"`
	LocalCertificateCount    int         `json:"local_certificate_count"`
	LocalCertificateMatches  bool        `json:"local_certificate_matches"`
	StreamID                 int64       `json:"stream_id"`
	RequestMatches           bool        `json:"request_matches"`
	RequestFIN               bool        `json:"request_fin"`
	ResponseMatches          bool        `json:"response_matches"`
	ResponseFIN              bool        `json:"response_fin"`
}

type acceptResult struct {
	conn *quic.Conn
	err  error
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "armor_quic_proof_peer:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 4 || len(args) > 6 {
		return errors.New("usage: armor_quic_proof_peer <root.der> <proof-scheme-id> <issuer-profile> <accept|wrong-name|wrong-issuer|wrong-issuer-leaf> [direct|retry] [ocsp=<case>]")
	}
	rootPath := args[0]
	proofIDValue, err := strconv.ParseUint(args[1], 10, 16)
	if err != nil {
		return errors.New("invalid decimal proof-scheme id")
	}
	proof, ok := proofVariants[uint16(proofIDValue)]
	if !ok {
		return errors.New("unsupported proof-scheme id")
	}
	issuerFamily := args[2]
	if issuerFamily != "ed25519" && issuerFamily != "mldsa65" && issuerFamily != "ecdsa-p256" &&
		issuerFamily != "rsa-pss" && issuerFamily != "mixed-ecdsa-mldsa65" {
		return errors.New("unsupported issuer family")
	}
	mode := args[3]
	if mode != "accept" && mode != "wrong-name" && mode != "wrong-issuer" && mode != "wrong-issuer-leaf" {
		return errors.New("unsupported proof mode")
	}
	transportMode := "direct"
	if len(args) >= 5 {
		transportMode = args[4]
	}
	if transportMode != "direct" && transportMode != "retry" {
		return errors.New("unsupported QUIC transport mode")
	}
	ocspMode := "none"
	if len(args) == 6 {
		if !strings.HasPrefix(args[5], "ocsp=") {
			return errors.New("invalid OCSP case option")
		}
		ocspMode = strings.TrimPrefix(args[5], "ocsp=")
	}
	if !validOCSPMode(ocspMode) {
		return errors.New("unsupported OCSP case")
	}

	identity, rootDER, err := newIdentity(proof, issuerFamily, ocspMode, rootPath)
	if err != nil {
		return err
	}
	if err := os.WriteFile(rootPath, rootDER, 0o600); err != nil {
		return errors.New("could not write public root DER")
	}

	var hello atomic.Pointer[helloReport]
	serverName := "localhost"
	if mode == "wrong-name" {
		serverName = "wrong.example"
	}

	baseTLS := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{identity},
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{alpn},
		SessionTicketsDisabled: true,
	}
	baseTLS.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		seen := &helloReport{
			Seen:          true,
			ServerName:    info.ServerName,
			OCSPRequested: slices.Contains(info.Extensions, 5),
		}
		for _, scheme := range info.SignatureSchemes {
			seen.SignatureSchemes = append(seen.SignatureSchemes, uint16(scheme))
		}
		for _, id := range info.Extensions {
			if id == 50 {
				seen.IssuerOffers++
			}
		}
		for _, curve := range info.SupportedCurves {
			seen.SupportedCurves = append(seen.SupportedCurves, uint16(curve))
		}
		seen.SupportedProtos = append(seen.SupportedProtos, info.SupportedProtos...)
		hello.Store(seen)

		if info.ServerName != serverName {
			return nil, fmt.Errorf("unexpected client server name")
		}
		if len(info.SignatureSchemes) != 1 || info.SignatureSchemes[0] != proof.scheme {
			return nil, fmt.Errorf("client did not offer exactly the requested proof scheme")
		}
		if seen.IssuerOffers != 1 {
			return nil, fmt.Errorf("expected one certificate signature extension")
		}
		if len(info.SupportedCurves) != 1 || info.SupportedCurves[0] != tls.X25519MLKEM768 {
			return nil, fmt.Errorf("client did not offer exactly the X25519MLKEM768 group")
		}
		if !slices.Equal(info.SupportedProtos, []string{alpn}) {
			return nil, fmt.Errorf("client did not offer exactly the armor-test ALPN")
		}
		return nil, nil
	}

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return errors.New("could not bind loopback UDP")
	}
	defer udpConn.Close()
	transport := &quic.Transport{Conn: udpConn}
	var retryCallbackCount atomic.Int32
	if transportMode == "retry" {
		transport.VerifySourceAddress = func(net.Addr) bool {
			retryCallbackCount.Add(1)
			return true
		}
	}
	listener, err := transport.Listen(baseTLS, &quic.Config{
		Versions:                []quic.Version{quic.Version1},
		InitialPacketSize:       1200,
		DisablePathMTUDiscovery: true,
		HandshakeIdleTimeout:    12 * time.Second,
		MaxIdleTimeout:          25 * time.Second,
		MaxIncomingStreams:      1,
		MaxIncomingUniStreams:   -1,
	})
	if err != nil {
		_ = udpConn.Close()
		return errors.New("could not listen on loopback QUIC")
	}
	defer transport.Close()
	defer listener.Close()
	udpAddress, ok := listener.Addr().(*net.UDPAddr)
	if !ok || udpAddress.IP == nil || !udpAddress.IP.IsLoopback() {
		return errors.New("QUIC listener did not bind loopback")
	}

	acceptContext, cancelAccept := context.WithTimeout(context.Background(), proofTimeout)
	defer cancelAccept()
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, err := listener.Accept(acceptContext)
		accepted <- acceptResult{conn: conn, err: err}
	}()

	fmt.Printf("LISTENING %d\n", udpAddress.Port)
	if mode == "accept" {
		if isOCSPRefusal(ocspMode) {
			if err := waitForAck("ACK refused"); err != nil {
				return err
			}
			if err := listener.Close(); err != nil {
				return errors.New("could not close OCSP-rejected QUIC listener")
			}
			result := <-accepted
			if result.conn != nil || result.err == nil {
				if result.conn != nil {
					_ = result.conn.CloseWithError(0, "unexpected OCSP acceptance")
				}
				return errors.New("OCSP-rejected client unexpectedly completed a QUIC connection")
			}
			return writeReport(refusedReport(mode, transportMode, proof, issuerFamily, ocspMode, hello.Load(), identity))
		}
		result := <-accepted
		if result.err != nil || result.conn == nil {
			return errors.New("QUIC client did not complete its handshake")
		}
		defer result.conn.CloseWithError(0, "proof complete")
		if err := serveAccepted(result.conn, identity.Certificate, proof, issuerFamily, hello.Load(),
			transportMode, retryCallbackCount.Load(), ocspMode, len(identity.OCSPStaple) != 0); err != nil {
			return err
		}
		if err := waitForAck("ACK accept"); err != nil {
			return err
		}
		return nil
	}

	if err := waitForAck("ACK refused"); err != nil {
		return err
	}
	if err := listener.Close(); err != nil {
		return errors.New("could not close rejected QUIC listener")
	}
	result := <-accepted
	if result.conn != nil {
		_ = result.conn.CloseWithError(0, "unexpected accepted proof connection")
		return errors.New("refused client completed a server connection")
	}
	if result.err == nil {
		return errors.New("QUIC accept ended without a connection or error")
	}
	seen := hello.Load()
	if seen == nil || !seen.Seen {
		return errors.New("refused client sent no validated ClientHello")
	}
	report := peerReport{
		Role:                     "server",
		Mode:                     mode,
		TransportMode:            transportMode,
		ProofSchemeID:            proof.id,
		ProofName:                proof.name,
		IssuerFamily:             issuerFamily,
		OCSPMode:                 ocspMode,
		OCSPStaplePresent:        len(identity.OCSPStaple) != 0,
		VerifySourceAddressCalls: retryCallbackCount.Load(),
		ClientHello:              *seen,
	}
	return writeReport(report)
}

func serveAccepted(conn *quic.Conn, expectedCertificateDER [][]byte, proof proofVariant, issuerFamily string,
	hello *helloReport, transportMode string, retryCallbackCount int32, ocspMode string,
	ocspStaplePresent bool) error {
	state := conn.ConnectionState()
	localMatches := slices.EqualFunc(state.TLS.LocalCertificate, expectedCertificateDER, bytes.Equal)
	if !state.TLS.HandshakeComplete || state.TLS.Version != tls.VersionTLS13 {
		return errors.New("server did not observe a complete TLS 1.3 handshake")
	}
	if state.Version != quic.Version1 || state.TLS.CurveID != tls.X25519MLKEM768 {
		return errors.New("server observed an unexpected QUIC version or key exchange")
	}
	if state.TLS.NegotiatedProtocol != alpn || state.TLS.ServerName != "localhost" {
		return errors.New("server observed an unexpected ALPN or server name")
	}
	if state.TLS.DidResume || state.Used0RTT {
		return errors.New("server observed unexpected resumption or 0-RTT")
	}
	if !localMatches {
		return errors.New("server did not observe its selected leaf certificate")
	}
	if hello == nil || len(hello.SignatureSchemes) != 1 || hello.SignatureSchemes[0] != proof.id {
		return errors.New("server did not observe the exact requested proof offer")
	}
	if len(hello.SupportedCurves) != 1 || hello.SupportedCurves[0] != uint16(tls.X25519MLKEM768) {
		return errors.New("server did not observe the exact requested group offer")
	}
	if transportMode == "retry" && retryCallbackCount == 0 {
		return errors.New("Retry listener did not request source-address validation")
	}
	if transportMode == "direct" && retryCallbackCount != 0 {
		return errors.New("direct listener unexpectedly requested source-address validation")
	}

	ctx, cancel := context.WithTimeout(context.Background(), streamTimeout)
	defer cancel()
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return errors.New("client did not open a bidirectional stream")
	}
	if int64(stream.StreamID()) != 0 {
		return errors.New("client application stream was not stream 0")
	}
	if err := stream.SetReadDeadline(time.Now().Add(streamTimeout)); err != nil {
		return errors.New("could not set QUIC stream read deadline")
	}
	request, err := io.ReadAll(io.LimitReader(stream, int64(len(requestBytes)+1)))
	if err != nil {
		return errors.New("client request did not finish with stream FIN")
	}
	if !bytes.Equal(request, []byte(requestBytes)) {
		return errors.New("client request bytes did not match the Armor proof request")
	}
	responseCount, err := stream.Write([]byte(responseBytes))
	if err != nil || responseCount != len(responseBytes) {
		return errors.New("could not write the Armor proof response")
	}
	if err := stream.Close(); err != nil {
		return errors.New("could not finish the Armor proof response with FIN")
	}
	if err := stream.SetReadDeadline(time.Time{}); err != nil {
		return errors.New("could not clear QUIC stream read deadline")
	}
	report := peerReport{
		Role:                     "server",
		Mode:                     "accept",
		TransportMode:            transportMode,
		ProofSchemeID:            proof.id,
		ProofName:                proof.name,
		IssuerFamily:             issuerFamily,
		OCSPMode:                 ocspMode,
		OCSPStaplePresent:        ocspStaplePresent,
		VerifySourceAddressCalls: retryCallbackCount,
		ClientHello:              *hello,
		AcceptedConnection:       true,
		HandshakeComplete:        state.TLS.HandshakeComplete,
		TLSVersion:               state.TLS.Version,
		CipherSuite:              state.TLS.CipherSuite,
		CurveID:                  uint16(state.TLS.CurveID),
		ALPN:                     state.TLS.NegotiatedProtocol,
		ServerName:               state.TLS.ServerName,
		DidResume:                state.TLS.DidResume,
		Used0RTT:                 state.Used0RTT,
		QUICVersion:              uint32(state.Version),
		LocalCertificateCount:    len(state.TLS.LocalCertificate),
		LocalCertificateMatches:  localMatches,
		StreamID:                 int64(stream.StreamID()),
		RequestMatches:           true,
		RequestFIN:               true,
		ResponseMatches:          responseCount == len(responseBytes),
		ResponseFIN:              true,
	}
	if err := writeReport(report); err != nil {
		return err
	}
	return nil
}

func waitForAck(expected string) error {
	ack, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return errors.New("Python interop harness did not acknowledge the client result")
	}
	if strings.TrimSpace(ack) != expected {
		return errors.New("Python interop harness sent an invalid acknowledgement")
	}
	return nil
}

func validOCSPMode(mode string) bool {
	switch mode {
	case "none", "valid", "request-missing", "require-missing", "must-staple-missing",
		"revoked", "wrong-serial", "stale", "wrong-delegate":
		return true
	default:
		return false
	}
}

func isOCSPRefusal(mode string) bool {
	switch mode {
	case "require-missing", "must-staple-missing", "revoked", "wrong-serial", "stale", "wrong-delegate":
		return true
	default:
		return false
	}
}

func refusedReport(mode, transportMode string, proof proofVariant, issuerFamily, ocspMode string,
	hello *helloReport, identity tls.Certificate) peerReport {
	if hello == nil {
		return peerReport{}
	}
	return peerReport{
		Role:              "server",
		Mode:              mode,
		TransportMode:     transportMode,
		ProofSchemeID:     proof.id,
		ProofName:         proof.name,
		IssuerFamily:      issuerFamily,
		OCSPMode:          ocspMode,
		OCSPStaplePresent: len(identity.OCSPStaple) != 0,
		ClientHello:       *hello,
	}
}

func newIdentity(proof proofVariant, issuerFamily, ocspMode, rootPath string) (tls.Certificate, []byte, error) {
	rootKey, rootSignature, err := newIssuerKey(issuerFamily)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("could not generate the disposable issuer key")
	}
	now := time.Now()
	rootTemplate := &x509.Certificate{
		SerialNumber:          serialNumber(),
		Subject:               pkix.Name{CommonName: "Armor QUIC proof fixture root"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    rootSignature,
	}
	if issuerFamily == "rsa-pss" {
		// Only the leaf's PSS signature belongs in the client's issuer policy.
		// Give its configured trust anchor a distinct self-signature.
		rootTemplate.SignatureAlgorithm = x509.SHA384WithRSA
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("could not create the disposable issuer certificate")
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("could not parse the disposable issuer certificate")
	}
	if err := rootCert.CheckSignatureFrom(rootCert); err != nil {
		return tls.Certificate{}, nil, errors.New("disposable issuer certificate did not verify itself")
	}

	leafIssuer := rootCert
	leafIssuerKey := rootKey
	leafSignature := rootSignature
	var chainDER [][]byte
	var intermediatePool *x509.CertPool
	if issuerFamily == "mixed-ecdsa-mldsa65" {
		intermediateKey, keyErr := mldsa.GenerateKey(mldsa.MLDSA65())
		if keyErr != nil {
			return tls.Certificate{}, nil, errors.New("could not generate the disposable ML-DSA intermediate key")
		}
		intermediateTemplate := &x509.Certificate{
			SerialNumber:          serialNumber(),
			Subject:               pkix.Name{CommonName: "Armor QUIC proof ML-DSA intermediate"},
			NotBefore:             now.Add(-5 * time.Minute),
			NotAfter:              now.Add(2 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SignatureAlgorithm:    rootSignature,
		}
		intermediateDER, certErr := x509.CreateCertificate(rand.Reader, intermediateTemplate, rootCert,
			intermediateKey.Public(), rootKey)
		if certErr != nil {
			return tls.Certificate{}, nil, errors.New("could not create the disposable ML-DSA intermediate certificate")
		}
		intermediateCert, parseErr := x509.ParseCertificate(intermediateDER)
		if parseErr != nil {
			return tls.Certificate{}, nil, errors.New("could not parse the disposable ML-DSA intermediate certificate")
		}
		if err := intermediateCert.CheckSignatureFrom(rootCert); err != nil {
			return tls.Certificate{}, nil, errors.New("disposable intermediate did not verify under its root")
		}
		leafIssuer = intermediateCert
		leafIssuerKey = intermediateKey
		leafSignature = x509.MLDSA65
		chainDER = append(chainDER, intermediateDER)
		intermediatePool = x509.NewCertPool()
		intermediatePool.AddCert(intermediateCert)
	}

	leafKey, err := newProofKey(proof)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("could not generate the disposable proof key")
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          serialNumber(),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    leafSignature,
	}
	if ocspMode == "must-staple-missing" {
		leafTemplate.ExtraExtensions = []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24},
			Value: []byte{0x30, 0x03, 0x02, 0x01, 0x05},
		}}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, leafIssuer, leafKey.Public(), leafIssuerKey)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("could not create the disposable server leaf")
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("could not parse the disposable server leaf")
	}
	if err := leafCert.CheckSignatureFrom(leafIssuer); err != nil {
		return tls.Certificate{}, nil, errors.New("disposable server leaf did not verify under its issuer")
	}
	if err := leafCert.VerifyHostname("localhost"); err != nil {
		return tls.Certificate{}, nil, errors.New("disposable server leaf has the wrong name")
	}
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	if _, err := leafCert.Verify(x509.VerifyOptions{
		Roots:         pool,
		Intermediates: intermediatePool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return tls.Certificate{}, nil, errors.New("disposable server leaf did not verify under the public root")
	}

	identityChain := [][]byte{leafDER}
	identityChain = append(identityChain, chainDER...)
	identity := tls.Certificate{
		Certificate:                  identityChain,
		PrivateKey:                   leafKey,
		Leaf:                         leafCert,
		SupportedSignatureAlgorithms: []tls.SignatureScheme{proof.scheme},
	}
	if ocspMode != "none" {
		responderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, nil, errors.New("could not generate the delegated OCSP responder key")
		}
		responderCert, err := createOCSPResponder(leafIssuer, leafIssuerKey, leafSignature, responderKey, now, true)
		if err != nil {
			return tls.Certificate{}, nil, errors.New("could not create the delegated OCSP responder certificate")
		}
		goodResponse, err := createOCSPResponse(leafIssuer, responderCert, responderKey, leafCert, ocsp.Good,
			leafCert.SerialNumber, now, false)
		if err != nil {
			return tls.Certificate{}, nil, errors.New("could not create the valid delegated OCSP response")
		}
		controlPath := filepath.Join(filepath.Dir(rootPath), "good-ocsp.der")
		if err := os.WriteFile(controlPath, goodResponse, 0o600); err != nil {
			return tls.Certificate{}, nil, errors.New("could not write the public OCSP control response")
		}
		var selectedStaple []byte
		switch ocspMode {
		case "valid":
			selectedStaple = goodResponse
		case "revoked":
			selectedStaple, err = createOCSPResponse(leafIssuer, responderCert, responderKey, leafCert, ocsp.Revoked,
				leafCert.SerialNumber, now, false)
		case "wrong-serial":
			selectedStaple, err = createOCSPResponse(leafIssuer, responderCert, responderKey, leafCert, ocsp.Good,
				serialNumber(), now, false)
		case "stale":
			selectedStaple, err = createOCSPResponse(leafIssuer, responderCert, responderKey, leafCert, ocsp.Good,
				leafCert.SerialNumber, now, true)
		case "wrong-delegate":
			badKey, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if keyErr != nil {
				return tls.Certificate{}, nil, errors.New("could not generate the unauthorized OCSP responder key")
			}
			badCert, certErr := createOCSPResponder(leafIssuer, leafIssuerKey, leafSignature, badKey, now, false)
			if certErr != nil {
				return tls.Certificate{}, nil, errors.New("could not create the unauthorized OCSP responder certificate")
			}
			selectedStaple, err = createOCSPResponse(leafIssuer, badCert, badKey, leafCert, ocsp.Good,
				leafCert.SerialNumber, now, false)
		case "request-missing", "require-missing", "must-staple-missing":
			selectedStaple = nil
		}
		if err != nil {
			return tls.Certificate{}, nil, errors.New("could not create the selected delegated OCSP response")
		}
		identity.OCSPStaple = selectedStaple
	}
	return identity, rootDER, nil
}

func createOCSPResponder(issuer *x509.Certificate, issuerKey crypto.Signer,
	issuerSignature x509.SignatureAlgorithm, responderKey *ecdsa.PrivateKey, now time.Time,
	authorized bool) (*x509.Certificate, error) {
	uses := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if authorized {
		uses = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
	}
	template := &x509.Certificate{
		SerialNumber:          serialNumber(),
		Subject:               pkix.Name{CommonName: "Armor delegated OCSP responder"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           uses,
		BasicConstraintsValid: true,
		SignatureAlgorithm:    issuerSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, responderKey.Public(), issuerKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if err := cert.CheckSignatureFrom(issuer); err != nil {
		return nil, err
	}
	return cert, nil
}

func createOCSPResponse(issuer, responder *x509.Certificate, signer *ecdsa.PrivateKey,
	leaf *x509.Certificate, status int, serial *big.Int, now time.Time, stale bool) ([]byte, error) {
	thisUpdate := now.Add(-time.Minute).Truncate(time.Second)
	nextUpdate := now.Add(time.Hour).Truncate(time.Second)
	if stale {
		thisUpdate = now.Add(-2 * time.Hour).Truncate(time.Second)
		nextUpdate = now.Add(-time.Hour).Truncate(time.Second)
	}
	template := ocsp.Response{
		Status:             status,
		SerialNumber:       serial,
		ThisUpdate:         thisUpdate,
		NextUpdate:         nextUpdate,
		IssuerHash:         crypto.SHA256,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		Certificate:        responder,
	}
	if status == ocsp.Revoked {
		template.RevokedAt = now.Add(-time.Minute).Truncate(time.Second)
		template.RevocationReason = 1
	}
	if serial == nil || leaf == nil {
		return nil, errors.New("OCSP response identity was incomplete")
	}
	return ocsp.CreateResponse(issuer, responder, template, signer)
}

func newIssuerKey(family string) (crypto.Signer, x509.SignatureAlgorithm, error) {
	switch family {
	case "ed25519":
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, x509.PureEd25519, err
	case "mldsa65":
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		return key, x509.MLDSA65, err
	case "ecdsa-p256", "mixed-ecdsa-mldsa65":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return key, x509.ECDSAWithSHA256, err
	case "rsa-pss":
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		return key, x509.SHA256WithRSAPSS, err
	default:
		return nil, x509.UnknownSignatureAlgorithm, errors.New("unsupported issuer family")
	}
}

func newProofKey(proof proofVariant) (crypto.Signer, error) {
	switch proof.id {
	case 0x0807:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	case 0x0403:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return key, err
	case 0x0804:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		return key, err
	case 0x0904:
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		return key, err
	case 0x0905:
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		return key, err
	case 0x0906:
		key, err := mldsa.GenerateKey(mldsa.MLDSA87())
		return key, err
	default:
		return nil, errors.New("unsupported proof key")
	}
}

func serialNumber() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 120)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil || serial.Sign() == 0 {
		return big.NewInt(time.Now().UnixNano())
	}
	return serial
}

func writeReport(report peerReport) error {
	encoded, err := json.Marshal(report)
	if err != nil {
		return errors.New("could not encode Go peer report")
	}
	if _, err := fmt.Println(string(encoded)); err != nil {
		return errors.New("could not write Go peer report")
	}
	return nil
}
