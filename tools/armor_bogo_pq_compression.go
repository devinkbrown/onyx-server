// SPDX-License-Identifier: AGPL-3.0-or-later

// Run zlib Certificate compression against the pinned Go BoGo TLS runner.
package main

import (
	"bytes"
	"compress/zlib"
	"context"
	stdmldsa "crypto/mldsa"
	"crypto/rand"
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
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	runner "boringssl.googlesource.com/boringssl.git/ssl/test/runner"
	filippomldsa "filippo.io/mldsa"
)

const (
	zlibID           uint16 = 1
	handshakeTimeout        = 20 * time.Second
)

type variant struct {
	name         string
	params       stdmldsa.Parameters
	runnerParams *filippomldsa.Parameters
	signature    uint16
}

type cipherSuite struct {
	name string
	id   uint16
}

var variants = []variant{
	{"mldsa44", stdmldsa.MLDSA44(), filippomldsa.MLDSA44(), 0x0904},
	{"mldsa65", stdmldsa.MLDSA65(), filippomldsa.MLDSA65(), 0x0905},
	{"mldsa87", stdmldsa.MLDSA87(), filippomldsa.MLDSA87(), 0x0906},
}

var suites = []cipherSuite{
	{"TLS_AES_128_GCM_SHA256", runner.TLS_AES_128_GCM_SHA256},
	{"TLS_AES_256_GCM_SHA384", runner.TLS_AES_256_GCM_SHA384},
	{"TLS_CHACHA20_POLY1305_SHA256", runner.TLS_CHACHA20_POLY1305_SHA256},
}

type identity struct {
	variant variant
	chain   [][]byte
	key     *filippomldsa.PrivateKey
}

type measurement struct {
	rawBodyBytes    int
	zlibBytes       int
	serverWireBytes uint64
}

type writeCounter struct {
	net.Conn
	written atomic.Uint64
}

func (c *writeCounter) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(uint64(n))
	return n, err
}

type directPair struct {
	identity   identity
	suite      cipherSuite
	plain      measurement
	compressed measurement
}

type algorithm struct {
	Name string `json:"name"`
	ID   uint16 `json:"id"`
}

type certificateReport struct {
	PresentedCount     uint8     `json:"presented_count"`
	LeafNotAfterUnix   int64     `json:"leaf_not_after_unix"`
	OCSPStapled        bool      `json:"ocsp_stapled"`
	Backend            string    `json:"backend"`
	IssuerSignatureIDs []uint16  `json:"issuer_signature_ids"`
	PathEntryIndices   []*uint16 `json:"path_entry_indices"`
	TrustAnchorIndex   *uint     `json:"trust_anchor_index"`
}

type sessionReport struct {
	SchemaVersion         int                `json:"schema_version"`
	Protocol              string             `json:"protocol"`
	Cipher                algorithm          `json:"cipher"`
	Group                 algorithm          `json:"group"`
	PeerSignature         algorithm          `json:"peer_signature"`
	ProofSource           string             `json:"proof_source"`
	Certificate           *certificateReport `json:"certificate"`
	CertificateCompressed *bool              `json:"certificate_compressed"`
	ALPN                  string             `json:"alpn"`
	Resumed               *bool              `json:"resumed"`
	HelloRetryRequest     *bool              `json:"hello_retry_request"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL Armor BoGo PQ compression interop:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: armor_bogo_pq_compression <armor-cli>")
	}
	armor, err := filepath.Abs(args[0])
	if err != nil {
		return errors.New("cannot resolve Armor CLI path")
	}
	if info, err := os.Stat(armor); err != nil || info.IsDir() {
		return errors.New("Armor CLI is unavailable")
	}
	cache := os.Getenv("GOCACHE")
	if cache == "" {
		return errors.New("GOCACHE is required for the temporary test PKI")
	}
	work, err := os.MkdirTemp(cache, "armor-bogo-pq-compression-")
	if err != nil {
		return errors.New("cannot create temporary test PKI directory")
	}
	defer os.RemoveAll(work)
	if err := os.Chmod(work, 0o700); err != nil {
		return errors.New("cannot secure temporary test PKI directory")
	}

	rootPEM, identities, err := makePKI()
	if err != nil {
		return err
	}
	rootPath := filepath.Join(work, "root.pem")
	if err := os.WriteFile(rootPath, rootPEM, 0o600); err != nil {
		return errors.New("cannot write temporary root certificate")
	}

	count := 0
	directPairs := make([]directPair, 0, len(identities)*len(suites))
	for _, id := range identities {
		for _, suite := range suites {
			pair := directPair{identity: id, suite: suite}
			for _, shares := range []int{1, 0} {
				for _, offer := range []bool{false, true} {
					var measured measurement
					if err := runCase(armor, rootPath, id, suite, shares, offer, true, &measured); err != nil {
						return err
					}
					if shares == 1 {
						if offer {
							pair.compressed = measured
						} else {
							pair.plain = measured
						}
					}
					count++
				}
			}
			if err := checkDirectPair(pair); err != nil {
				return err
			}
			directPairs = append(directPairs, pair)
		}
	}
	var unconfigured measurement
	if err := runCase(armor, rootPath, identities[1], suites[0], 1, true, false, &unconfigured); err != nil {
		return err
	}
	baseline, ok := findDirectPair(directPairs, identities[1], suites[0])
	if !ok || unconfigured.serverWireBytes != baseline.plain.serverWireBytes {
		return errors.New("unconfigured direct server wire-byte count did not match the corresponding plain handshake")
	}
	if err := checkMatchingCompressionSizes(directPairs); err != nil {
		return err
	}

	fmt.Printf("PASS %d BoGo/Armor sessions: 3 ML-DSA schemes x 3 suites x direct/HRR x compression offer/no offer\n", count)
	fmt.Println("PASS offered-but-unconfigured compression falls back to the authenticated Certificate message")
	fmt.Println("PASS peer state, compact JSON, issuer IDs and compression callback counts")
	fmt.Println("PASS only the root PEM was written inside the temporary compiler-cache directory")
	for _, pair := range directPairs {
		compressedBodyBytes := pair.compressed.zlibBytes + 8
		bodySaving := pair.compressed.rawBodyBytes - compressedBodyBytes
		wireSaving := int64(pair.plain.serverWireBytes) - int64(pair.compressed.serverWireBytes)
		fmt.Printf("DIRECT %s %s U=%d Z=%d Z+8=%d body-saving=%d wire-plain=%d wire-compressed=%d wire-saving=%d\n",
			pair.identity.variant.name, pair.suite.name, pair.compressed.rawBodyBytes, pair.compressed.zlibBytes,
			compressedBodyBytes, bodySaving, pair.plain.serverWireBytes, pair.compressed.serverWireBytes, wireSaving)
	}
	return nil
}

func makePKI() ([]byte, []identity, error) {
	now := time.Now().UTC()
	rootKey, err := stdmldsa.GenerateKey(stdmldsa.MLDSA65())
	if err != nil {
		return nil, nil, errors.New("cannot generate ML-DSA-65 root key")
	}
	intermediateKey, err := stdmldsa.GenerateKey(stdmldsa.MLDSA44())
	if err != nil {
		return nil, nil, errors.New("cannot generate ML-DSA-44 intermediate key")
	}
	if bytes.Equal(rootKey.PublicKey().Bytes(), intermediateKey.PublicKey().Bytes()) {
		return nil, nil, errors.New("root and intermediate keys are not distinct")
	}

	rootTemplate := &x509.Certificate{
		SerialNumber:          serialNumber(),
		Subject:               pkix.Name{CommonName: "Armor BoGo PQ compression root"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.MLDSA65,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		return nil, nil, errors.New("cannot issue ML-DSA-65 root certificate")
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, nil, errors.New("cannot parse root certificate")
	}

	intermediateKeyUsage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	intermediateTemplate := &x509.Certificate{
		SerialNumber:          serialNumber(),
		Subject:               pkix.Name{CommonName: "Armor BoGo PQ compression ML-DSA-44 intermediate"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(12 * time.Hour),
		KeyUsage:              intermediateKeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SignatureAlgorithm:    x509.MLDSA65, // The issuer is the ML-DSA-65 root.
	}
	intermediateDER, err := x509.CreateCertificate(rand.Reader, intermediateTemplate, rootCert, intermediateKey.Public(), rootKey)
	if err != nil {
		return nil, nil, errors.New("cannot issue ML-DSA-44 intermediate certificate")
	}
	intermediateCert, err := x509.ParseCertificate(intermediateDER)
	if err != nil || intermediateCert.SignatureAlgorithm != x509.MLDSA65 {
		return nil, nil, errors.New("invalid root signature on intermediate certificate")
	}

	identities := make([]identity, 0, len(variants))
	for _, v := range variants {
		stdKey, err := stdmldsa.GenerateKey(v.params)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot generate %s leaf key", v.name)
		}
		runnerKey, err := filippomldsa.NewPrivateKey(v.runnerParams, stdKey.Bytes())
		if err != nil {
			return nil, nil, fmt.Errorf("cannot derive %s BoGo runner key", v.name)
		}
		if !bytes.Equal(stdKey.PublicKey().Bytes(), runnerKey.PublicKey().Bytes()) {
			return nil, nil, fmt.Errorf("%s runner key does not match certificate key", v.name)
		}
		leafTemplate := &x509.Certificate{
			SerialNumber:          serialNumber(),
			Subject:               pkix.Name{CommonName: "localhost"},
			DNSNames:              []string{"localhost"},
			NotBefore:             now.Add(-5 * time.Minute),
			NotAfter:              now.Add(6 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			SignatureAlgorithm:    x509.MLDSA44, // The issuer is the ML-DSA-44 intermediate.
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, intermediateCert, stdKey.Public(), intermediateKey)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot issue %s localhost serverAuth leaf", v.name)
		}
		leafCert, err := x509.ParseCertificate(leafDER)
		if err != nil || leafCert.SignatureAlgorithm != x509.MLDSA44 {
			return nil, nil, fmt.Errorf("%s leaf was not signed by the ML-DSA-44 intermediate", v.name)
		}
		identities = append(identities, identity{v, [][]byte{leafDER, intermediateDER}, runnerKey})
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), identities, nil
}

func runCase(armor, rootPath string, id identity, suite cipherSuite, shares int, offerCompression, configureCompression bool, measured *measurement) error {
	if measured == nil {
		return errors.New("measurement destination is required")
	}
	*measured = measurement{}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("cannot listen for %s %s", id.variant.name, suite.name)
	}
	defer listener.Close()
	if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return errors.New("cannot set loopback accept deadline")
	}

	var compressionCalls atomic.Uint32
	compress := func(input []byte) []byte {
		compressionCalls.Add(1)
		var output bytes.Buffer
		writer := zlib.NewWriter(&output)
		if _, err := writer.Write(input); err != nil {
			return nil
		}
		if err := writer.Close(); err != nil {
			return nil
		}
		measured.rawBodyBytes = len(input)
		measured.zlibBytes = output.Len()
		return output.Bytes()
	}
	credential := &runner.Credential{Certificate: id.chain, PrivateKey: id.key}
	switch id.variant.signature {
	case 0x0904:
		credential = credential.WithSignatureAlgorithms(0x0904)
	case 0x0905:
		credential = credential.WithSignatureAlgorithms(0x0905)
	case 0x0906:
		credential = credential.WithSignatureAlgorithms(0x0906)
	default:
		return errors.New("unsupported BoGo ML-DSA credential scheme")
	}
	config := runner.Config{
		Credential:             credential,
		MinVersion:             runner.VersionTLS13,
		MaxVersion:             runner.VersionTLS13,
		CipherSuites:           []uint16{suite.id},
		CurvePreferences:       []runner.CurveID{runner.CurveX25519MLKEM768},
		NextProtos:             []string{"irc"},
		SessionTicketsDisabled: true,
	}
	if configureCompression {
		config.CertCompressionAlgs = map[uint16]runner.CertCompressionAlg{
			zlibID: {Compress: compress},
		}
	}

	clientArgs := []string{
		"s_client", "-connect", listener.Addr().String(), "-servername", "localhost", "-CAfile", rootPath,
		"-groups", "X25519MLKEM768", "-initial-shares", strconv.Itoa(shares), "-alpn", "irc",
		"-require-mldsa", "-require-mldsa-issuers", "-middlebox-compat", "-json",
	}
	if offerCompression {
		clientArgs = append(clientArgs, "-cert-compression")
	}

	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, armor, clientArgs...)
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		return errors.New("cannot start Armor client")
	}
	childStarted := true
	defer func() {
		if childStarted {
			cancel()
			_ = command.Wait()
		}
	}()

	connection, err := listener.Accept()
	if err != nil {
		return fmt.Errorf("Armor did not connect for %s %s shares=%d", id.variant.name, suite.name, shares)
	}
	if err := connection.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		_ = connection.Close()
		return errors.New("cannot set loopback TLS connection deadline")
	}
	counter := &writeCounter{Conn: connection}
	tlsConnection := runner.Server(counter, &config)
	handshakeErr := tlsConnection.Handshake()
	measured.serverWireBytes = counter.written.Load()
	if handshakeErr != nil {
		_ = tlsConnection.Close()
		return fmt.Errorf("BoGo handshake failed for %s %s shares=%d: %w", id.variant.name, suite.name, shares, handshakeErr)
	}
	state := tlsConnection.ConnectionState()
	if err := checkConnectionState(state, suite); err != nil {
		_ = tlsConnection.Close()
		return fmt.Errorf("BoGo state failed for %s %s shares=%d: %w", id.variant.name, suite.name, shares, err)
	}
	_ = tlsConnection.Close()
	waitErr := command.Wait()
	childStarted = false
	if waitErr != nil {
		return fmt.Errorf("Armor client failed for %s %s shares=%d", id.variant.name, suite.name, shares)
	}

	expectedCompressed := offerCompression && configureCompression
	if err := checkReport(output.Bytes(), id.variant, suite, shares == 0, expectedCompressed); err != nil {
		return fmt.Errorf("Armor JSON failed for %s %s shares=%d: %w", id.variant.name, suite.name, shares, err)
	}
	expectedCalls := uint32(0)
	if expectedCompressed {
		expectedCalls = 1
	}
	if got := compressionCalls.Load(); got != expectedCalls {
		return fmt.Errorf("compression callback count for %s %s was %d, want %d", id.variant.name, suite.name, got, expectedCalls)
	}
	if expectedCompressed {
		if measured.rawBodyBytes <= 0 || measured.zlibBytes <= 0 {
			return fmt.Errorf("missing Certificate compression lengths for %s %s shares=%d", id.variant.name, suite.name, shares)
		}
	} else if measured.rawBodyBytes != 0 || measured.zlibBytes != 0 {
		return fmt.Errorf("unexpected Certificate compression lengths for %s %s shares=%d", id.variant.name, suite.name, shares)
	}
	if measured.serverWireBytes == 0 {
		return fmt.Errorf("server wrote no TLS bytes for %s %s shares=%d", id.variant.name, suite.name, shares)
	}
	return nil
}

func checkDirectPair(pair directPair) error {
	compressedBodyBytes := pair.compressed.zlibBytes + 8
	if pair.compressed.rawBodyBytes+4 > 16*1024 || compressedBodyBytes+4 > 16*1024 {
		return fmt.Errorf("direct Certificate handshake message for %s %s exceeds the 16 KiB measurement limit", pair.identity.variant.name, pair.suite.name)
	}
	bodySaving := pair.compressed.rawBodyBytes - compressedBodyBytes
	wireSaving := int64(pair.plain.serverWireBytes) - int64(pair.compressed.serverWireBytes)
	if wireSaving != int64(bodySaving) {
		return fmt.Errorf("direct wire saving for %s %s was %d bytes, want signed body saving %d", pair.identity.variant.name, pair.suite.name, wireSaving, bodySaving)
	}
	return nil
}

func checkMatchingCompressionSizes(pairs []directPair) error {
	for i := 0; i < len(pairs); i += len(suites) {
		first := pairs[i].compressed
		for j := 1; j < len(suites); j++ {
			current := pairs[i+j].compressed
			if current.rawBodyBytes != first.rawBodyBytes || current.zlibBytes != first.zlibBytes {
				return fmt.Errorf("Certificate compression lengths differ across suites for the same %s chain", pairs[i].identity.variant.name)
			}
		}
	}
	return nil
}

func findDirectPair(pairs []directPair, id identity, suite cipherSuite) (directPair, bool) {
	for _, pair := range pairs {
		if pair.identity.variant.name == id.variant.name && pair.suite.id == suite.id {
			return pair, true
		}
	}
	return directPair{}, false
}

func checkConnectionState(state runner.ConnectionState, suite cipherSuite) error {
	if !state.HandshakeComplete || state.Version != runner.VersionTLS13 {
		return errors.New("incomplete or non-TLS-1.3 handshake")
	}
	if state.CipherSuite != suite.id || state.CurveID != runner.CurveX25519MLKEM768 {
		return errors.New("wrong negotiated cipher suite or hybrid group")
	}
	if state.ServerName != "localhost" || state.NegotiatedProtocol != "irc" || !state.NegotiatedProtocolFromALPN {
		return errors.New("wrong SNI or ALPN state")
	}
	if state.DidResume || len(state.PeerCertificates) != 0 {
		return errors.New("unexpected resumption or client certificate")
	}
	return nil
}

func checkReport(output []byte, wantVariant variant, wantSuite cipherSuite, wantHRR, wantCompressed bool) error {
	if len(output) == 0 || output[len(output)-1] != '\n' || bytes.Count(output, []byte{'\n'}) != 1 {
		return errors.New("expected exactly one JSON line")
	}
	line := output[:len(output)-1]
	var compact bytes.Buffer
	if err := json.Compact(&compact, line); err != nil || !bytes.Equal(compact.Bytes(), line) {
		return errors.New("expected compact JSON")
	}
	var report sessionReport
	if err := json.Unmarshal(line, &report); err != nil {
		return errors.New("invalid session JSON")
	}
	if report.SchemaVersion != 1 || report.Protocol != "TLSv1.3" || report.ProofSource != "x509" {
		return errors.New("wrong protocol or proof source")
	}
	if report.Cipher != (algorithm{wantSuite.name, wantSuite.id}) ||
		report.Group != (algorithm{"X25519MLKEM768", 0x11ec}) ||
		report.PeerSignature != (algorithm{wantVariant.name, wantVariant.signature}) {
		return errors.New("wrong JSON cipher, group or signature")
	}
	cert := report.Certificate
	if cert == nil || cert.PresentedCount != 2 || cert.LeafNotAfterUnix <= 0 || cert.OCSPStapled ||
		cert.Backend != "native" || !equalIDs(cert.IssuerSignatureIDs, []uint16{0x0904, 0x0905}) {
		return errors.New("wrong certificate or issuer-signature report")
	}
	// Both the leaf position and anchor slot are zero. Distinguish them
	// from null or absent JSON fields.
	if cert.TrustAnchorIndex == nil || *cert.TrustAnchorIndex != 0 || len(cert.PathEntryIndices) != 2 {
		return errors.New("wrong or missing trust anchor or path length")
	}
	for i, entry := range cert.PathEntryIndices {
		if entry == nil || int(*entry) != i {
			return errors.New("wrong or missing certificate position")
		}
	}
	if report.ALPN != "irc" || report.Resumed == nil || *report.Resumed ||
		report.HelloRetryRequest == nil || *report.HelloRetryRequest != wantHRR ||
		report.CertificateCompressed == nil || *report.CertificateCompressed != wantCompressed {
		return errors.New("wrong or missing ALPN, resumption, HRR or compression report")
	}
	return nil
}

func equalIDs(got, want []uint16) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func serialNumber() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 120)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil || serial.Sign() == 0 {
		return big.NewInt(time.Now().UnixNano())
	}
	return serial
}
