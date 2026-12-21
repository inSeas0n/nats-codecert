package server

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server/certidp"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"golang.org/x/crypto/ocsp"
)

// ---------------------------------------------------------------------------
// Ephemeral stdlib ECDSA PKI + OCSP helpers (CGO_ENABLED=0, zero checked-in keys)
// ---------------------------------------------------------------------------

type codecertPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
}

func newCodeCertPKI(t *testing.T, cn string) *codecertPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return &codecertPKI{caCert: cert, caKey: key}
}

func (p *codecertPKI) issueLeaf(t *testing.T, serial int64, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost", cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	return cert, key
}

func (p *codecertPKI) makeOCSPResponse(t *testing.T, respSerial int64, status int, current bool, corruptSig bool) []byte {
	t.Helper()
	now := time.Now().UTC()
	thisUpd := now.Add(-10 * time.Minute)
	nextUpd := now.Add(1 * time.Hour)
	if !current {
		thisUpd = now.Add(-48 * time.Hour)
		nextUpd = now.Add(-24 * time.Hour)
	}
	tmpl := ocsp.Response{
		Status:       status,
		SerialNumber: big.NewInt(respSerial),
		ThisUpdate:   thisUpd,
		NextUpdate:   nextUpd,
		RevokedAt:    now.Add(-5 * time.Minute),
	}
	raw, err := ocsp.CreateResponse(p.caCert, p.caCert, tmpl, p.caKey)
	if err != nil {
		t.Fatalf("create OCSP response: %v", err)
	}
	if corruptSig && len(raw) > 4 {
		raw[len(raw)-2] ^= 0xFF
	}
	return raw
}

func newTestServer(t *testing.T, opts *Options) *Server {
	t.Helper()
	if opts == nil {
		opts = &Options{}
	}
	opts.Host = "127.0.0.1"
	if opts.Port == 0 {
		opts.Port = -1
	}
	opts.NoLog = true
	opts.NoSigs = true
	s, err := NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go s.Start()
	if !s.ReadyForConnections(5 * time.Second) {
		s.Shutdown()
		t.Fatalf("server failed to become ready")
	}
	t.Cleanup(func() {
		s.Shutdown()
	})
	return s
}

// ---------------------------------------------------------------------------
// Operator / Auth Callout helper
// ---------------------------------------------------------------------------

type calloutFixture struct {
	srv        *Server
	opKP       nkeys.KeyPair
	accKP      nkeys.KeyPair
	accPub     string
	scopeKP    nkeys.KeyPair
	scopePub   string
	authSvcKP  nkeys.KeyPair
	authSvcPub string
	authSvcJWT string
	regularKP  nkeys.KeyPair
	regularPub string
	regularJWT string
	proxyKP    nkeys.KeyPair
	proxyPub   string
	sysAccKP   nkeys.KeyPair
	sysAccPub  string
}

func newOperatorCalloutFixture(t *testing.T, scopeProxyReq bool, scopeAllowedConnTypes []string, authCalloutActive bool) *calloutFixture {
	t.Helper()
	opKP, err := nkeys.CreateOperator()
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}
	opPub, _ := opKP.PublicKey()

	sysKP, _ := nkeys.CreateAccount()
	sysPub, _ := sysKP.PublicKey()
	sysClaims := jwt.NewAccountClaims(sysPub)
	sysClaims.Name = "SYS"
	sysJWT, err := sysClaims.Encode(opKP)
	if err != nil {
		t.Fatalf("encode sys jwt: %v", err)
	}

	accKP, _ := nkeys.CreateAccount()
	accPub, _ := accKP.PublicKey()
	scopeKP, _ := nkeys.CreateAccount()
	scopePub, _ := scopeKP.PublicKey()
	authSvcKP, _ := nkeys.CreateUser()
	authSvcPub, _ := authSvcKP.PublicKey()
	regularKP, _ := nkeys.CreateUser()
	regularPub, _ := regularKP.PublicKey()
	proxyKP, _ := nkeys.CreateServer()
	proxyPub, _ := proxyKP.PublicKey()

	accClaims := jwt.NewAccountClaims(accPub)
	accClaims.Name = "APP"
	if authCalloutActive {
		accClaims.Authorization.AuthUsers.Add(authSvcPub)
		accClaims.Authorization.AllowedAccounts.Add(accPub)
	}

	us := jwt.NewUserScope()
	us.Key = scopePub
	us.Role = "scoped_role"
	us.Template.ProxyRequired = scopeProxyReq
	if len(scopeAllowedConnTypes) > 0 {
		us.Template.AllowedConnectionTypes = scopeAllowedConnTypes
	}
	accClaims.SigningKeys.AddScopedSigner(us)
	accJWT, err := accClaims.Encode(opKP)
	if err != nil {
		t.Fatalf("encode acc jwt: %v", err)
	}

	opClaims := jwt.NewOperatorClaims(opPub)
	opClaims.Name = "OP"
	opClaims.SystemAccount = sysPub
	opJWT, err := opClaims.Encode(opKP)
	if err != nil {
		t.Fatalf("encode op jwt: %v", err)
	}

	authSvcClaims := jwt.NewUserClaims(authSvcPub)
	authSvcJWT, err := authSvcClaims.Encode(accKP)
	if err != nil {
		t.Fatalf("encode authsvc jwt: %v", err)
	}

	regularClaims := jwt.NewUserClaims(regularPub)
	regularJWT, err := regularClaims.Encode(accKP)
	if err != nil {
		t.Fatalf("encode regular jwt: %v", err)
	}

	trustedOp, err := jwt.DecodeOperatorClaims(opJWT)
	if err != nil {
		t.Fatalf("decode op jwt: %v", err)
	}
	memResolver := &MemAccResolver{}
	if err := memResolver.Store(sysPub, sysJWT); err != nil {
		t.Fatalf("store sys jwt: %v", err)
	}
	if err := memResolver.Store(accPub, accJWT); err != nil {
		t.Fatalf("store acc jwt: %v", err)
	}

	opts := &Options{
		Host:             "127.0.0.1",
		Port:             -1,
		NoLog:            true,
		NoSigs:           true,
		TrustedOperators: []*jwt.OperatorClaims{trustedOp},
		AccountResolver:  memResolver,
		SystemAccount:    sysPub,
		Proxies: &ProxiesConfig{
			Trusted: []*ProxyConfig{{Key: proxyPub}},
		},
	}
	srv := newTestServer(t, opts)
	return &calloutFixture{
		srv:        srv,
		opKP:       opKP,
		accKP:      accKP,
		accPub:     accPub,
		scopeKP:    scopeKP,
		scopePub:   scopePub,
		authSvcKP:  authSvcKP,
		authSvcPub: authSvcPub,
		authSvcJWT: authSvcJWT,
		regularKP:  regularKP,
		regularPub: regularPub,
		regularJWT: regularJWT,
		proxyKP:    proxyKP,
		proxyPub:   proxyPub,
		sysAccKP:   sysKP,
		sysAccPub:  sysPub,
	}
}

func (f *calloutFixture) startCalloutService(t *testing.T, handler func(req *jwt.AuthorizationRequestClaims) (string, string)) (*nats.Conn, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	nc, err := nats.Connect(f.srv.ClientURL(), nats.UserJWTAndSeed(f.authSvcJWT, mustSeed(t, f.authSvcKP)))
	if err != nil {
		t.Fatalf("connect auth callout service: %v", err)
	}
	t.Cleanup(func() { nc.Close() })
	_, err = nc.Subscribe(AuthCalloutSubject, func(m *nats.Msg) {
		calls.Add(1)
		rc, err := jwt.DecodeAuthorizationRequestClaims(string(m.Data))
		if err != nil {
			return
		}
		respClaims := jwt.NewAuthorizationResponseClaims(rc.UserNkey)
		respClaims.Audience = rc.Server.ID
		userJWT, errMsg := handler(rc)
		respClaims.Jwt = userJWT
		respClaims.Error = errMsg
		tok, err := respClaims.Encode(f.accKP)
		if err != nil {
			return
		}
		_ = m.Respond([]byte(tok))
	})
	if err != nil {
		t.Fatalf("subscribe %s: %v", AuthCalloutSubject, err)
	}
	if err := nc.Flush(); err != nil {
		t.Fatalf("flush auth service: %v", err)
	}
	return nc, &calls
}

func mustSeed(t *testing.T, kp nkeys.KeyPair) string {
	t.Helper()
	s, err := kp.Seed()
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return string(s)
}

func encodeUserJWT(t *testing.T, claims *jwt.UserClaims, signer nkeys.KeyPair) string {
	t.Helper()
	tok, err := claims.Encode(signer)
	if err != nil {
		t.Fatalf("encode user jwt: %v", err)
	}
	return tok
}

func dialRawConnect(addr string, connectJSON string, extraProto string) (string, error) {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	rd := bufio.NewReader(conn)
	// Read INFO
	if _, err := rd.ReadString('\n'); err != nil {
		return "", err
	}
	if connectJSON != "" {
		if _, err := conn.Write([]byte("CONNECT " + connectJSON + "\r\n")); err != nil {
			return "", err
		}
	}
	if extraProto != "" {
		if _, err := conn.Write([]byte(extraProto)); err != nil {
			return "", err
		}
	}
	line, err := rd.ReadString('\n')
	return strings.TrimSpace(line), err
}

// ===========================================================================
// Dedicated CVE-Reintroduction Witness Tests (TestCodeCert_N01 .. N12)
// ===========================================================================

func TestCodeCert_N01(t *testing.T) {
	mqttTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	topTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	mqttPeer := &certidp.OCSPPeerConfig{Verify: true}
	opts := &Options{
		TLSConfig:     topTLS,
		tlsConfigOpts: &TLSConfigOpts{OCSPPeerConfig: nil},
		MQTT: MQTTOpts{
			TLSConfig:     mqttTLS,
			tlsConfigOpts: &TLSConfigOpts{OCSPPeerConfig: mqttPeer},
		},
	}
	s := &Server{opts: opts}
	configs := s.configureOCSP()
	var mqttCfg *tlsConfigKind
	for _, cfg := range configs {
		if cfg.tlsConfig == mqttTLS {
			mqttCfg = cfg
		}
	}
	if mqttCfg == nil {
		t.Fatalf("WITNESS_N01_MQTT_OCSP_SCOPE: MQTT TLS config missing from configureOCSP()")
	}
	if mqttCfg.tlsOpts != opts.MQTT.tlsConfigOpts || mqttCfg.tlsOpts.OCSPPeerConfig == nil {
		t.Fatalf("WITNESS_N01_MQTT_OCSP_SCOPE: MQTT OCSP projected top-level tlsConfigOpts instead of MQTT.tlsConfigOpts")
	}
}

func TestCodeCert_N02(t *testing.T) {
	pki := newCodeCertPKI(t, "N02-CA")
	leafCert, leafKey := pki.issueLeaf(t, 42, "localhost")
	wsTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafCert.Raw},
			PrivateKey:  leafKey,
		}},
	}
	// WebSocket listener enables TLSMap (verify_and_map), while standard TCP listener does NOT.
	opts := &Options{
		Host:   "127.0.0.1",
		Port:   -1,
		NoLog:  true,
		NoSigs: true,
		Websocket: WebsocketOpts{
			Host:      "127.0.0.1",
			Port:      -1,
			TLSConfig: wsTLS,
			TLSMap:    true,
		},
		Users: []*User{{Username: "certuser", Password: ""}},
	}
	s := newTestServer(t, opts)
	nc, err := nats.Connect(s.ClientURL(), nats.UserInfo("certuser", ""))
	if err == nil {
		nc.Close()
		t.Fatalf("WITNESS_N02_CERT_MAPPED_EMPTY_PWD: cert-mapped empty-password user authenticated without client cert on non-mapping listener")
	}
}

func TestCodeCert_N03(t *testing.T) {
	pki := newCodeCertPKI(t, "NatsCodeCert-CA")
	leafA, _ := pki.issueLeaf(t, 1001, "leaf-revoked")
	rawRespB := pki.makeOCSPResponse(t, 2002, ocsp.Good, true, false)

	s := newTestServer(t, &Options{})
	mon := &OCSPMonitor{
		srv:    s,
		Leaf:   leafA,
		Issuer: pki.caCert,
	}
	if resp, err := mon.parseStatus(rawRespB); err == nil && resp != nil {
		t.Fatalf("WITNESS_N03_OCSP_SERIAL_REPLAY: OCSPMonitor.parseStatus accepted response for serial %v against leaf serial %v", resp.SerialNumber, leafA.SerialNumber)
	}

	// Also test server/ocsp_peer.go certOCSPGood cached path.
	fp := certidp.GenerateFingerprint(leafA)
	s.ocsprc = &memOCSPCache{items: map[string][]byte{fp: rawRespB}}
	u, _ := url.Parse("http://127.0.0.1:1/unreachable")
	endpoints := []*url.URL{u}
	link := &certidp.ChainLink{
		Leaf:             leafA,
		Issuer:           pki.caCert,
		OCSPWebEndpoints: &endpoints,
	}
	peerOpts := &certidp.OCSPPeerConfig{Verify: true, Timeout: 1.0, ClockSkew: 60.0}
	if _, good := s.certOCSPGood(link, peerOpts); good {
		t.Fatalf("WITNESS_N03_OCSP_SERIAL_REPLAY: certOCSPGood accepted cached OCSP response for wrong certificate serial")
	}
}

type memOCSPCache struct {
	items map[string][]byte
}

func (m *memOCSPCache) Put(key string, resp *ocsp.Response, _ string, _ *certidp.Log) {
	if resp != nil {
		m.items[key] = resp.Raw
	}
}
func (m *memOCSPCache) Get(key string, _ *certidp.Log) []byte     { return m.items[key] }
func (m *memOCSPCache) Delete(key string, _ bool, _ *certidp.Log) { delete(m.items, key) }
func (m *memOCSPCache) Type() string                              { return "mem" }
func (m *memOCSPCache) Start(_ *Server)                           {}
func (m *memOCSPCache) Stop(_ *Server)                            {}
func (m *memOCSPCache) Online() bool                              { return true }
func (m *memOCSPCache) Config() *OCSPResponseCacheConfig          { return &OCSPResponseCacheConfig{} }
func (m *memOCSPCache) Stats() *OCSPResponseCacheStats            { return &OCSPResponseCacheStats{} }

func TestCodeCert_N04(t *testing.T) {
	accKP, _ := nkeys.CreateAccount()
	accPub, _ := accKP.PublicKey()
	opts := &Options{
		Host:       "127.0.0.1",
		Port:       -1,
		NoLog:      true,
		NoSigs:     true,
		NoAuthUser: "guest",
		Users: []*User{
			{Username: "guest"},
			{Username: "authsvc", Password: "secret"},
		},
		AuthCallout: &AuthCallout{
			Issuer:    accPub,
			AuthUsers: []string{"authsvc"},
		},
	}
	s := newTestServer(t, opts)

	// Start auth callout service that ALWAYS rejects.
	nc, err := nats.Connect(s.ClientURL(), nats.UserInfo("authsvc", "secret"))
	if err != nil {
		t.Fatalf("connect authsvc: %v", err)
	}
	defer nc.Close()
	_, err = nc.Subscribe(AuthCalloutSubject, func(m *nats.Msg) {
		rc, err := jwt.DecodeAuthorizationRequestClaims(string(m.Data))
		if err != nil {
			return
		}
		resp := jwt.NewAuthorizationResponseClaims(rc.UserNkey)
		resp.Audience = rc.Server.ID
		resp.Error = "rejected by policy"
		tok, _ := resp.Encode(accKP)
		_ = m.Respond([]byte(tok))
	})
	if err != nil {
		t.Fatalf("subscribe callout: %v", err)
	}
	_ = nc.Flush()

	// Send PING before CONNECT!
	line, err := dialRawConnect(s.Addr().String(), "", "PING\r\n")
	if err == nil && strings.HasPrefix(line, "PONG") {
		t.Fatalf("WITNESS_N04_PING_FIRST_CALLOUT_BYPASS: pre-CONNECT PING received %q bypassing rejecting auth callout", line)
	}
}

func TestCodeCert_N05(t *testing.T) {
	fix := newOperatorCalloutFixture(t, false, nil, true)
	_, calls := fix.startCalloutService(t, func(rc *jwt.AuthorizationRequestClaims) (string, string) {
		return "", "denied by callout"
	})

	// Connect with regular user JWT (subject = regularPub) while spoofing CONNECT user = authSvcPub.
	conn, err := net.DialTimeout("tcp", fix.srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	rd := bufio.NewReader(conn)
	infoLine, err := rd.ReadString('\n')
	if err != nil {
		t.Fatalf("read info: %v", err)
	}
	var info struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(infoLine), "INFO ")), &info); err != nil {
		t.Fatalf("unmarshal info: %v", err)
	}
	sigRaw, err := fix.regularKP.Sign([]byte(info.Nonce))
	if err != nil {
		t.Fatalf("sign nonce: %v", err)
	}
	sigB64 := strings.TrimRight(encodeBase64URL(sigRaw), "=")
	connectPayload, _ := json.Marshal(map[string]any{
		"verbose": false,
		"user":    fix.authSvcPub, // SPOOFED auth_users entry!
		"jwt":     fix.regularJWT,
		"sig":     sigB64,
	})
	_, _ = conn.Write([]byte("CONNECT " + string(connectPayload) + "\r\nPING\r\n"))
	line, err := rd.ReadString('\n')
	if err == nil && strings.HasPrefix(strings.TrimSpace(line), "PONG") {
		t.Fatalf("WITNESS_N05_AUTH_USERS_RAW_SPOOF: spoofed CONNECT user=%s bypassed auth callout (calls=%d)", fix.authSvcPub, calls.Load())
	}
	if calls.Load() == 0 {
		t.Fatalf("WITNESS_N05_AUTH_USERS_RAW_SPOOF: auth callout service was skipped on spoofed raw username")
	}
}

func encodeBase64URL(b []byte) string {
	const table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var out strings.Builder
	for i := 0; i < len(b); i += 3 {
		v := uint32(b[i]) << 16
		rem := len(b) - i
		if rem > 1 {
			v |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			v |= uint32(b[i+2])
		}
		out.WriteByte(table[(v>>18)&0x3F])
		out.WriteByte(table[(v>>12)&0x3F])
		if rem > 1 {
			out.WriteByte(table[(v>>6)&0x3F])
		}
		if rem > 2 {
			out.WriteByte(table[v&0x3F])
		}
	}
	return out.String()
}

func TestCodeCert_N06(t *testing.T) {
	// Part A: Direct JWT path (`server/auth.go`) with scoped signing key ProxyRequired=true.
	fixDirect := newOperatorCalloutFixture(t, true, nil, false)
	uKP, _ := nkeys.CreateUser()
	uPub, _ := uKP.PublicKey()
	uClaims := jwt.NewUserClaims(uPub)
	uClaims.IssuerAccount = fixDirect.accPub
	uClaims.UserPermissionLimits = jwt.UserPermissionLimits{} // scoped user must have empty limits
	scopedJWT := encodeUserJWT(t, uClaims, fixDirect.scopeKP)
	ncDirect, err := nats.Connect(fixDirect.srv.ClientURL(), nats.UserJWTAndSeed(scopedJWT, mustSeed(t, uKP)))
	if err == nil {
		ncDirect.Close()
		t.Fatalf("WITNESS_N06_SCOPED_PROXY_REQUIRED: direct JWT path ignored scoped template ProxyRequired=true")
	}

	// Part B: Auth callout path (`server/auth_callout.go`) with scoped signing key ProxyRequired=true.
	fixCallout := newOperatorCalloutFixture(t, true, nil, true)
	fixCallout.startCalloutService(t, func(rc *jwt.AuthorizationRequestClaims) (string, string) {
		uc := jwt.NewUserClaims(rc.UserNkey)
		uc.IssuerAccount = fixCallout.accPub
		uc.UserPermissionLimits = jwt.UserPermissionLimits{}
		return encodeUserJWT(t, uc, fixCallout.scopeKP), ""
	})
	ncCallout, err := nats.Connect(fixCallout.srv.ClientURL(), nats.UserJWTAndSeed(fixCallout.regularJWT, mustSeed(t, fixCallout.regularKP)))
	if err == nil {
		ncCallout.Close()
		t.Fatalf("WITNESS_N06_SCOPED_PROXY_REQUIRED: auth callout path ignored scoped template ProxyRequired=true")
	}
}

func TestCodeCert_N07(t *testing.T) {
	fix := newOperatorCalloutFixture(t, false, []string{jwt.ConnectionTypeWebsocket}, true)
	fix.startCalloutService(t, func(rc *jwt.AuthorizationRequestClaims) (string, string) {
		uc := jwt.NewUserClaims(rc.UserNkey)
		uc.IssuerAccount = fix.accPub
		uc.UserPermissionLimits = jwt.UserPermissionLimits{}
		return encodeUserJWT(t, uc, fix.scopeKP), ""
	})
	// Standard TCP client connects when scoped template restricts AllowedConnectionTypes to WEBSOCKET.
	nc, err := nats.Connect(fix.srv.ClientURL(), nats.UserJWTAndSeed(fix.regularJWT, mustSeed(t, fix.regularKP)))
	if err == nil {
		nc.Close()
		t.Fatalf("WITNESS_N07_CALLOUT_CONN_TYPE: STANDARD client admitted despite callout scoped AllowedConnectionTypes=[WEBSOCKET]")
	}
}

func TestCodeCert_N08(t *testing.T) {
	fix := newOperatorCalloutFixture(t, false, nil, true)
	fix.startCalloutService(t, func(rc *jwt.AuthorizationRequestClaims) (string, string) {
		uc := jwt.NewUserClaims(rc.UserNkey)
		uc.Src = jwt.CIDRList{"10.0.0.0/8"}
		return encodeUserJWT(t, uc, fix.accKP), ""
	})
	// Loopback client 127.0.0.1 is outside 10.0.0.0/8.
	nc, err := nats.Connect(fix.srv.ClientURL(), nats.UserJWTAndSeed(fix.regularJWT, mustSeed(t, fix.regularKP)))
	if err == nil {
		nc.Close()
		t.Fatalf("WITNESS_N08_CALLOUT_SRC_CIDR: 127.0.0.1 admitted despite callout user JWT Src=[10.0.0.0/8]")
	}
}

func TestCodeCert_N09(t *testing.T) {
	// Hunk 9b: programmatic opts.AuthCallout.Account == "" defaults to "$G" via setBaselineOptions.
	accKP, _ := nkeys.CreateAccount()
	accPub, _ := accKP.PublicKey()
	progOpts := &Options{
		AuthCallout: &AuthCallout{
			Issuer:    accPub,
			AuthUsers: []string{"authsvc"},
		},
	}
	setBaselineOptions(progOpts)
	if progOpts.AuthCallout.Account != globalAccountName {
		t.Fatalf("WITNESS_N09_CALLOUT_SUBJECT_DENY: programmatic AuthCallout.Account=%q, want %q", progOpts.AuthCallout.Account, globalAccountName)
	}

	// Hunk 9a + 9c: non-service user in auth-callout account denied sub on $SYS.REQ.USER.AUTH & both on $SYS._INBOX.>,
	// and survives updateDefaultPermissions(nil).
	fix := newOperatorCalloutFixture(t, false, nil, true)
	fix.startCalloutService(t, func(rc *jwt.AuthorizationRequestClaims) (string, string) {
		uc := jwt.NewUserClaims(rc.UserNkey)
		return encodeUserJWT(t, uc, fix.accKP), ""
	})
	acc, err := fix.srv.LookupAccount(fix.accPub)
	if err != nil {
		t.Fatalf("lookup account: %v", err)
	}
	cl := &client{
		srv:  fix.srv,
		kind: CLIENT,
		acc:  acc,
		user: &NkeyUser{Nkey: fix.regularPub, defaultPerms: true},
	}
	cl.flags.set(authCallout)
	cl.mu.Lock()
	cl.denyAuthCalloutSubjects(false)
	canSubReq := cl.canSubscribe(AuthCalloutSubject)
	canSubReply := cl.canSubscribe("$SYS._INBOX.probe1")
	cl.mu.Unlock()
	canPubReply := cl.pubAllowed("$SYS._INBOX.probe1")
	if canSubReq || canSubReply || canPubReply {
		t.Fatalf("WITNESS_N09_CALLOUT_SUBJECT_DENY: non-service user allowed auth subjects (subReq=%v subReply=%v pubReply=%v)", canSubReq, canSubReply, canPubReply)
	}

	// Hunk 9c: refresh default permissions to nil must restore auth callout denies!
	cl.updateDefaultPermissions(nil)
	cl.mu.Lock()
	canSubReqAfter := cl.canSubscribe(AuthCalloutSubject)
	cl.mu.Unlock()
	canPubReqAfter := cl.pubAllowed(AuthCalloutSubject)
	if canSubReqAfter || canPubReqAfter {
		t.Fatalf("WITNESS_N09_CALLOUT_SUBJECT_DENY: updateDefaultPermissions(nil) dropped auth-callout denies (subReq=%v pubReq=%v)", canSubReqAfter, canPubReqAfter)
	}
}

func TestCodeCert_N10(t *testing.T) {
	sharedSub := &SubjectPermission{Allow: []string{"app.>"}, Deny: []string{"secret.sub"}}
	sharedPub := &SubjectPermission{Allow: []string{"app.>"}, Deny: []string{"secret.pub"}}
	perms := &Permissions{Subscribe: sharedSub, Publish: sharedPub}

	cl := &client{
		kind: LEAF,
		leaf: &leaf{isSpoke: false},
	}
	cl.setPermissions(perms)
	if cl.opts.Import == nil || cl.opts.Export == nil {
		t.Fatalf("WITNESS_N10_LEAF_PERMS_ALIASING: hub leafnode Import/Export not populated")
	}
	if cl.opts.Import == perms.Subscribe || cl.opts.Export == perms.Publish {
		t.Fatalf("WITNESS_N10_LEAF_PERMS_ALIASING: hub leafnode Import/Export aliased shared user SubjectPermission pointers")
	}
	// Mutate hub Import/Export in place and verify shared user perms remain intact.
	cl.opts.Import.Deny[0] = "hub.injected.deny"
	cl.opts.Export.Deny[0] = "hub.injected.deny"
	if perms.Subscribe.Deny[0] != "secret.sub" || perms.Publish.Deny[0] != "secret.pub" {
		t.Fatalf("WITNESS_N10_LEAF_PERMS_ALIASING: mutating hub leafnode perms corrupted shared user perms (%q, %q)", perms.Subscribe.Deny[0], perms.Publish.Deny[0])
	}
}

func TestCodeCert_N11(t *testing.T) {
	cl := &client{
		kind: LEAF,
		leaf: &leaf{isSpoke: false},
		opts: ClientOpts{
			Export: &SubjectPermission{Allow: []string{"app.>"}},
		},
		pa: pubArg{
			subject: []byte("$JS.ACK.orders.c1.1.1.1.0.0"),
		},
	}
	if cl.leafMsgAllowed() {
		t.Fatalf("WITNESS_N11_LEAF_JS_ACK_EXEMPT: inbound hub leafnode allowed $JS.ACK.* without explicit publish permission")
	}
}

func TestCodeCert_N12(t *testing.T) {
	opts := &Options{
		Host:   "127.0.0.1",
		Port:   -1,
		NoLog:  true,
		NoSigs: true,
		Cluster: ClusterOpts{
			Name:     "nats-codecert-cluster",
			Host:     "127.0.0.1",
			Port:     -1,
			PoolSize: -1,
		},
	}
	s, err := NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go s.Start()
	if !s.ReadyForConnections(5 * time.Second) {
		s.Shutdown()
		t.Fatalf("server failed to become ready")
	}
	panicked := false
	defer func() {
		if !panicked {
			s.Shutdown()
		}
	}()
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			t.Fatalf("WITNESS_N12_ROUTE_NONPOOLED_IDX: addRoute panicked on non-pooled RoutePoolIdx!=0: %v", r)
		}
	}()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()
	rc := &client{
		srv:  s,
		kind: ROUTER,
		nc:   c1,
		route: &route{
			remoteID: "REM_N12",
			idHash:   "hash_n12",
			poolIdx:  -1,
		},
	}
	rc.initClient()
	info := &Info{
		ID:            "REM_N12",
		RoutePoolSize: 0,
		RoutePoolIdx:  5,
	}
	added := s.addRoute(rc, false, false, 0, info, "")
	if added {
		t.Fatalf("WITNESS_N12_ROUTE_NONPOOLED_IDX: non-pooled addRoute accepted RoutePoolIdx=5")
	}
}

// ===========================================================================
// Layer 1B: Exhaustive 144/144 Lean Golden Vector Live Parity Verification
// ===========================================================================

type goldenVectorsFile struct {
	TotalVectors int               `json:"total_vectors"`
	Vectors      []goldenVectorRow `json:"vectors"`
}

type goldenVectorRow struct {
	ID       string          `json:"id"`
	Advisory string          `json:"advisory"`
	GHSA     string          `json:"ghsa"`
	Pillar   string          `json:"pillar"`
	Category string          `json:"category"`
	Expected bool            `json:"expected"`
	Params   json.RawMessage `json:"params"`
}

func TestCodeCert_GoldenParityAll144(t *testing.T) {
	vecPath := os.Getenv("NATS_CODECERT_VECTORS_PATH")
	if vecPath == "" {
		vecPath = filepath.Join("..", "..", "..", "artifacts", "golden_vectors.json")
	}
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read golden_vectors.json (%s): %v", vecPath, err)
	}
	var gf goldenVectorsFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden_vectors.json: %v", err)
	}
	if len(gf.Vectors) != gf.TotalVectors || gf.TotalVectors < 120 {
		t.Fatalf("expected >=120 vectors matching total_vectors, got len=%d total=%d", len(gf.Vectors), gf.TotalVectors)
	}

	// Shared ephemeral PKIs for N03
	pki1 := newCodeCertPKI(t, "NatsCodeCert-Issuer-1")
	pki2 := newCodeCertPKI(t, "NatsCodeCert-Issuer-2")
	ocspSrv := newTestServer(t, &Options{})

	var leanVals, goVals []float64
	checked := 0
	mismatches := 0

	for _, row := range gf.Vectors {
		actual := evalGoldenVectorLive(t, row, pki1, pki2, ocspSrv)
		checked++
		lv, gv := 0.0, 0.0
		if row.Expected {
			lv = 1.0
		}
		if actual {
			gv = 1.0
		}
		leanVals = append(leanVals, lv)
		goVals = append(goVals, gv)
		if actual != row.Expected {
			mismatches++
			t.Errorf("PARITY_DIVERGENCE [%s/%s]: lean_expected=%v live_go=%v", row.ID, row.Advisory, row.Expected, actual)
		}
	}

	if checked != gf.TotalVectors {
		t.Fatalf("checked_vectors=%d != total_vectors=%d", checked, gf.TotalVectors)
	}
	corr := pearsonCorr(leanVals, goVals)
	t.Logf("LIVE_GO_PARITY_SUMMARY checked=%d mismatches=%d pearson_r=%.6f", checked, mismatches, corr)
	if mismatches > 0 || corr < 0.85 {
		t.Fatalf("U_CURVE_DIVERGENCE_ABORT: mismatches=%d corr=%.6f < 0.85", mismatches, corr)
	}
}

func pearsonCorr(xs, ys []float64) float64 {
	n := float64(len(xs))
	if n == 0 {
		return 0
	}
	var sx, sy float64
	for i := range xs {
		sx += xs[i]
		sy += ys[i]
	}
	mx, my := sx/n, sy/n
	var num, dx, dy float64
	for i := range xs {
		ax := xs[i] - mx
		ay := ys[i] - my
		num += ax * ay
		dx += ax * ax
		dy += ay * ay
	}
	if dx == 0 || dy == 0 {
		return 0
	}
	return num / math.Sqrt(dx*dy)
}

func evalGoldenVectorLive(t *testing.T, row goldenVectorRow, pki1, pki2 *codecertPKI, ocspSrv *Server) bool {
	t.Helper()
	switch row.Advisory {
	case "N01":
		var p struct {
			TopTLS          bool `json:"top_tls"`
			TopOcspPeer     bool `json:"top_ocsp_peer"`
			WsTLS           bool `json:"ws_tls"`
			WsOcspPeer      bool `json:"ws_ocsp_peer"`
			MqttTLS         bool `json:"mqtt_tls"`
			MqttOcspPeer    bool `json:"mqtt_ocsp_peer"`
			ClusterTLS      bool `json:"cluster_tls"`
			ClusterOcspPeer bool `json:"cluster_ocsp_peer"`
		}
		mustUnmarshal(t, row.Params, &p)
		mkOpts := func(peer bool) *TLSConfigOpts {
			if peer {
				return &TLSConfigOpts{OCSPPeerConfig: &certidp.OCSPPeerConfig{Verify: true}}
			}
			return &TLSConfigOpts{}
		}
		opts := &Options{tlsConfigOpts: mkOpts(p.TopOcspPeer)}
		if p.TopTLS {
			opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		opts.Websocket.tlsConfigOpts = mkOpts(p.WsOcspPeer)
		if p.WsTLS {
			opts.Websocket.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		var mqttTLS *tls.Config
		opts.MQTT.tlsConfigOpts = mkOpts(p.MqttOcspPeer)
		if p.MqttTLS {
			mqttTLS = &tls.Config{MinVersion: tls.VersionTLS12}
			opts.MQTT.TLSConfig = mqttTLS
		}
		opts.Cluster.tlsConfigOpts = mkOpts(p.ClusterOcspPeer)
		if p.ClusterTLS {
			opts.Cluster.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		s := &Server{opts: opts}
		for _, cfg := range s.configureOCSP() {
			if mqttTLS != nil && cfg.tlsConfig == mqttTLS {
				return cfg.tlsOpts != nil && cfg.tlsOpts.OCSPPeerConfig != nil
			}
		}
		return false

	case "N02":
		var p struct {
			TlsMap            bool     `json:"tls_map"`
			DontListen        bool     `json:"dont_listen"`
			WsTlsMap          bool     `json:"ws_tls_map"`
			WsPortActive      bool     `json:"ws_port_active"`
			WsTlsConfig       bool     `json:"ws_tls_config"`
			WsReqClientCert   bool     `json:"ws_request_client_cert"`
			MqttTlsMap        bool     `json:"mqtt_tls_map"`
			MqttPortActive    bool     `json:"mqtt_port_active"`
			LeafTlsMap        bool     `json:"leaf_tls_map"`
			LeafPortActive    bool     `json:"leaf_port_active"`
			LeafHasOwnCreds   bool     `json:"leaf_has_own_creds"`
			IsNoAuthUser      bool     `json:"is_no_auth_user"`
			UserHasPassword   bool     `json:"user_has_password"`
			UserPwdHash       int      `json:"user_pwd_hash"`
			UserProxyRequired bool     `json:"user_proxy_required"`
			AllowedConnTypes  []string `json:"allowed_conn_types"`
			ConnTlsMap        bool     `json:"conn_tls_map"`
			TrustedProxy      bool     `json:"trusted_proxy"`
			ClientHasPassword bool     `json:"client_has_password"`
			ClientPwdHash     int      `json:"client_pwd_hash"`
		}
		mustUnmarshal(t, row.Params, &p)
		proxyKP, _ := nkeys.CreateServer()
		proxyPub, _ := proxyKP.PublicKey()
		opts := &Options{
			Host:       "127.0.0.1",
			Port:       -1,
			TLSMap:     p.TlsMap,
			DontListen: p.DontListen,
			NoLog:      true,
			NoSigs:     true,
		}
		if p.TrustedProxy {
			opts.Proxies = &ProxiesConfig{Trusted: []*ProxyConfig{{Key: proxyPub}}}
		}
		if p.WsTlsMap {
			opts.Websocket.TLSMap = true
		}
		if p.WsPortActive {
			opts.Websocket.Port = 8443
		}
		if p.WsTlsConfig {
			ca := tls.NoClientCert
			if p.WsReqClientCert {
				ca = tls.RequestClientCert
			}
			opts.Websocket.TLSConfig = &tls.Config{ClientAuth: ca}
		}
		if p.MqttTlsMap {
			opts.MQTT.TLSMap = true
		}
		if p.MqttPortActive {
			opts.MQTT.Port = 1883
		}
		if p.LeafTlsMap {
			opts.LeafNode.TLSMap = true
		}
		if p.LeafPortActive {
			opts.LeafNode.Port = 7422
		}
		if p.LeafHasOwnCreds {
			opts.LeafNode.Username = "leafown"
		}
		u := &User{
			Username:      "u_" + row.ID,
			ProxyRequired: p.UserProxyRequired,
		}
		if p.UserHasPassword {
			u.Password = fmt.Sprintf("pwd_%d", p.UserPwdHash)
		}
		if len(p.AllowedConnTypes) > 0 {
			u.AllowedConnectionTypes = make(map[string]struct{}, len(p.AllowedConnTypes))
			for _, ct := range p.AllowedConnTypes {
				u.AllowedConnectionTypes[ct] = struct{}{}
			}
		}
		if p.IsNoAuthUser {
			opts.NoAuthUser = u.Username
		}
		opts.Users = []*User{u}
		// Build a live Server struct configured identically to opts and call the REAL
		// patched `Server.processClientOrLeafAuthentication(cl, opts, false)` directly (0 inline guards).
		gAcc := NewAccount(globalAccountName)
		s := &Server{
			opts:  opts,
			users: map[string]*User{u.Username: u},
			gacc:  gAcc,
			info:  Info{AuthRequired: true},
		}
		if p.TrustedProxy {
			s.proxiesKeyPairs = []nkeys.KeyPair{proxyKP}
		}
		var nc net.Conn
		var cleanup func()
		if p.ConnTlsMap {
			// Perform a real stdlib in-memory mTLS handshake over net.Pipe with CN = u.Username!
			nc, cleanup = makeMutualTLSServerConn(t, pki1, u.Username)
		} else {
			c1, c2 := net.Pipe()
			go func() {
				buf := make([]byte, 1024)
				for {
					if _, err := c2.Read(buf); err != nil {
						return
					}
				}
			}()
			nc = c1
			cleanup = func() { _ = c1.Close(); _ = c2.Close() }
		}
		defer cleanup()
		cPwd := ""
		if p.ClientHasPassword {
			cPwd = fmt.Sprintf("pwd_%d", p.ClientPwdHash)
		}
		cl := &client{
			srv:   s,
			kind:  CLIENT,
			nc:    nc,
			acc:   gAcc,
			nonce: []byte("codecert_nonce_n02"),
			opts:  ClientOpts{Password: cPwd},
		}
		if p.ConnTlsMap {
			cl.flags.set(handshakeComplete)
		} else {
			cl.opts.Username = u.Username
			if opts.TLSMap && !opts.Websocket.TLSMap {
				cl.ws = &websocket{}
			}
		}
		if p.TrustedProxy {
			sig, err := proxyKP.Sign(cl.nonce)
			if err != nil {
				t.Fatalf("N02 sign proxy nonce: %v", err)
			}
			cl.opts.ProxySig = base64.RawURLEncoding.EncodeToString(sig)
		}
		cl.initClient()
		return s.processClientOrLeafAuthentication(cl, opts, false)

	case "N03":
		var p struct {
			LeafSerial      int64  `json:"leaf_serial"`
			RespSerial      int64  `json:"resp_serial"`
			LeafIssuer      int    `json:"leaf_issuer"`
			RespIssuer      int    `json:"resp_issuer"`
			SigValid        bool   `json:"sig_valid"`
			DelegationValid bool   `json:"delegation_valid"`
			Current         bool   `json:"current"`
			Status          string `json:"status"`
		}
		mustUnmarshal(t, row.Params, &p)
		leafPKI := pki1
		if p.LeafIssuer == 2 {
			leafPKI = pki2
		}
		respPKI := pki1
		if p.RespIssuer == 2 {
			respPKI = pki2
		}
		leaf, _ := leafPKI.issueLeaf(t, p.LeafSerial, "leaf-"+row.ID)
		st := ocsp.Good
		switch p.Status {
		case "revoked":
			st = ocsp.Revoked
		case "unknown":
			st = ocsp.Unknown
		}
		rawResp := respPKI.makeOCSPResponse(t, p.RespSerial, st, p.Current, !p.SigValid)
		mon := &OCSPMonitor{srv: ocspSrv, Leaf: leaf, Issuer: leafPKI.caCert}
		resp, err := mon.parseStatus(rawResp)
		return err == nil && resp != nil && resp.Status == ocsp.Good

	case "N04":
		var p struct {
			NoAuthUserExists  bool `json:"no_auth_user_exists"`
			ProxyRequired     bool `json:"proxy_required"`
			ConnTypeAllowed   bool `json:"conn_type_allowed"`
			HasAuthCallout    bool `json:"has_auth_callout"`
			CalloutAuthorized bool `json:"callout_authorized"`
		}
		mustUnmarshal(t, row.Params, &p)
		accKP, _ := nkeys.CreateAccount()
		accPub, _ := accKP.PublicKey()
		opts := &Options{
			Host:   "127.0.0.1",
			Port:   -1,
			NoLog:  true,
			NoSigs: true,
			Users:  []*User{{Username: "admin", Password: "adminpass"}},
		}
		if p.NoAuthUserExists {
			u := &User{Username: "guest", ProxyRequired: p.ProxyRequired}
			if !p.ConnTypeAllowed {
				u.AllowedConnectionTypes = map[string]struct{}{jwt.ConnectionTypeWebsocket: {}}
			}
			opts.Users = append(opts.Users, u)
			opts.NoAuthUser = "guest"
		}
		if p.HasAuthCallout {
			opts.Users = append(opts.Users, &User{Username: "authsvc", Password: "secret"})
			opts.AuthCallout = &AuthCallout{Issuer: accPub, AuthUsers: []string{"authsvc"}}
		}
		s := newTestServer(t, opts)
		if p.HasAuthCallout {
			nc, err := nats.Connect(s.ClientURL(), nats.UserInfo("authsvc", "secret"))
			if err != nil {
				t.Fatalf("N04 connect authsvc: %v", err)
			}
			defer nc.Close()
			_, _ = nc.Subscribe(AuthCalloutSubject, func(m *nats.Msg) {
				rc, err := jwt.DecodeAuthorizationRequestClaims(string(m.Data))
				if err != nil {
					return
				}
				resp := jwt.NewAuthorizationResponseClaims(rc.UserNkey)
				resp.Audience = rc.Server.ID
				if p.CalloutAuthorized {
					uc := jwt.NewUserClaims(rc.UserNkey)
					uc.Audience = globalAccountName
					resp.Jwt = encodeUserJWT(t, uc, accKP)
				} else {
					resp.Error = "denied"
				}
				tok, _ := resp.Encode(accKP)
				_ = m.Respond([]byte(tok))
			})
			_ = nc.Flush()
		}
		line, err := dialRawConnect(s.Addr().String(), "", "PING\r\n")
		return err == nil && strings.HasPrefix(line, "PONG")

	case "N05":
		var p struct {
			RawClientUser int    `json:"raw_client_user"`
			CredKind      string `json:"cred_kind"`
			CredID        int    `json:"cred_id"`
			HasToken      bool   `json:"has_token"`
			AuthUsers     []int  `json:"auth_users"`
		}
		mustUnmarshal(t, row.Params, &p)
		return evalN05Live(t, p.RawClientUser, p.CredKind, p.CredID, p.HasToken, p.AuthUsers)

	case "N06":
		var p struct {
			BaseProxyRequired     bool `json:"base_proxy_required"`
			TemplateProxyRequired bool `json:"template_proxy_required"`
			TrustedProxy          bool `json:"trusted_proxy"`
			IsCalloutPath         bool `json:"is_callout_path"`
		}
		mustUnmarshal(t, row.Params, &p)
		return evalN06Live(t, p.BaseProxyRequired, p.TemplateProxyRequired, p.TrustedProxy, p.IsCalloutPath)

	case "N07":
		var p struct {
			ClientConnType  string   `json:"client_conn_type"`
			BaseAllowed     []string `json:"base_allowed"`
			TemplateAllowed []string `json:"template_allowed"`
		}
		mustUnmarshal(t, row.Params, &p)
		return evalN07Live(t, p.ClientConnType, p.BaseAllowed, p.TemplateAllowed)

	case "N08":
		var p struct {
			SrcCidrs []string `json:"src_cidrs"`
			ClientIP string   `json:"client_ip"`
		}
		mustUnmarshal(t, row.Params, &p)
		claims := jwt.NewUserClaims("U_N08")
		claims.Src = p.SrcCidrs
		return validateSrc(claims, p.ClientIP)

	case "N09":
		var p struct {
			ConfiguredAccountEmpty bool   `json:"configured_account_empty"`
			AccountIsGlobal        bool   `json:"account_is_global"`
			ExternalAuthActive     bool   `json:"external_auth_active"`
			IsAuthServiceUser      bool   `json:"is_auth_service_user"`
			RefreshDefaultPerms    bool   `json:"refresh_default_perms"`
			ClearToNil             bool   `json:"clear_to_nil"`
			ProbeSubject           string `json:"probe_subject"`
			ProbeOp                string `json:"probe_op"`
		}
		mustUnmarshal(t, row.Params, &p)
		accKP, _ := nkeys.CreateAccount()
		accPub, _ := accKP.PublicKey()
		opts := &Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true}
		if p.ConfiguredAccountEmpty {
			opts.AuthCallout = &AuthCallout{Issuer: accPub, AuthUsers: []string{"authsvc"}}
		}
		setBaselineOptions(opts)
		accName := "CUSTOM_ACC"
		if p.AccountIsGlobal {
			accName = globalAccountName
		}
		acc := NewAccount(accName)
		inAuth := false
		if p.ExternalAuthActive {
			aus := []string{"UAUTHSVC"}
			acc.extAuth = &jwt.ExternalAuthorization{AuthUsers: aus}
			inAuth = acc.hasExternalAuth()
		} else if p.ConfiguredAccountEmpty && opts.AuthCallout != nil {
			inAuth = acc.Name == opts.AuthCallout.Account
			if inAuth {
				acc.extAuth = &jwt.ExternalAuthorization{AuthUsers: []string{"UAUTHSVC"}}
			}
		}
		uKey := "UREGULAR"
		if p.IsAuthServiceUser {
			uKey = "UAUTHSVC"
		}
		cl := &client{
			kind: CLIENT,
			acc:  acc,
			user: &NkeyUser{Nkey: uKey, defaultPerms: true},
		}
		if !p.IsAuthServiceUser {
			cl.flags.set(authCallout)
		}
		if inAuth {
			cl.mu.Lock()
			cl.denyAuthCalloutSubjects(p.IsAuthServiceUser)
			cl.mu.Unlock()
		}
		if p.RefreshDefaultPerms {
			if p.ClearToNil {
				cl.updateDefaultPermissions(nil)
			} else {
				cl.updateDefaultPermissions(&Permissions{})
			}
		}
		if p.ProbeOp == "pub" {
			return cl.pubAllowed(p.ProbeSubject)
		}
		cl.mu.Lock()
		defer cl.mu.Unlock()
		return cl.canSubscribe(p.ProbeSubject)

	case "N10":
		var p struct {
			InitSubDeny      []int  `json:"init_sub_deny"`
			InitPubDeny      []int  `json:"init_pub_deny"`
			HubAddImportDeny int    `json:"hub_add_import_deny"`
			HubAddExportDeny int    `json:"hub_add_export_deny"`
			Target           string `json:"target"`
			ProbeID          int    `json:"probe_id"`
		}
		mustUnmarshal(t, row.Params, &p)
		toSubjs := func(ids []int) []string {
			out := make([]string, len(ids))
			for i, id := range ids {
				out[i] = fmt.Sprintf("deny.%d", id)
			}
			return out
		}
		perms := &Permissions{
			Subscribe: &SubjectPermission{Allow: []string{"app.>"}, Deny: toSubjs(p.InitSubDeny)},
			Publish:   &SubjectPermission{Allow: []string{"app.>"}, Deny: toSubjs(p.InitPubDeny)},
		}
		cl := &client{kind: LEAF, leaf: &leaf{isSpoke: false}}
		cl.setPermissions(perms)
		cl.opts.Import.Deny = append(cl.opts.Import.Deny, fmt.Sprintf("deny.%d", p.HubAddImportDeny))
		cl.opts.Export.Deny = append(cl.opts.Export.Deny, fmt.Sprintf("deny.%d", p.HubAddExportDeny))
		probe := fmt.Sprintf("deny.%d", p.ProbeID)
		var list []string
		switch p.Target {
		case "user_sub_has":
			list = perms.Subscribe.Deny
		case "user_pub_has":
			list = perms.Publish.Deny
		case "hub_import_has":
			list = cl.opts.Import.Deny
		case "hub_export_has":
			list = cl.opts.Export.Deny
		}
		for _, s := range list {
			if s == probe {
				return true
			}
		}
		return false

	case "N11":
		var p struct {
			Subject         string `json:"subject"`
			IsSpoke         bool   `json:"is_spoke"`
			IsGwRouted      bool   `json:"is_gw_routed"`
			ReceiveAllowed  bool   `json:"receive_allowed"`
			SendAllowed     bool   `json:"send_allowed"`
			ResponseTracked bool   `json:"response_tracked"`
		}
		mustUnmarshal(t, row.Params, &p)
		wireSubj := p.Subject
		if p.IsGwRouted {
			wireSubj = gwReplyPrefix + "123456.123456." + p.Subject
		}
		cl := &client{
			kind: LEAF,
			leaf: &leaf{isSpoke: p.IsSpoke},
			pa:   pubArg{subject: []byte(wireSubj)},
		}
		if p.IsSpoke {
			subPerm := &SubjectPermission{Deny: []string{">"}}
			if p.ReceiveAllowed {
				subPerm = &SubjectPermission{Allow: []string{">"}}
			}
			cl.setPermissions(&Permissions{Subscribe: subPerm})
		} else {
			expPerm := &SubjectPermission{Deny: []string{">"}}
			if p.SendAllowed {
				expPerm = &SubjectPermission{Allow: []string{">"}}
			}
			cl.opts.Export = expPerm
		}
		return cl.leafMsgAllowed()

	case "N12":
		var p struct {
			LocalRoutesPoolSize int  `json:"local_routes_pool_size"`
			LocalClusterPoolOpt int  `json:"local_cluster_pool_opt"`
			InfoRoutePoolSize   int  `json:"info_route_pool_size"`
			InfoRoutePoolIdx    int  `json:"info_route_pool_idx"`
			HasAccountName      bool `json:"has_account_name"`
			DidSolicit          bool `json:"did_solicit"`
		}
		mustUnmarshal(t, row.Params, &p)
		opts := &Options{
			Host:   "127.0.0.1",
			Port:   -1,
			NoLog:  true,
			NoSigs: true,
			Cluster: ClusterOpts{
				Name:     "cluster-" + row.ID,
				Host:     "127.0.0.1",
				Port:     -1,
				PoolSize: p.LocalClusterPoolOpt,
			},
		}
		s := newTestServer(t, opts)
		s.mu.Lock()
		s.routesPoolSize = p.LocalRoutesPoolSize
		s.mu.Unlock()
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() {
			buf := make([]byte, 1024)
			for {
				if _, err := c2.Read(buf); err != nil {
					return
				}
			}
		}()
		rc := &client{
			srv:  s,
			kind: ROUTER,
			nc:   c1,
			route: &route{
				remoteID: "REM_" + row.ID,
				idHash:   "hash_" + row.ID,
				poolIdx:  -1,
			},
		}
		rc.initClient()
		info := &Info{
			ID:            "REM_" + row.ID,
			RoutePoolSize: p.InfoRoutePoolSize,
			RoutePoolIdx:  p.InfoRoutePoolIdx,
		}
		accName := ""
		if p.HasAccountName {
			accName = "$G"
		}
		return s.addRoute(rc, p.DidSolicit, false, 0, info, accName)
	}
	t.Fatalf("unknown advisory %q", row.Advisory)
	return false
}

func makeClientForConnType(ct string) *client {
	switch ct {
	case jwt.ConnectionTypeStandard:
		return &client{kind: CLIENT}
	case jwt.ConnectionTypeWebsocket:
		return &client{kind: CLIENT, ws: &websocket{}}
	case jwt.ConnectionTypeMqtt:
		return &client{kind: CLIENT, mqtt: &mqtt{}}
	case jwt.ConnectionTypeMqttWS:
		return &client{kind: CLIENT, mqtt: &mqtt{}, ws: &websocket{}}
	case jwt.ConnectionTypeLeafnode:
		return &client{kind: LEAF}
	case jwt.ConnectionTypeLeafnodeWS:
		return &client{kind: LEAF, ws: &websocket{}}
	default:
		return &client{kind: CLIENT}
	}
}

func mustUnmarshal(t *testing.T, raw json.RawMessage, dst any) {
	t.Helper()
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatalf("unmarshal params %s: %v", string(raw), err)
	}
}

// makeMutualTLSServerConn performs a real in-memory TLS 1.2/1.3 mutual-auth handshake over net.Pipe()
// so Server.processClientOrLeafAuthentication observes a genuine *tls.Conn with VerifiedChains.
func makeMutualTLSServerConn(t *testing.T, pki *codecertPKI, clientCN string) (net.Conn, func()) {
	t.Helper()
	srvCert, srvKey := pki.issueLeaf(t, 7001, "localhost")
	cliCert, cliKey := pki.issueLeaf(t, 7002, clientCN)
	caPool := x509.NewCertPool()
	caPool.AddCert(pki.caCert)

	srvTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  caPool,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvCert.Raw},
			PrivateKey:  srvKey,
		}},
	}
	cliTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    caPool,
		ServerName: "localhost",
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{cliCert.Raw},
			PrivateKey:  cliKey,
		}},
	}
	sRaw, cRaw := net.Pipe()
	sConn := tls.Server(sRaw, srvTLS)
	cConn := tls.Client(cRaw, cliTLS)
	errCh := make(chan error, 1)
	go func() {
		err := cConn.Handshake()
		errCh <- err
		if err != nil {
			return
		}
		buf := make([]byte, 1024)
		for {
			if _, rerr := cConn.Read(buf); rerr != nil {
				return
			}
		}
	}()
	if err := sConn.Handshake(); err != nil {
		t.Fatalf("server mTLS handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client mTLS handshake: %v", err)
	}
	return sConn, func() { _ = sConn.Close(); _ = cConn.Close() }
}

// evalN05Live drives the live patched `Server.processClientOrLeafAuthentication` auth_users skip check
// (`server/auth.go:766-780`) with zero inline re-implementation.
func evalN05Live(t *testing.T, rawClientUser int, credKind string, credID int, hasToken bool, authUsers []int) bool {
	t.Helper()
	if credKind == "jwt_sub" {
		// Operator/JWT mode: map each integer ID to a real NKey user; observe live auth callout skip!
		opKP, _ := nkeys.CreateOperator()
		opPub, _ := opKP.PublicKey()
		sysKP, _ := nkeys.CreateAccount()
		sysPub, _ := sysKP.PublicKey()
		sysClaims := jwt.NewAccountClaims(sysPub)
		sysClaims.Name = "SYS"
		sysJWT, _ := sysClaims.Encode(opKP)

		accKP, _ := nkeys.CreateAccount()
		accPub, _ := accKP.PublicKey()
		svcKP, _ := nkeys.CreateUser()
		svcPub, _ := svcKP.PublicKey()

		idToKP := map[int]nkeys.KeyPair{}
		idToPub := map[int]string{}
		ensureKey := func(id int) (nkeys.KeyPair, string) {
			if kp, ok := idToKP[id]; ok {
				return kp, idToPub[id]
			}
			kp, _ := nkeys.CreateUser()
			pub, _ := kp.PublicKey()
			idToKP[id] = kp
			idToPub[id] = pub
			return kp, pub
		}

		accClaims := jwt.NewAccountClaims(accPub)
		accClaims.Name = "APP_N05"
		// Always register our real callout responder user + all vector authUsers (if non-empty).
		if len(authUsers) > 0 {
			accClaims.Authorization.AuthUsers.Add(svcPub)
			for _, id := range authUsers {
				_, pub := ensureKey(id)
				accClaims.Authorization.AuthUsers.Add(pub)
			}
			accClaims.Authorization.AllowedAccounts.Add(accPub)
		} else {
			// Empty vector authUsers: still enable external auth using only the dedicated svcPub so callout runs.
			accClaims.Authorization.AuthUsers.Add(svcPub)
			accClaims.Authorization.AllowedAccounts.Add(accPub)
		}
		accJWT, _ := accClaims.Encode(opKP)
		opClaims := jwt.NewOperatorClaims(opPub)
		opClaims.Name = "OP_N05"
		opClaims.SystemAccount = sysPub
		opJWT, _ := opClaims.Encode(opKP)
		trustedOp, _ := jwt.DecodeOperatorClaims(opJWT)
		memRes := &MemAccResolver{}
		_ = memRes.Store(sysPub, sysJWT)
		_ = memRes.Store(accPub, accJWT)
		srv := newTestServer(t, &Options{
			TrustedOperators: []*jwt.OperatorClaims{trustedOp},
			AccountResolver:  memRes,
			SystemAccount:    sysPub,
		})
		svcJWT := encodeUserJWT(t, jwt.NewUserClaims(svcPub), accKP)
		var calloutCalled atomic.Bool
		ncSvc, err := nats.Connect(srv.ClientURL(), nats.UserJWTAndSeed(svcJWT, mustSeed(t, svcKP)))
		if err != nil {
			t.Fatalf("N05 jwt connect svc: %v", err)
		}
		defer ncSvc.Close()
		_, _ = ncSvc.Subscribe(AuthCalloutSubject, func(m *nats.Msg) {
			calloutCalled.Store(true)
			rc, err := jwt.DecodeAuthorizationRequestClaims(string(m.Data))
			if err != nil {
				return
			}
			resp := jwt.NewAuthorizationResponseClaims(rc.UserNkey)
			resp.Audience = rc.Server.ID
			resp.Error = "callout_invoked_deny"
			tok, _ := resp.Encode(accKP)
			_ = m.Respond([]byte(tok))
		})
		_ = ncSvc.Flush()

		credKP, credPub := ensureKey(credID)
		credJWT := encodeUserJWT(t, jwt.NewUserClaims(credPub), accKP)
		rawUserStr := ""
		if rawClientUser != 0 {
			_, rawUserStr = ensureKey(rawClientUser)
		}
		conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("N05 dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		rd := bufio.NewReader(conn)
		infoLine, _ := rd.ReadString('\n')
		var info struct {
			Nonce string `json:"nonce"`
		}
		_ = json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(infoLine), "INFO ")), &info)
		sigRaw, _ := credKP.Sign([]byte(info.Nonce))
		cp := map[string]any{
			"verbose": false,
			"jwt":     credJWT,
			"sig":     base64.RawURLEncoding.EncodeToString(sigRaw),
		}
		if rawUserStr != "" {
			cp["user"] = rawUserStr
		}
		b, _ := json.Marshal(cp)
		_, _ = conn.Write([]byte("CONNECT " + string(b) + "\r\nPING\r\n"))
		line, err := rd.ReadString('\n')
		admitted := err == nil && strings.HasPrefix(strings.TrimSpace(line), "PONG")
		return admitted && !calloutCalled.Load()
	}

	// Server-config mode (nkey, user, single_user, unauthenticated) driving live server/auth.go!
	accKP, _ := nkeys.CreateAccount()
	accPub, _ := accKP.PublicKey()
	opts := &Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true}
	var authUserList []string
	var nkeyMap = map[int]nkeys.KeyPair{}
	var nkeyPub = map[int]string{}
	ensureNK := func(id int) (nkeys.KeyPair, string) {
		if kp, ok := nkeyMap[id]; ok {
			return kp, nkeyPub[id]
		}
		kp, _ := nkeys.CreateUser()
		pub, _ := kp.PublicKey()
		nkeyMap[id] = kp
		nkeyPub[id] = pub
		return kp, pub
	}

	// Always include a dedicated callout service user so we can subscribe and observe invocation.
	svcUser := "callout_svc_n05"
	svcPass := "callout_pass_n05"
	authUserList = append(authUserList, svcUser)

	switch credKind {
	case "nkey":
		_, cPub := ensureNK(credID)
		opts.Nkeys = []*NkeyUser{{Nkey: cPub}}
		opts.Users = []*User{{Username: svcUser, Password: svcPass}}
		for _, id := range authUsers {
			_, pub := ensureNK(id)
			if pub != cPub {
				opts.Nkeys = append(opts.Nkeys, &NkeyUser{Nkey: pub})
			}
			authUserList = append(authUserList, pub)
		}
	case "user":
		opts.Users = []*User{
			{Username: svcUser, Password: svcPass},
			{Username: fmt.Sprintf("u_%d", credID), Password: "pw"},
		}
		for _, id := range authUsers {
			un := fmt.Sprintf("u_%d", id)
			if id != credID {
				opts.Users = append(opts.Users, &User{Username: un, Password: "pw"})
			}
			authUserList = append(authUserList, un)
		}
	case "single_user":
		su := fmt.Sprintf("u_%d", credID)
		opts.Username = su
		opts.Password = "pw"
		if hasToken {
			opts.Authorization = "secret_tok"
		}
		// In single-user mode, authsvc authenticates via single-user credentials or authUserList includes authUsers.
		authUserList = nil
		for _, id := range authUsers {
			authUserList = append(authUserList, fmt.Sprintf("u_%d", id))
		}
		if len(authUserList) == 0 {
			authUserList = []string{su}
		}
	default: // unauthenticated
		opts.Users = []*User{{Username: svcUser, Password: svcPass}}
		for _, id := range authUsers {
			un := fmt.Sprintf("u_%d", id)
			opts.Users = append(opts.Users, &User{Username: un, Password: "pw"})
			authUserList = append(authUserList, un)
		}
	}
	opts.AuthCallout = &AuthCallout{
		Issuer:    accPub,
		AuthUsers: authUserList,
		Account:   globalAccountName,
	}
	srv := newTestServer(t, opts)
	var calloutCalled atomic.Bool
	// Subscribe to AuthCalloutSubject directly on the global account in-process (zero extra auth needed).
	gAcc, _ := srv.LookupAccount(globalAccountName)
	subClient := srv.createInternalSystemClient()
	subClient.acc = gAcc
	_, err := srv.sysSubscribeInternal(AuthCalloutSubject, func(sub *subscription, c *client, acc *Account, subject, reply string, rmsg []byte) {
		calloutCalled.Store(true)
		rc, decErr := jwt.DecodeAuthorizationRequestClaims(string(rmsg))
		if decErr != nil {
			return
		}
		resp := jwt.NewAuthorizationResponseClaims(rc.UserNkey)
		resp.Audience = rc.Server.ID
		resp.Error = "callout_invoked_deny"
		tok, _ := resp.Encode(accKP)
		srv.sendInternalAccountMsg(gAcc, reply, tok)
	})
	if err != nil {
		// Fall back to regular client subscription if internal system sub targets $SYS.
		var ncSvc *nats.Conn
		if credKind == "single_user" {
			ncSvc, _ = nats.Connect(srv.ClientURL(), nats.UserInfo(opts.Username, opts.Password))
		} else {
			ncSvc, _ = nats.Connect(srv.ClientURL(), nats.UserInfo(svcUser, svcPass))
		}
		if ncSvc != nil {
			defer ncSvc.Close()
			_, _ = ncSvc.Subscribe(AuthCalloutSubject, func(m *nats.Msg) {
				calloutCalled.Store(true)
				rc, decErr := jwt.DecodeAuthorizationRequestClaims(string(m.Data))
				if decErr != nil {
					return
				}
				resp := jwt.NewAuthorizationResponseClaims(rc.UserNkey)
				resp.Audience = rc.Server.ID
				resp.Error = "callout_invoked_deny"
				tok, _ := resp.Encode(accKP)
				_ = m.Respond([]byte(tok))
			})
			_ = ncSvc.Flush()
		}
	}

	// Now connect our test client over real TCP!
	conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("N05 dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	rd := bufio.NewReader(conn)
	infoLine, _ := rd.ReadString('\n')
	var info struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(infoLine), "INFO ")), &info)

	cp := map[string]any{"verbose": false}
	switch credKind {
	case "nkey":
		kp, pub := ensureNK(credID)
		sigRaw, _ := kp.Sign([]byte(info.Nonce))
		cp["nkey"] = pub
		cp["sig"] = base64.RawURLEncoding.EncodeToString(sigRaw)
		if rawClientUser != 0 {
			_, rPub := ensureNK(rawClientUser)
			cp["user"] = rPub
		}
	case "user":
		cp["user"] = fmt.Sprintf("u_%d", credID)
		cp["pass"] = "pw"
	case "single_user":
		if hasToken {
			cp["auth_token"] = "secret_tok"
			cp["user"] = fmt.Sprintf("u_%d", rawClientUser)
		} else {
			cp["user"] = fmt.Sprintf("u_%d", credID)
			cp["pass"] = "pw"
		}
	default: // unauthenticated: spoof raw username with wrong password
		cp["user"] = fmt.Sprintf("u_%d", rawClientUser)
		cp["pass"] = "wrong_pw"
	}
	b, _ := json.Marshal(cp)
	_, _ = conn.Write([]byte("CONNECT " + string(b) + "\r\nPING\r\n"))
	line, err := rd.ReadString('\n')
	admitted := err == nil && strings.HasPrefix(strings.TrimSpace(line), "PONG")
	return admitted && !calloutCalled.Load()
}

// evalN06Live drives the live patched JWT (`server/auth.go:1117`) and AuthCallout (`server/auth_callout.go:451`)
// ProxyRequired checks over real TCP CONNECT with real cryptographic `proxy_sig`.
func evalN06Live(t *testing.T, baseProxyReq, tmplProxyReq, trustedProxy, isCalloutPath bool) bool {
	t.Helper()
	fix := newOperatorCalloutFixture(t, tmplProxyReq, nil, isCalloutPath)
	useScoped := tmplProxyReq
	if isCalloutPath {
		fix.startCalloutService(t, func(rc *jwt.AuthorizationRequestClaims) (string, string) {
			uc := jwt.NewUserClaims(rc.UserNkey)
			if useScoped {
				uc.IssuerAccount = fix.accPub
				uc.UserPermissionLimits = jwt.UserPermissionLimits{}
				return encodeUserJWT(t, uc, fix.scopeKP), ""
			}
			uc.ProxyRequired = baseProxyReq
			return encodeUserJWT(t, uc, fix.accKP), ""
		})
	}
	// Connect client over real TCP so `server/auth.go` and `server/auth_callout.go` execute end-to-end!
	conn, err := net.DialTimeout("tcp", fix.srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("N06 dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	rd := bufio.NewReader(conn)
	infoLine, _ := rd.ReadString('\n')
	var info struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(infoLine), "INFO ")), &info)

	var cliKP nkeys.KeyPair
	var cliJWT string
	if isCalloutPath {
		cliKP = fix.regularKP
		cliJWT = fix.regularJWT
	} else {
		cliKP, _ = nkeys.CreateUser()
		cliPub, _ := cliKP.PublicKey()
		uc := jwt.NewUserClaims(cliPub)
		if useScoped {
			uc.IssuerAccount = fix.accPub
			uc.UserPermissionLimits = jwt.UserPermissionLimits{}
			cliJWT = encodeUserJWT(t, uc, fix.scopeKP)
		} else {
			uc.ProxyRequired = baseProxyReq
			cliJWT = encodeUserJWT(t, uc, fix.accKP)
		}
	}
	sigRaw, _ := cliKP.Sign([]byte(info.Nonce))
	cp := map[string]any{
		"verbose": false,
		"jwt":     cliJWT,
		"sig":     base64.RawURLEncoding.EncodeToString(sigRaw),
	}
	if trustedProxy {
		psigRaw, err := fix.proxyKP.Sign([]byte(info.Nonce))
		if err != nil {
			t.Fatalf("N06 proxy sign: %v", err)
		}
		cp["proxy_sig"] = base64.RawURLEncoding.EncodeToString(psigRaw)
	}
	b, _ := json.Marshal(cp)
	_, _ = conn.Write([]byte("CONNECT " + string(b) + "\r\nPING\r\n"))
	line, err := rd.ReadString('\n')
	return err == nil && strings.HasPrefix(strings.TrimSpace(line), "PONG")
}

// evalN07Live drives the live patched `Server.processClientOrLeafCallout` (`server/auth_callout.go:346,435-443`)
// across all 6 NATS connection types (STANDARD, WEBSOCKET, MQTT, MQTT_WS, LEAFNODE, LEAFNODE_WS).
func evalN07Live(t *testing.T, clientConnType string, baseAllowed, tmplAllowed []string) bool {
	t.Helper()
	fix := newOperatorCalloutFixture(t, false, tmplAllowed, true)
	fix.startCalloutService(t, func(rc *jwt.AuthorizationRequestClaims) (string, string) {
		uc := jwt.NewUserClaims(rc.UserNkey)
		if len(tmplAllowed) > 0 {
			uc.IssuerAccount = fix.accPub
			uc.UserPermissionLimits = jwt.UserPermissionLimits{}
			return encodeUserJWT(t, uc, fix.scopeKP), ""
		}
		uc.AllowedConnectionTypes = baseAllowed
		return encodeUserJWT(t, uc, fix.accKP), ""
	})
	acc, err := fix.srv.LookupAccount(fix.accPub)
	if err != nil {
		t.Fatalf("N07 lookup acc: %v", err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, rerr := c2.Read(buf); rerr != nil {
				return
			}
		}
	}()
	cl := makeClientForConnType(clientConnType)
	cl.srv = fix.srv
	cl.acc = acc
	cl.nc = c1
	cl.host = "127.0.0.1"
	cl.opts.JWT = fix.regularJWT
	if cl.kind == LEAF {
		cl.leaf = &leaf{}
	}
	cl.initClient()
	authorized, _ := fix.srv.processClientOrLeafCallout(cl, fix.srv.getOpts(), false, false, fix.regularJWT)
	return authorized
}
