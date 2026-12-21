package harness

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

type goldenFile struct {
	TotalVectors int            `json:"total_vectors"`
	Vectors      []goldenVector `json:"vectors"`
}

type goldenVector struct {
	ID       string          `json:"id"`
	Advisory string          `json:"advisory"`
	Expected bool            `json:"expected"`
	Params   json.RawMessage `json:"params"`
}

func startServer(t *testing.T, opts *server.Options) *server.Server {
	t.Helper()
	opts.Host = "127.0.0.1"
	if opts.Port == 0 {
		opts.Port = -1
	}
	opts.NoLog = true
	opts.NoSigs = true
	s, err := server.NewServer(opts)
	if err != nil {
		t.Fatalf("server.NewServer: %v", err)
	}
	go s.Start()
	if !s.ReadyForConnections(5 * time.Second) {
		s.Shutdown()
		t.Fatalf("server did not become ready")
	}
	t.Cleanup(func() { s.Shutdown() })
	return s
}

func mustSeed(t *testing.T, kp nkeys.KeyPair) string {
	t.Helper()
	s, err := kp.Seed()
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return string(s)
}

func newEphemeralServerTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
}

func dialRawPing(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	rd := bufio.NewReader(conn)
	if _, err := rd.ReadString('\n'); err != nil {
		return false
	}
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return false
	}
	line, err := rd.ReadString('\n')
	return err == nil && strings.HasPrefix(strings.TrimSpace(line), "PONG")
}

// TestBlackBoxParityLiveServer drives exported server.NewServer(opts) over loopback TCP
// across end-to-end accept and reject vectors loaded from artifacts/golden_vectors.json.
func TestBlackBoxParityLiveServer(t *testing.T) {
	vecPath := filepath.Join("..", "artifacts", "golden_vectors.json")
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read %s: %v", vecPath, err)
	}
	var gf goldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	if gf.TotalVectors < 120 || len(gf.Vectors) != gf.TotalVectors {
		t.Fatalf("expected >=120 golden vectors, got %d/%d", len(gf.Vectors), gf.TotalVectors)
	}

	var leanVals, goVals []float64
	checked := 0

	// 1. Live black-box N04 vectors (12/12: pre-CONNECT PING with no_auth_user + optional AuthCallout)
	for _, v := range gf.Vectors {
		if v.Advisory != "N04" {
			continue
		}
		var p struct {
			NoAuthUserExists  bool `json:"no_auth_user_exists"`
			ProxyRequired     bool `json:"proxy_required"`
			ConnTypeAllowed   bool `json:"conn_type_allowed"`
			HasAuthCallout    bool `json:"has_auth_callout"`
			CalloutAuthorized bool `json:"callout_authorized"`
		}
		if err := json.Unmarshal(v.Params, &p); err != nil {
			t.Fatalf("%s unmarshal: %v", v.ID, err)
		}
		accKP, _ := nkeys.CreateAccount()
		accPub, _ := accKP.PublicKey()
		opts := &server.Options{
			Users: []*server.User{{Username: "admin", Password: "adminpass"}},
		}
		if p.NoAuthUserExists {
			u := &server.User{Username: "guest", ProxyRequired: p.ProxyRequired}
			if !p.ConnTypeAllowed {
				u.AllowedConnectionTypes = map[string]struct{}{jwt.ConnectionTypeWebsocket: {}}
			}
			opts.Users = append(opts.Users, u)
			opts.NoAuthUser = "guest"
		}
		if p.HasAuthCallout {
			opts.Users = append(opts.Users, &server.User{Username: "authsvc", Password: "secret"})
			opts.AuthCallout = &server.AuthCallout{Issuer: accPub, AuthUsers: []string{"authsvc"}}
		}
		s := startServer(t, opts)
		if p.HasAuthCallout {
			nc, err := nats.Connect(s.ClientURL(), nats.UserInfo("authsvc", "secret"))
			if err != nil {
				t.Fatalf("%s connect authsvc: %v", v.ID, err)
			}
			_, err = nc.Subscribe("$SYS.REQ.USER.AUTH", func(m *nats.Msg) {
				rc, err := jwt.DecodeAuthorizationRequestClaims(string(m.Data))
				if err != nil {
					return
				}
				resp := jwt.NewAuthorizationResponseClaims(rc.UserNkey)
				resp.Audience = rc.Server.ID
				if p.CalloutAuthorized {
					uc := jwt.NewUserClaims(rc.UserNkey)
					uc.Audience = "$G"
					tok, _ := uc.Encode(accKP)
					resp.Jwt = tok
				} else {
					resp.Error = "denied"
				}
				tok, _ := resp.Encode(accKP)
				_ = m.Respond([]byte(tok))
			})
			if err != nil {
				t.Fatalf("%s sub: %v", v.ID, err)
			}
			_ = nc.Flush()
			defer nc.Close()
		}
		got := dialRawPing(s.Addr().String())
		checked++
		leanVals = append(leanVals, b2f(v.Expected))
		goVals = append(goVals, b2f(got))
		if got != v.Expected {
			t.Fatalf("BLACKBOX_PARITY_MISMATCH [%s]: lean=%v go=%v", v.ID, v.Expected, got)
		}
	}

	// 2. Live black-box N02 cross-listener empty-password cert-mapped rejection & passworded acceptance
	{
		tlsCfg := newEphemeralServerTLS(t)
		opts := &server.Options{
			Websocket: server.WebsocketOpts{
				Host:      "127.0.0.1",
				Port:      -1,
				TLSConfig: tlsCfg,
				TLSMap:    true,
			},
			Users: []*server.User{
				{Username: "cert_only", Password: ""},
				{Username: "pwd_user", Password: "correct"},
			},
		}
		s := startServer(t, opts)
		// Reject empty-password cert-mapped user on non-TLS standard TCP listener
		ncBad, err := nats.Connect(s.ClientURL(), nats.UserInfo("cert_only", ""))
		gotBad := err == nil
		if ncBad != nil {
			ncBad.Close()
		}
		checked++
		leanVals = append(leanVals, 0.0)
		goVals = append(goVals, b2f(gotBad))
		if gotBad {
			t.Fatalf("BLACKBOX_PARITY_MISMATCH [N02-reject]: cert_only user authenticated with empty password")
		}
		// Accept passworded user on standard TCP listener
		ncOk, err := nats.Connect(s.ClientURL(), nats.UserInfo("pwd_user", "correct"))
		gotOk := err == nil
		if ncOk != nil {
			ncOk.Close()
		}
		checked++
		leanVals = append(leanVals, 1.0)
		goVals = append(goVals, b2f(gotOk))
		if !gotOk {
			t.Fatalf("BLACKBOX_PARITY_MISMATCH [N02-accept]: pwd_user failed auth: %v", err)
		}
	}

	// 3. Live black-box N07 (AllowedConnectionTypes) & N08 (Src CIDR) & N09 (Callout subject deny) over live AuthCallout
	{
		accKP, _ := nkeys.CreateAccount()
		accPub, _ := accKP.PublicKey()
		opts := &server.Options{
			Users: []*server.User{
				{Username: "authsvc", Password: "secret"},
			},
			AuthCallout: &server.AuthCallout{
				Issuer:    accPub,
				AuthUsers: []string{"authsvc"},
				// Intentionally leave Account empty to verify N09b programmatic $G defaulting!
			},
		}
		s := startServer(t, opts)
		svc, err := nats.Connect(s.ClientURL(), nats.UserInfo("authsvc", "secret"))
		if err != nil {
			t.Fatalf("connect authsvc: %v", err)
		}
		defer svc.Close()
		_, err = svc.Subscribe("$SYS.REQ.USER.AUTH", func(m *nats.Msg) {
			rc, err := jwt.DecodeAuthorizationRequestClaims(string(m.Data))
			if err != nil {
				return
			}
			resp := jwt.NewAuthorizationResponseClaims(rc.UserNkey)
			resp.Audience = rc.Server.ID
			uc := jwt.NewUserClaims(rc.UserNkey)
			uc.Audience = "$G"
			switch rc.ConnectOptions.Username {
			case "ws_only":
				uc.AllowedConnectionTypes = []string{jwt.ConnectionTypeWebsocket}
			case "cidr_10":
				uc.Src = jwt.CIDRList{"10.0.0.0/8"}
			case "cidr_loop":
				uc.Src = jwt.CIDRList{"127.0.0.1/32"}
			case "normal":
				// unrestricted app user
			}
			tok, _ := uc.Encode(accKP)
			resp.Jwt = tok
			rtok, _ := resp.Encode(accKP)
			_ = m.Respond([]byte(rtok))
		})
		if err != nil {
			t.Fatalf("sub callout: %v", err)
		}
		_ = svc.Flush()

		cases := []struct {
			name     string
			user     string
			expected bool
		}{
			{"N07-reject-ws-only", "ws_only", false},
			{"N08-reject-cidr-10", "cidr_10", false},
			{"N08-accept-cidr-loop", "cidr_loop", true},
			{"N09-accept-normal", "normal", true},
		}
		for _, tc := range cases {
			nc, err := nats.Connect(s.ClientURL(), nats.UserInfo(tc.user, "pw"))
			got := err == nil
			checked++
			leanVals = append(leanVals, b2f(tc.expected))
			goVals = append(goVals, b2f(got))
			if got != tc.expected {
				if nc != nil {
					nc.Close()
				}
				t.Fatalf("BLACKBOX_PARITY_MISMATCH [%s]: expected=%v got=%v err=%v", tc.name, tc.expected, got, err)
			}
			if tc.user == "normal" && nc != nil {
				// Verify N09: normal callout user in programmatic $G cannot subscribe to $SYS.REQ.USER.AUTH
				errCh := make(chan error, 1)
				nc.SetErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, e error) {
					select {
					case errCh <- e:
					default:
					}
				})
				sub, _ := nc.SubscribeSync("$SYS.REQ.USER.AUTH")
				_ = nc.Flush()
				var denied bool
				select {
				case e := <-errCh:
					denied = e != nil && strings.Contains(e.Error(), "Permissions Violation")
				case <-time.After(500 * time.Millisecond):
					denied = false
				}
				if sub != nil {
					_ = sub.Unsubscribe()
				}
				checked++
				leanVals = append(leanVals, 1.0)
				goVals = append(goVals, b2f(denied))
				if !denied {
					nc.Close()
					t.Fatalf("BLACKBOX_PARITY_MISMATCH [N09-sub-deny]: callout user was not denied $SYS.REQ.USER.AUTH subscribe")
				}
			}
			if nc != nil {
				nc.Close()
			}
		}
	}

	corr := pearson(leanVals, goVals)
	t.Logf("LAYER1A_BLACKBOX_PARITY checked=%d pearson_r=%.6f", checked, corr)
	if corr < 0.85 {
		t.Fatalf("LAYER1A_PARITY_CORR_FAIL: corr=%.6f < 0.85", corr)
	}
}

func b2f(b bool) float64 {
	if b {
		return 1.0
	}
	return 0.0
}

func pearson(xs, ys []float64) float64 {
	n := float64(len(xs))
	var sx, sy float64
	for i := range xs {
		sx += xs[i]
		sy += ys[i]
	}
	mx, my := sx/n, sy/n
	var num, dx, dy float64
	for i := range xs {
		ax, ay := xs[i]-mx, ys[i]-my
		num += ax * ay
		dx += ax * ax
		dy += ay * ay
	}
	if dx == 0 || dy == 0 {
		return 0
	}
	return num / math.Sqrt(dx*dy)
}
