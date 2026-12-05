package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A key made for this test only. The expected signature below was produced by the proxy's
// own Python code (proxy.agent_identity.sign_request) from the same inputs, so this test
// fails if the two ever stop producing the same bytes.
const testSeed = "61def290b617c9047e455fbe7120f83915fdf5cbbe1ea80f38e61feaf450c7c8"

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString(testSeed)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func TestSignatureMatchesTheProxysOwnCode(t *testing.T) {
	const keyID = "0324:6905:bcac:cef5:4ea1:4098:e153:1ccb"
	got := signRequest(testKey(t), keyID, "post", "Escrow.Example.com:8443", "/mcp",
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`), 1800000000, "fixed-nonce-0001")
	want := map[string]string{
		"Content-Digest":  "sha-256=:mOCWGnwSMvCNLyGH0TxKGiKgZB4A5d7A7KZF1kYHf6s=:",
		"Signature-Input": `sig1=("@method" "@authority" "@path" "content-digest");created=1800000000;expires=1800000120;keyid="0324:6905:bcac:cef5:4ea1:4098:e153:1ccb";nonce="fixed-nonce-0001";alg="ed25519";tag="agent-escrow"`,
		"Signature":       "sig1=:zsAqcmVLCc5RZ2HsbVvGgmVdszZPJvFGCMGJ8sUBXaTBfEZ7iRSxJoptLst44es4NUyIYjfar6qD9i8qQIKKBg==:",
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s\n got %s\nwant %s", name, got[name], value)
		}
	}
}

func TestEachRequestGetsItsOwnOneTimeNumber(t *testing.T) {
	a, _ := newNonce()
	b, _ := newNonce()
	if a == b || len(a) < 16 {
		t.Fatalf("nonces %q %q", a, b)
	}
}

func writeKey(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent.key")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func goodEnv(t *testing.T) map[string]string {
	return map[string]string{
		"ESCROW_URL":               "https://Escrow.Example.com:8443/",
		"ESCROW_AGENT_KEY":         "billing-secret",
		"ESCROW_AGENT_SIGNING_KEY": writeKey(t, testKey(t)),
		"ESCROW_AGENT_KEYID":       "0324:6905:bcac:cef5:4ea1:4098:e153:1ccb",
	}
}

func lookup(env map[string]string) func(string) string {
	return func(name string) string { return env[name] }
}

func TestConfigAddsMcpAndLowercasesTheHost(t *testing.T) {
	cfg, err := loadConfig(lookup(goodEnv(t)))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.url != "https://Escrow.Example.com:8443/mcp" || cfg.authority != "escrow.example.com:8443" || cfg.path != "/mcp" {
		t.Fatalf("%+v", cfg)
	}
}

func TestASignerThatIsNotSetUpRefusesToStart(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	notAKey := filepath.Join(t.TempDir(), "x.key")
	_ = os.WriteFile(notAKey, []byte("hello"), 0o600)
	cases := []struct{ name, value, why string }{
		{"ESCROW_URL", "", "ESCROW_URL is not set"},
		{"ESCROW_URL", "ftp://escrow.example.com", "http or https"},
		{"ESCROW_URL", "http://escrow.example.com", "plain http to another machine"},
		{"ESCROW_URL", "https://user:pw@escrow.example.com", "plain address"},
		{"ESCROW_URL", "https://escrow.example.com/?x=1", "plain address"},
		{"ESCROW_AGENT_KEY", " ", "ESCROW_AGENT_KEY is not set"},
		{"ESCROW_AGENT_SIGNING_KEY", "", "both needed"},
		{"ESCROW_AGENT_KEYID", "", "both needed"},
		{"ESCROW_AGENT_KEYID", "bad id\"", "not a key id"},
		{"ESCROW_AGENT_SIGNING_KEY", "/nowhere/agent.key", "cannot read the signing key"},
		{"ESCROW_AGENT_SIGNING_KEY", notAKey, "not a private key in PEM form"},
		{"ESCROW_AGENT_SIGNING_KEY", writeKey(t, ec), "not an Ed25519 private key"},
	}
	for _, c := range cases {
		env := goodEnv(t)
		env[c.name] = c.value
		_, err := loadConfig(lookup(env))
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s=%q: got %v, want %q", c.name, c.value, err, c.why)
		}
		if err != nil && strings.Contains(err.Error(), "billing-secret") {
			t.Errorf("the message shows the API key: %v", err)
		}
	}
}

func TestPlainHttpIsAllowedToThisMachineOnly(t *testing.T) {
	for _, address := range []string{"http://127.0.0.1:4000", "http://localhost:4000/mcp", "http://[::1]:4000"} {
		env := goodEnv(t)
		env["ESCROW_URL"] = address
		if _, err := loadConfig(lookup(env)); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// proxyStub stands in for the proxy and records what the signer sent it.
type proxyStub struct {
	*httptest.Server
	seen chan *http.Request
	body chan []byte
}

func newStub(t *testing.T, reply http.HandlerFunc) *proxyStub {
	stub := &proxyStub{seen: make(chan *http.Request, 4), body: make(chan []byte, 4)}
	stub.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		stub.seen <- r
		stub.body <- raw
		reply(w, r)
	}))
	t.Cleanup(stub.Close)
	return stub
}

func signerFor(t *testing.T, proxyURL string, extra map[string]string) *httptest.Server {
	env := goodEnv(t)
	env["ESCROW_URL"] = proxyURL
	for k, v := range extra {
		env[k] = v
	}
	cfg, err := loadConfig(lookup(env))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(newHandler(cfg, newClient()))
	t.Cleanup(server.Close)
	return server
}

func post(t *testing.T, url, body string, headers map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestTheProxyGetsTheSignersKeyAndAGoodSignatureNeverTheAgentsHeaders(t *testing.T) {
	stub := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "s-1")
		w.Header().Set("Set-Cookie", "a=b")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	signer := signerFor(t, stub.URL, nil)
	const body = `{"jsonrpc":"2.0","id":7,"method":"ping"}`
	res := post(t, signer.URL+"/mcp", body, map[string]string{
		"Authorization": "Bearer the-agents-own-secret", "X-Api-Key": "another-secret", "Cookie": "c=d",
		"Mcp-Protocol-Version": "2025-06-18",
	})
	defer res.Body.Close()
	got, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || string(got) != `{"ok":true}` || res.Header.Get("Mcp-Session-Id") != "s-1" {
		t.Fatalf("%d %s %v", res.StatusCode, got, res.Header)
	}
	if res.Header.Get("Set-Cookie") != "" {
		t.Error("a header that is not on the list came back to the agent")
	}
	seen, sent := <-stub.seen, <-stub.body
	if seen.Header.Get("Authorization") != "Bearer billing-secret" {
		t.Errorf("Authorization = %q", seen.Header.Get("Authorization"))
	}
	if seen.Header.Get("X-Api-Key") != "" || seen.Header.Get("Cookie") != "" {
		t.Error("the agent's own credentials were forwarded")
	}
	if seen.Header.Get("Mcp-Protocol-Version") != "2025-06-18" || string(sent) != body {
		t.Errorf("request changed on the way: %v %s", seen.Header, sent)
	}
	// Check the signature the way the proxy does, with the Host header it actually received.
	input := strings.TrimPrefix(seen.Header.Get("Signature-Input"), "sig1=")
	base := signatureBase("POST", seen.Host, seen.URL.Path, contentDigest(sent), input)
	sig, err := base64.StdEncoding.DecodeString(strings.Trim(strings.TrimPrefix(seen.Header.Get("Signature"), "sig1="), ":"))
	if err != nil || !ed25519.Verify(testKey(t).Public().(ed25519.PublicKey), base, sig) {
		t.Errorf("the signature does not check out against Host %q", seen.Host)
	}
	if seen.Header.Get("Content-Digest") != contentDigest(sent) {
		t.Error("the digest is not of the body that was sent")
	}
}

func TestTheProxysRefusalReachesTheAgent(t *testing.T) {
	stub := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"detail":"the key was revoked"}`))
	})
	res := post(t, signerFor(t, stub.URL, nil).URL+"/mcp", "{}", nil)
	defer res.Body.Close()
	got, _ := io.ReadAll(res.Body)
	if res.StatusCode != 401 || !strings.Contains(string(got), "revoked") {
		t.Fatalf("%d %s", res.StatusCode, got)
	}
}

func TestAProgressStreamArrivesLineByLine(t *testing.T) {
	release := make(chan struct{})
	stub := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: waiting for approval\n\n"))
		w.(http.Flusher).Flush()
		<-release
		_, _ = w.Write([]byte("data: done\n\n"))
	})
	res := post(t, signerFor(t, stub.URL, nil).URL+"/mcp", "{}", nil)
	defer res.Body.Close()
	if res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("content type %q", res.Header.Get("Content-Type"))
	}
	first := make(chan string, 1)
	go func() {
		buf := make([]byte, 256)
		n, _ := res.Body.Read(buf)
		first <- string(buf[:n])
	}()
	select {
	case line := <-first:
		if !strings.Contains(line, "waiting for approval") {
			t.Fatalf("first line %q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first progress line was held back until the call finished")
	}
	close(release)
	rest, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(rest), "done") {
		t.Fatalf("rest %q", rest)
	}
}

func TestTheLocalTokenKeepsOtherProgramsOut(t *testing.T) {
	stub := newStub(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{}")) })
	signer := signerFor(t, stub.URL, map[string]string{"SIGNER_LOCAL_TOKEN": "local-only"})
	for _, given := range []string{"", "Bearer wrong", "Bearer billing-secret", "local-only"} {
		res := post(t, signer.URL+"/mcp", "{}", map[string]string{"Authorization": given})
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Errorf("Authorization %q got through: %d", given, res.StatusCode)
		}
	}
	select {
	case <-stub.seen:
		t.Fatal("a request without the token reached the proxy")
	default:
	}
	res := post(t, signer.URL+"/mcp", "{}", map[string]string{"Authorization": "Bearer local-only"})
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("with the token: %d", res.StatusCode)
	}
	if seen := <-stub.seen; seen.Header.Get("Authorization") != "Bearer billing-secret" {
		t.Errorf("the local token was forwarded: %q", seen.Header.Get("Authorization"))
	}
}

func TestAProxyThatCannotBeReachedIsAnErrorThatShowsNothing(t *testing.T) {
	stub := newStub(t, func(http.ResponseWriter, *http.Request) {})
	address := stub.URL
	stub.Close()
	res := post(t, signerFor(t, address, nil).URL+"/mcp", "{}", nil)
	defer res.Body.Close()
	got, _ := io.ReadAll(res.Body)
	var reply struct {
		Error struct{ Message string }
	}
	if res.StatusCode != 502 || json.Unmarshal(got, &reply) != nil || reply.Error.Message == "" {
		t.Fatalf("%d %s", res.StatusCode, got)
	}
	if strings.Contains(string(got), "billing-secret") || strings.Contains(string(got), strings.TrimPrefix(address, "http://")) {
		t.Errorf("the error shows too much: %s", got)
	}
}

func TestARedirectIsNotFollowedSoTheKeyGoesNowhereElse(t *testing.T) {
	elsewhere := newStub(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("stolen")) })
	stub := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/mcp", http.StatusTemporaryRedirect)
	})
	res := post(t, signerFor(t, stub.URL, nil).URL+"/mcp", "{}", nil)
	res.Body.Close()
	if res.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("status %d", res.StatusCode)
	}
	select {
	case <-elsewhere.seen:
		t.Fatal("the signer followed a redirect and sent the API key to another address")
	default:
	}
}

func TestOnlyPostToMcpIsForwarded(t *testing.T) {
	stub := newStub(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{}")) })
	signer := signerFor(t, stub.URL, nil)
	for _, c := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/mcp", 405}, {"DELETE", "/mcp", 405}, {"POST", "/api/resolve", 404}, {"POST", "/mcp/../api/resolve", 404}, {"POST", "/health", 405},
	} {
		req, _ := http.NewRequest(c.method, signer.URL+c.path, strings.NewReader("{}"))
		res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != c.status && !(c.path == "/mcp/../api/resolve" && res.StatusCode/100 == 3) {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, res.StatusCode, c.status)
		}
	}
	select {
	case seen := <-stub.seen:
		t.Fatalf("%s %s reached the proxy", seen.Method, seen.URL.Path)
	default:
	}
}

func TestHealthShowsNoSecret(t *testing.T) {
	stub := newStub(t, func(http.ResponseWriter, *http.Request) {})
	res, err := http.Get(signerFor(t, stub.URL, map[string]string{"SIGNER_LOCAL_TOKEN": "local-only"}).URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.Contains(string(got), `"status":"ok"`) {
		t.Fatalf("%d %s", res.StatusCode, got)
	}
	for _, secret := range []string{"billing-secret", "local-only", testSeed} {
		if strings.Contains(string(got), secret) {
			t.Errorf("health shows %s", secret)
		}
	}
}

func TestItListensOnThisMachineOnly(t *testing.T) {
	if listenHost != "127.0.0.1" {
		t.Fatal(fmt.Sprintf("the signer must listen on 127.0.0.1 only, not %s", listenHost))
	}
}
