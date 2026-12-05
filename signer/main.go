// The AgentEscrow local signer as one program with nothing to install.
//
// It does the same job as `python -m proxy.signer`: an agent that cannot sign its own
// requests points at this program, which adds the agent's API key and a fresh signature
// (HTTP Message Signatures, RFC 9421, Ed25519) and passes the proxy's answer back as it
// arrives, including the progress stream of a held call.
//
//	agent  ->  http://127.0.0.1:4010/mcp  (this signer)  ->  https://escrow.example.com/mcp
//
//	ESCROW_URL                 where the proxy is, e.g. https://escrow.example.com
//	ESCROW_AGENT_KEY           the agent's API key
//	ESCROW_AGENT_SIGNING_KEY   path to the agent's private key
//	ESCROW_AGENT_KEYID         the key id shown when the key was registered
//	SIGNER_PORT                port to listen on (default 4010)
//	SIGNER_LOCAL_TOKEN         optional: require `Authorization: Bearer <this>` from the agent
//
// It listens on 127.0.0.1 only, and that cannot be changed: whatever can reach this port
// can act as the agent. It refuses to send the API key over plain http to another machine.
// It uses the Go standard library only.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	listenHost = "127.0.0.1"
	label      = "sig1"
	covered    = `("@method" "@authority" "@path" "content-digest")`
	lifetime   = 120
	// A JSON-RPC request is small. This stops a runaway client from filling memory.
	maxBody = 32 << 20
)

var (
	keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9:._-]{4,100}$`)
	localHosts   = map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true}
	// Copied from the agent's request. Its Authorization header is never forwarded: the
	// API key comes from this signer's own settings.
	requestHeaders  = []string{"Content-Type", "Accept", "Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-Id"}
	responseHeaders = []string{"Content-Type", "Mcp-Session-Id", "Cache-Control"}
)

type config struct {
	url        string // the proxy's /mcp address
	authority  string
	path       string
	apiKey     string
	key        ed25519.PrivateKey
	keyID      string
	localToken string
}

func loadConfig(env func(string) string) (*config, error) {
	get := func(name string) string { return strings.TrimSpace(env(name)) }
	base := strings.TrimRight(get("ESCROW_URL"), "/")
	if base == "" {
		return nil, errors.New("ESCROW_URL is not set: the address of the proxy, e.g. https://escrow.example.com")
	}
	if !strings.HasSuffix(base, "/mcp") {
		base += "/mcp"
	}
	target, err := url.Parse(base)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" {
		return nil, errors.New("ESCROW_URL must be an http or https address")
	}
	if target.User != nil || target.RawQuery != "" || target.Fragment != "" {
		return nil, errors.New("ESCROW_URL must be the plain address of the proxy, with no user name, ? or #")
	}
	if target.Scheme == "http" && !localHosts[strings.ToLower(target.Hostname())] {
		return nil, errors.New("ESCROW_URL is plain http to another machine. The API key would cross the network unprotected: use https.")
	}
	apiKey := get("ESCROW_AGENT_KEY")
	if apiKey == "" {
		return nil, errors.New("ESCROW_AGENT_KEY is not set: the agent's API key")
	}
	keyPath, keyID := get("ESCROW_AGENT_SIGNING_KEY"), get("ESCROW_AGENT_KEYID")
	if keyPath == "" || keyID == "" {
		return nil, errors.New("ESCROW_AGENT_SIGNING_KEY (path to the private key) and ESCROW_AGENT_KEYID are both needed")
	}
	if !keyIDPattern.MatchString(keyID) {
		return nil, errors.New("ESCROW_AGENT_KEYID is not a key id: copy the one shown when the key was registered")
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		return nil, fmt.Errorf("cannot read the signing key at %s: %v", keyPath, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%s is not a private key in PEM form", keyPath)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s is not a private key in PEM form", keyPath)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an Ed25519 private key", keyPath)
	}
	return &config{
		url:        target.String(),
		authority:  strings.ToLower(target.Host),
		path:       target.Path,
		apiKey:     apiKey,
		key:        key,
		keyID:      keyID,
		localToken: get("SIGNER_LOCAL_TOKEN"),
	}, nil
}

func contentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

func signatureParams(created, expires int64, keyID, nonce string) string {
	return fmt.Sprintf(`%s;created=%d;expires=%d;keyid="%s";nonce="%s";alg="ed25519";tag="agent-escrow"`,
		covered, created, expires, keyID, nonce)
}

func signatureBase(method, authority, path, digest, params string) []byte {
	if i := strings.Index(path, "?"); i >= 0 {
		path = path[:i]
	}
	return []byte(strings.Join([]string{
		`"@method": ` + strings.ToUpper(method),
		`"@authority": ` + strings.ToLower(authority),
		`"@path": ` + path,
		`"content-digest": ` + digest,
		`"@signature-params": ` + params,
	}, "\n"))
}

// signRequest returns the three headers that prove the request came from the agent.
func signRequest(key ed25519.PrivateKey, keyID, method, authority, path string, body []byte, created int64, nonce string) map[string]string {
	digest := contentDigest(body)
	params := signatureParams(created, created+lifetime, keyID, nonce)
	signature := ed25519.Sign(key, signatureBase(method, authority, path, digest, params))
	return map[string]string{
		"Content-Digest":  digest,
		"Signature-Input": label + "=" + params,
		"Signature":       label + "=:" + base64.StdEncoding.EncodeToString(signature) + ":",
	}
}

func newNonce() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func rpcError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32000, "message": message},
	})
}

func newHandler(cfg *config, client *http.Client) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			rpcError(w, http.StatusMethodNotAllowed, "Use GET.")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "forwarding_to": cfg.authority, "keyid": cfg.keyID})
	})
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			rpcError(w, http.StatusMethodNotAllowed, "The signer forwards POST only.")
			return
		}
		if cfg.localToken != "" {
			given := []byte(r.Header.Get("Authorization"))
			if subtle.ConstantTimeCompare(given, []byte("Bearer "+cfg.localToken)) != 1 {
				rpcError(w, http.StatusUnauthorized, "The signer needs its local token: Authorization: Bearer <SIGNER_LOCAL_TOKEN>.")
				return
			}
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			rpcError(w, http.StatusRequestEntityTooLarge, "The request is too large for the signer.")
			return
		}
		nonce, err := newNonce()
		if err != nil {
			rpcError(w, http.StatusInternalServerError, "The signer could not make a one-time number.")
			return
		}
		// The agent hanging up cancels the forwarded request, so a held call it stopped
		// waiting for is rejected by the proxy rather than left open.
		out, err := http.NewRequestWithContext(r.Context(), http.MethodPost, cfg.url, bytes.NewReader(body))
		if err != nil {
			rpcError(w, http.StatusBadGateway, "The signer could not build the request.")
			return
		}
		for _, name := range requestHeaders {
			if value := r.Header.Get(name); value != "" {
				out.Header.Set(name, value)
			}
		}
		out.Header.Set("Authorization", "Bearer "+cfg.apiKey)
		for name, value := range signRequest(cfg.key, cfg.keyID, http.MethodPost, cfg.authority, cfg.path, body, time.Now().Unix(), nonce) {
			out.Header.Set(name, value)
		}
		reply, err := client.Do(out)
		if err != nil {
			// The error text can hold the address; say only that it failed.
			rpcError(w, http.StatusBadGateway, "The signer could not reach the proxy.")
			return
		}
		defer reply.Body.Close()
		for _, name := range responseHeaders {
			if value := reply.Header.Get(name); value != "" {
				w.Header().Set(name, value)
			}
		}
		w.WriteHeader(reply.StatusCode)
		flusher, _ := w.(http.Flusher)
		buf := make([]byte, 8192)
		for {
			n, readErr := reply.Body.Read(buf)
			if n > 0 {
				if _, writeErr := w.Write(buf[:n]); writeErr != nil {
					return
				}
				if flusher != nil {
					flusher.Flush() // each progress line goes to the agent as it arrives
				}
			}
			if readErr != nil {
				return
			}
		}
	})
	return mux
}

// newClient has no overall timeout: a held call stays open until a person decides.
// It never follows a redirect, so the API key cannot be sent anywhere but ESCROW_URL.
func newClient() *http.Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: 0,
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func run() int {
	if len(os.Args) > 1 {
		fmt.Fprintln(os.Stderr, "escrow-signer takes no arguments. Set ESCROW_URL, ESCROW_AGENT_KEY, ESCROW_AGENT_SIGNING_KEY and ESCROW_AGENT_KEYID, then run it.")
		if os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
			return 0
		}
		return 2
	}
	cfg, err := loadConfig(os.Getenv)
	port := 4010
	if err == nil && strings.TrimSpace(os.Getenv("SIGNER_PORT")) != "" {
		port, err = strconv.Atoi(strings.TrimSpace(os.Getenv("SIGNER_PORT")))
		if err != nil || port < 1 || port > 65535 {
			err = errors.New("SIGNER_PORT must be a port number")
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "The signer cannot start: %v\n", err)
		return 1
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(listenHost, strconv.Itoa(port)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "The signer cannot start: port %d is not free.\n", port)
		return 1
	}
	server := &http.Server{Handler: newHandler(cfg, newClient()), ReadHeaderTimeout: 10 * time.Second}
	fmt.Fprintf(os.Stderr, "signing for key %s; agent address: http://%s:%d/mcp\n", cfg.keyID, listenHost, port)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case <-stop:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(ctx) != nil {
			_ = server.Close() // held calls are cut; the proxy rejects them
		}
		return 0
	case err := <-done:
		fmt.Fprintf(os.Stderr, "The signer stopped: %v\n", err)
		return 1
	}
}

func main() { os.Exit(run()) }
