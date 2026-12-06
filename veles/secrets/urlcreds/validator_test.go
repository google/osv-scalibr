// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package urlcreds_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/urlcreds"
	"github.com/google/osv-scalibr/veles/velestest"
	"golang.org/x/crypto/ssh"
)

func TestAcceptValidator(t *testing.T) {
	velestest.AcceptValidator(
		t,
		urlcreds.NewValidator(),
		velestest.WithMalformedSecrets(urlcreds.Credentials{FullURL: ":::not-a-valid-url"}),
		velestest.WithTrueNegatives(urlcreds.Credentials{FullURL: "http://admin:pass@domain.com/resource"}),
		velestest.WithBrokenTransport(func(v *urlcreds.Validator) { v.Client = velestest.BrokenClient }),
		velestest.WithoutOnline[urlcreds.Credentials](),
	)
}

func TestValidator(t *testing.T) {
	basicAuthHTTPSvr := mockBasicAuthHTTPServer(t, "admin", "pass")
	digestHTTPSvr := mockDigestHTTPServer(t, "admin", "pass", false)
	digestHTTPSvrWithCookies := mockDigestHTTPServer(t, "admin", "pass", true)
	ftpAddr := mockFTPServer(t, "user", "pass")
	sftpAddr := mockSSHServer(t, "sshuser", "sshpass")

	cases := []struct {
		name string
		url  string
		want veles.ValidationStatus
	}{
		// HTTP Tests
		{
			name: "http_valid",
			url:  fmt.Sprintf("http://admin:pass@%s/resource", basicAuthHTTPSvr.Listener.Addr().String()),
			want: veles.ValidationValid,
		},
		{
			name: "http_invalid",
			url:  fmt.Sprintf("http://admin:wrong@%s/resource", basicAuthHTTPSvr.Listener.Addr().String()),
			want: veles.ValidationInvalid,
		},
		{
			name: "http_valid_digest",
			url:  fmt.Sprintf("http://admin:pass@%s/resource", digestHTTPSvr.Listener.Addr().String()),
			want: veles.ValidationValid,
		},
		{
			name: "http_invalid_digest",
			url:  fmt.Sprintf("http://admin:wrong@%s/resource", digestHTTPSvr.Listener.Addr().String()),
			want: veles.ValidationInvalid,
		},
		{
			name: "http_valid_digest_with_set_cookie",
			url:  fmt.Sprintf("http://admin:pass@%s/resource", digestHTTPSvrWithCookies.Listener.Addr().String()),
			want: veles.ValidationValid,
		},
		{
			name: "http_invalid_digest_with_set_cookie",
			url:  fmt.Sprintf("http://admin:wrong@%s/resource", digestHTTPSvrWithCookies.Listener.Addr().String()),
			want: veles.ValidationInvalid,
		},
		// FTP Tests
		{
			name: "ftp_valid",
			url:  fmt.Sprintf("ftp://user:pass@%s/files", ftpAddr),
			want: veles.ValidationValid,
		},
		{
			name: "ftp_invalid",
			url:  fmt.Sprintf("ftp://user:wrong@%s/files", ftpAddr),
			want: veles.ValidationInvalid,
		},
		// SFTP Tests
		{
			name: "sftp_valid",
			url:  "sftp://sshuser:sshpass@" + sftpAddr,
			want: veles.ValidationValid,
		},
		{
			name: "sftp_invalid",
			url:  "sftp://sshuser:wrong@" + sftpAddr,
			want: veles.ValidationInvalid,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			v := urlcreds.NewValidator()
			got, err := v.Validate(t.Context(), urlcreds.Credentials{FullURL: tt.url})

			if err != nil {
				t.Fatalf("Validate(): %v", err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("Validate() diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestValidatorFTPRejectsLineBreaks(t *testing.T) {
	cases := []struct {
		name string
		user string
		pass string
	}{
		{name: "username_cr", user: "sensitive%0DNOOP", pass: "sensitive"},
		{name: "username_lf", user: "sensitive%0ANOOP", pass: "sensitive"},
		{name: "username_crlf", user: "sensitive%0D%0ANOOP", pass: "sensitive"},
		{name: "password_cr", user: "sensitive", pass: "sensitive%0DNOOP"},
		{name: "password_lf", user: "sensitive", pass: "sensitive%0ANOOP"},
		{name: "password_crlf", user: "sensitive", pass: "sensitive%0D%0ANOOP"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { l.Close() })
			connected := make(chan bool, 1)
			go func() {
				conn, err := l.Accept()
				if err != nil {
					connected <- false
					return
				}
				conn.Close()
				connected <- true
			}()

			v := urlcreds.NewValidator()
			got, err := v.Validate(t.Context(), urlcreds.Credentials{
				FullURL: fmt.Sprintf("ftp://%s:%s@%s/files", tc.user, tc.pass, l.Addr()),
			})
			l.Close()
			if <-connected {
				t.Error("Validate() connected despite line breaks in credentials")
			}
			if got != veles.ValidationFailed {
				t.Errorf("Validate() status = %v, want %v", got, veles.ValidationFailed)
			}
			if err == nil {
				t.Error("Validate() returned no error for line breaks in credentials")
			} else if strings.Contains(err.Error(), "sensitive") {
				t.Error("Validate() error exposed credentials")
			}
		})
	}
}

func TestValidatorFTPEncodedCredentials(t *testing.T) {
	addr := mockFTPServer(t, "user@name", "pass:%word")
	u := &url.URL{
		Scheme: "ftp",
		Host:   addr,
		User:   url.UserPassword("user@name", "pass:%word"),
	}
	v := urlcreds.NewValidator()
	got, err := v.Validate(t.Context(), urlcreds.Credentials{FullURL: u.String()})
	if err != nil {
		t.Fatalf("Validate(): %v", err)
	}
	if got != veles.ValidationValid {
		t.Errorf("Validate() status = %v, want %v", got, veles.ValidationValid)
	}
}

func mockFTPServer(t *testing.T, validUser, validPass string) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { l.Close() })

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return // Listener closed by t.Cleanup
			}
			go func(c net.Conn) {
				tc := textproto.NewConn(c)
				defer tc.Close()

				_ = tc.PrintfLine("220 Welcome")

				var user string

				for {
					line, err := tc.ReadLine()
					if err != nil {
						return
					}

					parts := strings.SplitN(strings.TrimSpace(line), " ", 2)
					cmd := strings.ToUpper(parts[0])
					arg := ""
					if len(parts) > 1 {
						arg = parts[1]
					}

					switch cmd {
					case "USER":
						user = arg
						_ = tc.PrintfLine("331 Password required")
					case "PASS":
						if user == validUser && arg == validPass {
							_ = tc.PrintfLine("230 Logged in")
						} else {
							_ = tc.PrintfLine("530 Login incorrect")
						}
					case "QUIT":
						_ = tc.PrintfLine("221 Goodbye")
						return
					default:
						_ = tc.PrintfLine("502 Command not implemented")
					}
				}
			}(conn)
		}
	}()
	return l.Addr().String()
}

func mockSSHServer(t *testing.T, validUser, validPass string) string {
	t.Helper()
	config := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == validUser && string(pass) == validPass {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config.AddHostKey(signer)

	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				// Perform the SSH handshake
				sConn, _, _, err := ssh.NewServerConn(c, config)
				if err == nil {
					sConn.Close()
				}
			}(conn)
		}
	}()
	return l.Addr().String()
}

func mockBasicAuthHTTPServer(t *testing.T, validUser, validPass string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || !(u == validUser && p == validPass) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(func() { server.Close() })
	return server
}

// mockDigestHTTPServer creates a test server that enforces Digest Authentication.
func mockDigestHTTPServer(t *testing.T, validUser, validPass string, testCookies bool) *httptest.Server {
	t.Helper()

	sha256Sum := func(text string) string {
		hash := sha256.Sum256([]byte(text))
		return hex.EncodeToString(hash[:])
	}

	const (
		realm     = "test-realm"
		nonce     = "test-nonce"
		qop       = "auth"
		algorithm = "SHA-256"
	)

	const (
		cookieName  = "test-cookie"
		cookieValue = "test-cookie-value"
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")

		// If no Authorization header, send the Challenge (401)
		if authHeader == "" {
			w.Header().Set(
				"WWW-Authenticate", fmt.Sprintf(
					`Digest realm=%q, nonce=%q, algorithm=%s, qop=%q`,
					realm, nonce, algorithm, qop,
				),
			)
			if testCookies {
				http.SetCookie(w, &http.Cookie{
					Name:  cookieName,
					Value: cookieValue,
					Path:  "/",
				})
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		// If  enabled check that the client uses the given cookies
		if testCookies {
			c, err := r.Cookie(cookieName)
			if err != nil || c.Value != cookieValue {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}

		// Parse the parameter
		content, ok := strings.CutPrefix(authHeader, "Digest ")
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		params := make(map[string]string)
		for pair := range strings.SplitSeq(content, ",") {
			if k, v, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
				params[k] = strings.Trim(v, `"`)
			}
		}

		// Handle login
		if params["username"] != validUser || params["realm"] != realm || params["nonce"] != nonce {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		ha1 := sha256Sum(fmt.Sprintf("%s:%s:%s", validUser, realm, validPass))
		ha2 := sha256Sum(fmt.Sprintf("%s:%s", r.Method, params["uri"]))

		expectedResponse := sha256Sum(fmt.Sprintf("%s:%s:%s:%s:%s:%s",
			ha1, nonce, params["nc"], params["cnonce"], params["qop"], ha2))

		if params["response"] != expectedResponse {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	t.Cleanup(server.Close)
	return server
}

func TestAcceptAMQPValidator(t *testing.T) {
	velestest.AcceptValidator(
		t,
		urlcreds.NewValidator(),
		velestest.WithTrueNegatives(urlcreds.Credentials{FullURL: "amqp://user:wrong@127.0.0.1:5672/"}),
		velestest.WithMalformedSecrets(
			urlcreds.Credentials{FullURL: "amqp://user@localhost/"},
			urlcreds.Credentials{FullURL: "amqps://:password@localhost/"},
			urlcreds.Credentials{FullURL: "amqp://user:password@localhost:99999/"},
			urlcreds.Credentials{FullURL: "amqp://user:password@localhost/vhost/extra"},
		),
		velestest.WithBrokenTransport(func(v *urlcreds.Validator) {
			v.DialContext = func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("simulated connection failure")
			}
		}),
		velestest.WithoutOnline[urlcreds.Credentials](),
	)
}

func TestAMQPValidatorHandshake(t *testing.T) {
	for _, tc := range []struct {
		name     string
		user     string
		password string
		vhost    string
		code     uint16
		want     veles.ValidationStatus
	}{
		{name: "valid", user: "user@name", password: "pass:word", vhost: "v/host", want: veles.ValidationValid},
		{name: "invalid_403", user: "user@name", password: "wrong", vhost: "v/host", code: 403, want: veles.ValidationInvalid},
		{name: "invalid_530", user: "user@name", password: "wrong", vhost: "v/host", code: 530, want: veles.ValidationInvalid},
		{name: "server_error_500", user: "user@name", password: "pass:word", vhost: "v/host", code: 500, want: veles.ValidationFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, result := mockAMQPServer(t, tc.code)
			u := &url.URL{Scheme: "amqp", Host: addr, User: url.UserPassword(tc.user, tc.password), Path: "/" + tc.vhost, RawPath: "/v%2Fhost"}
			got, err := urlcreds.NewValidator().Validate(t.Context(), urlcreds.Credentials{FullURL: u.String()})
			if got != tc.want {
				t.Errorf("Validate() status = %v, want %v", got, tc.want)
			}
			if (err != nil) != (tc.want == veles.ValidationFailed) {
				t.Errorf("Validate() error = %v, status = %v", err, tc.want)
			}
			if serverErr := <-result; serverErr != nil {
				t.Errorf("mock AMQP server: %v", serverErr)
			}
		})
	}
}

func TestAMQPValidatorEncodedHost(t *testing.T) {
	addr, result := mockAMQPServer(t, 0)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	secret := urlcreds.Credentials{FullURL: "amqp://user%40name:pass%3Aword@%31%32%37.0.0.1:" + port + "/v%2Fhost"}
	got, err := urlcreds.NewValidator().Validate(t.Context(), secret)
	if got != veles.ValidationValid || err != nil {
		t.Errorf("Validate() = (%v, %v), want ValidationValid and nil", got, err)
	}
	select {
	case serverErr := <-result:
		if serverErr != nil {
			t.Errorf("mock AMQP server: %v", serverErr)
		}
	case <-time.After(3 * time.Second):
		t.Error("mock AMQP server did not receive a connection")
	}
}

func TestAMQPValidatorCancellationDuringHandshake(t *testing.T) {
	started := make(chan struct{})
	closed := make(chan struct{})
	v := &urlcreds.Validator{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer close(closed)
			defer server.Close()
			var header [8]byte
			if _, err := io.ReadFull(server, header[:]); err != nil {
				return
			}
			close(started)
			_, _ = io.Copy(io.Discard, server)
		}()
		return client, nil
	}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan struct {
		status veles.ValidationStatus
		err    error
	}, 1)
	go func() {
		status, err := v.Validate(ctx, urlcreds.Credentials{FullURL: "amqp://user:password@localhost/"})
		result <- struct {
			status veles.ValidationStatus
			err    error
		}{status, err}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("AMQP handshake did not start")
	}
	cancel()
	select {
	case got := <-result:
		if got.status != veles.ValidationFailed || !errors.Is(got.err, context.Canceled) {
			t.Errorf("Validate() = (%v, %v), want ValidationFailed and context.Canceled", got.status, got.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Validate() did not return after cancellation")
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Error("transport remained open after cancellation")
	}
}

func TestAMQPSValidatorVerifiedTLS(t *testing.T) {
	tlsFixture := httptest.NewTLSServer(nil)
	cert := tlsFixture.TLS.Certificates[0]
	tlsFixture.Close()
	certFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			result <- err
			return
		}
		server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		result <- serveAMQP(server, 0)
	}()
	u := &url.URL{Scheme: "amqps", Host: listener.Addr().String(), User: url.UserPassword("user@name", "pass:word"), Path: "/v/host", RawPath: "/v%2Fhost"}
	q := u.Query()
	q.Set("cacertfile", certFile)
	u.RawQuery = q.Encode()
	got, err := urlcreds.NewValidator().Validate(t.Context(), urlcreds.Credentials{FullURL: u.String()})
	if got != veles.ValidationValid || err != nil {
		t.Errorf("Validate() = (%v, %v), want ValidationValid and nil", got, err)
	}
	if serverErr := <-result; serverErr != nil {
		t.Errorf("mock AMQPS server: %v", serverErr)
	}
}

func TestAMQPSValidatorTLSFailure(t *testing.T) {
	addr, result := mockAMQPServer(t, 0)
	v := urlcreds.NewValidator()
	got, err := v.Validate(t.Context(), urlcreds.Credentials{FullURL: "amqps://user:password@" + addr + "/"})
	if got != veles.ValidationFailed || err == nil {
		t.Errorf("Validate() = (%v, %v), want ValidationFailed and an error", got, err)
	}
	if serverErr := <-result; serverErr == nil {
		t.Error("mock AMQP server unexpectedly received an AMQP header over TLS")
	}
}

func mockAMQPServer(t *testing.T, code uint16) (string, <-chan error) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			result <- err
			return
		}
		result <- serveAMQP(conn, code)
	}()
	return listener.Addr().String(), result
}

func serveAMQP(conn net.Conn, code uint16) error {
	header := make([]byte, 8)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	if !bytes.Equal(header, []byte{'A', 'M', 'Q', 'P', 0, 0, 9, 1}) {
		return errors.New("unexpected protocol header")
	}
	start := []byte{0, 9, 0, 0, 0, 0, 0, 0, 0, 5, 'P', 'L', 'A', 'I', 'N', 0, 0, 0, 5, 'e', 'n', '_', 'U', 'S'}
	if err := writeAMQPMethod(conn, 10, start); err != nil {
		return err
	}
	startOK, err := readAMQPMethod(conn, 11)
	if err != nil {
		return err
	}
	if !bytes.Contains(startOK, []byte("\x00user@name\x00")) {
		return errors.New("incorrect username in SASL response")
	}
	if code != 0 {
		if (code == 403 || code == 530) && !bytes.Contains(startOK, []byte("\x00wrong")) {
			return errors.New("incorrect password in SASL response")
		}
		body := []byte{byte(code >> 8), byte(code), 0, 0, 0, 0, 0}
		if err := writeAMQPMethod(conn, 50, body); err != nil {
			return err
		}
		_, err := readAMQPMethod(conn, 51)
		return err
	}
	if !bytes.Contains(startOK, []byte("\x00pass:word")) {
		return errors.New("incorrect password in SASL response")
	}
	if err := writeAMQPMethod(conn, 30, []byte{0, 0, 0, 2, 0, 0, 0, 0}); err != nil {
		return err
	}
	if _, err := readAMQPMethod(conn, 31); err != nil {
		return err
	}
	open, err := readAMQPMethod(conn, 40)
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(open, []byte("\x06v/host")) {
		return errors.New("incorrect virtual host")
	}
	return writeAMQPMethod(conn, 41, []byte{0})
}

func writeAMQPMethod(w io.Writer, method uint16, body []byte) error {
	payload := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(payload, 10)
	binary.BigEndian.PutUint16(payload[2:], method)
	copy(payload[4:], body)
	frame := make([]byte, 7+len(payload)+1)
	frame[0] = 1
	binary.BigEndian.PutUint32(frame[3:], uint32(len(payload)))
	copy(frame[7:], payload)
	frame[len(frame)-1] = 0xce
	_, err := w.Write(frame)
	return err
}

func readAMQPMethod(r io.Reader, method uint16) ([]byte, error) {
	var header [7]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[3:])
	if header[0] != 1 || binary.BigEndian.Uint16(header[1:]) != 0 || size < 4 || size > 1<<20 {
		return nil, errors.New("invalid method frame")
	}
	payload := make([]byte, size+1)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	if payload[size] != 0xce || binary.BigEndian.Uint16(payload) != 10 || binary.BigEndian.Uint16(payload[2:]) != method {
		return nil, fmt.Errorf("unexpected AMQP method, want 10.%d", method)
	}
	return payload[4:size], nil
}

func TestAMQPValidatorDoesNotExposeCredentials(t *testing.T) {
	v := &urlcreds.Validator{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial failed")
	}}
	_, err := v.Validate(t.Context(), urlcreds.Credentials{FullURL: "amqp://sensitiveuser:sensitivepassword@localhost/"})
	if err == nil {
		t.Fatal("Validate() returned nil error")
	}
	if strings.Contains(err.Error(), "sensitiveuser") || strings.Contains(err.Error(), "sensitivepassword") {
		t.Error("Validate() error exposed credentials")
	}
}
