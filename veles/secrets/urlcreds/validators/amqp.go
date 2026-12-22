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

package validators

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/osv-scalibr/veles"
	amqp "github.com/rabbitmq/amqp091-go"
)

const (
	defaultAMQPLocale    = "en_US"
	defaultAMQPHeartbeat = 10 * time.Second
	defaultAMQPFrameSize = 131072
)

// AMQPValidator validates credentials by connecting to an AMQP broker.
type AMQPValidator struct {
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	TLSConfig   *tls.Config
}

type amqpTransport struct {
	net.Conn

	mu             sync.Mutex
	readSinceWrite int
	eof            bool
	err            error
}

func (c *amqpTransport) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.readSinceWrite += n
	if err != nil {
		if errors.Is(err, io.EOF) {
			c.eof = true
		} else if c.err == nil {
			c.err = err
		}
	}
	c.mu.Unlock()
	return n, err
}

func (c *amqpTransport) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.readSinceWrite = 0
	c.eof = false
	c.mu.Unlock()
	n, err := c.Conn.Write(p)
	if err != nil {
		c.mu.Lock()
		if c.err == nil {
			c.err = err
		}
		c.mu.Unlock()
	}
	return n, err
}

// closedCleanly reports whether the peer closed the connection cleanly with an
// immediate io.EOF after the client's last write, with no partial frame bytes
// or other transport I/O errors.
func (c *amqpTransport) closedCleanly() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.eof && c.err == nil && c.readSinceWrite == 0
}

func (v *AMQPValidator) tlsConfig(serverName string) *tls.Config {
	var cfg *tls.Config
	if v.TLSConfig != nil {
		cfg = v.TLSConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if cfg.ServerName == "" {
		cfg.ServerName = serverName
	}
	return cfg
}

// Validate checks whether the AMQP broker accepts the credentials in u.
// It checks the URL before calling amqp.ParseURI because ParseURI supplies
// default credentials and a default host, and accepts multi-segment paths.
// Validate requires explicit credentials and a host, and at most one vhost
// path segment. It then connects to the broker to check the credentials.
func (v *AMQPValidator) Validate(ctx context.Context, u *url.URL) (veles.ValidationStatus, error) {
	if u == nil || u.User == nil || u.User.Username() == "" || u.Hostname() == "" || u.Opaque != "" || u.Fragment != "" {
		return veles.ValidationFailed, errors.New("invalid AMQP URL")
	}
	password, ok := u.User.Password()
	if !ok || strings.ContainsRune(u.User.Username(), 0) || strings.ContainsRune(password, 0) {
		return veles.ValidationFailed, errors.New("invalid AMQP credentials")
	}
	path := u.EscapedPath()
	if path != "" && (!strings.HasPrefix(path, "/") || strings.Contains(path[1:], "/") || len(u.Path[1:]) > 255) {
		return veles.ValidationFailed, errors.New("invalid AMQP vhost")
	}
	if strings.HasSuffix(u.Host, ":") {
		return veles.ValidationFailed, errors.New("invalid AMQP host")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return veles.ValidationFailed, errors.New("invalid AMQP port")
		}
	}
	uri := *u
	uri.Scheme = strings.ToLower(uri.Scheme)
	if uri.Scheme != "amqp" && uri.Scheme != "amqps" {
		return veles.ValidationFailed, errors.New("invalid AMQP scheme")
	}
	// Strip query parameters so untrusted URLs cannot set amqp091-go file/TLS/SASL options.
	uri.RawQuery = ""
	uri.ForceQuery = false
	parsedURI, err := amqp.ParseURI(uri.String())
	if err != nil {
		return veles.ValidationFailed, errors.New("invalid AMQP URL")
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dial := v.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	addr := net.JoinHostPort(parsedURI.Host, strconv.Itoa(parsedURI.Port))
	rawConn, err := dial(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return veles.ValidationFailed, fmt.Errorf("AMQP connection: %w", ctx.Err())
		}
		return veles.ValidationFailed, errors.New("AMQP connection or handshake failed")
	}
	if rawConn == nil {
		return veles.ValidationFailed, errors.New("AMQP dial returned no connection")
	}
	defer rawConn.Close()

	deadline, _ := ctx.Deadline()
	if err := rawConn.SetDeadline(deadline); err != nil {
		return veles.ValidationFailed, errors.New("AMQP connection or handshake failed")
	}
	stop := context.AfterFunc(ctx, func() { rawConn.Close() })
	defer stop()

	conn := rawConn
	if parsedURI.Scheme == "amqps" {
		tlsConn := tls.Client(rawConn, v.tlsConfig(parsedURI.Host))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			if ctx.Err() != nil {
				return veles.ValidationFailed, fmt.Errorf("AMQP connection: %w", ctx.Err())
			}
			return veles.ValidationFailed, errors.New("AMQP connection or handshake failed")
		}
		conn = tlsConn
	}

	transport := &amqpTransport{Conn: conn}
	config := amqp.Config{
		SASL: []amqp.Authentication{
			&amqp.PlainAuth{
				Username: parsedURI.Username,
				Password: parsedURI.Password,
			},
		},
		Vhost:     parsedURI.Vhost,
		Locale:    defaultAMQPLocale,
		Heartbeat: defaultAMQPHeartbeat,
		FrameSize: defaultAMQPFrameSize,
	}
	amqpConn, err := amqp.Open(transport, config)
	if err != nil {
		if ctx.Err() != nil {
			return veles.ValidationFailed, fmt.Errorf("AMQP connection: %w", ctx.Err())
		}
		var protocolErr *amqp.Error
		if errors.Is(err, amqp.ErrSASL) {
			return veles.ValidationFailed, errors.New("AMQP SASL mechanism negotiation failed")
		}
		if errors.Is(err, amqp.ErrCredentials) || errors.Is(err, amqp.ErrVhost) {
			if transport.closedCleanly() {
				return veles.ValidationInvalid, nil
			}
			return veles.ValidationFailed, errors.New("AMQP connection or handshake failed")
		}
		if errors.As(err, &protocolErr) && (protocolErr.Code == amqp.AccessRefused || protocolErr.Code == amqp.NotAllowed) {
			return veles.ValidationInvalid, nil
		}
		return veles.ValidationFailed, errors.New("AMQP connection or handshake failed")
	}
	transport.Close()
	amqpConn.Close()
	return veles.ValidationValid, nil
}
