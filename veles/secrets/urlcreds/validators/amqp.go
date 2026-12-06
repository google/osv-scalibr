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
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/osv-scalibr/veles"
	amqp "github.com/rabbitmq/amqp091-go"
)

// AMQPValidator validates credentials by connecting to an AMQP broker.
type AMQPValidator struct {
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

type amqpTransport struct {
	net.Conn

	mu  sync.Mutex
	err error
}

func (c *amqpTransport) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.recordError(err)
	return n, err
}

func (c *amqpTransport) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.recordError(err)
	return n, err
}

func (c *amqpTransport) recordError(err error) {
	if err != nil {
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
	}
}

func (c *amqpTransport) failed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err != nil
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
	if _, err := amqp.ParseURI(uri.String()); err != nil {
		return veles.ValidationFailed, errors.New("invalid AMQP URL")
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dial := v.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	var transport *amqpTransport
	var stop func() bool
	config := amqp.Config{Dial: func(network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if conn == nil {
			return nil, errors.New("AMQP dial returned no connection")
		}
		transport = &amqpTransport{Conn: conn}
		deadline, _ := ctx.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			conn.Close()
			return nil, err
		}
		stop = context.AfterFunc(ctx, func() { conn.Close() })
		return transport, nil
	}}
	conn, err := amqp.DialConfig(uri.String(), config)
	if stop != nil {
		stop()
	}
	if transport != nil {
		defer transport.Close()
	}
	if err != nil {
		if ctx.Err() != nil {
			return veles.ValidationFailed, fmt.Errorf("AMQP connection: %w", ctx.Err())
		}
		var protocolErr *amqp.Error
		if errors.Is(err, amqp.ErrSASL) {
			return veles.ValidationInvalid, nil
		}
		if errors.Is(err, amqp.ErrCredentials) || errors.Is(err, amqp.ErrVhost) {
			if transport == nil || !transport.failed() {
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
	conn.Close()
	return veles.ValidationValid, nil
}
