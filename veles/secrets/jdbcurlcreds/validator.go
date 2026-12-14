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

package jdbcurlcreds

import (
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/google/osv-scalibr/veles"
	"github.com/lib/pq"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
)

const (
	// connectTimeout is the maximum time to wait for a database connection attempt.
	connectTimeout = 5 * time.Second

	defaultPostgresPort  uint16 = 5432
	defaultMySQLPort     uint16 = 3306
	defaultSQLServerPort uint16 = 1433
)

// SQLOpenDBFunc is the function signature for sql.OpenDB, allowing injection for testing.
type SQLOpenDBFunc func(c driver.Connector) *sql.DB

// DBConnector abstracts the database connection logic for testability.
type DBConnector interface {
	Connect(ctx context.Context, parsed JDBCParsedURL) error
}

// SQLDBConnector connects to databases using database/sql and driver-specific
// structured connectors. OpenDBFunc can be overridden for testing (defaults to sql.OpenDB).
type SQLDBConnector struct {
	OpenDBFunc SQLOpenDBFunc
}

// Validator is a JDBC URL credentials validator.
type Validator struct {
	Connector DBConnector
}

// NewValidator returns a JDBC URL credentials validator.
func NewValidator() veles.Validator[Credentials] {
	return &Validator{
		Connector: &SQLDBConnector{OpenDBFunc: sql.OpenDB},
	}
}

// Validate checks whether a JDBC URL credential is valid by extracting the
// connection components and attempting to connect to each host in the URL.
func (v *Validator) Validate(ctx context.Context, secret Credentials) (veles.ValidationStatus, error) {
	if err := ctx.Err(); err != nil {
		return veles.ValidationFailed, err
	}

	parsed, err := ExtractJDBCComponents(secret.FullURL)
	if err != nil {
		return veles.ValidationFailed, fmt.Errorf("error extracting JDBC components: %w", err)
	}

	if len(parsed.Hosts) == 0 {
		return veles.ValidationFailed, errors.New("no hosts extracted from JDBC URL")
	}

	connector := v.Connector
	if connector == nil {
		connector = &SQLDBConnector{OpenDBFunc: sql.OpenDB}
	}
	if err := connector.Connect(ctx, parsed); err != nil {
		if isAuthError(err) {
			return veles.ValidationInvalid, nil
		}
		return veles.ValidationFailed, err
	}

	return veles.ValidationValid, nil
}

// isAuthError reports whether err represents an explicit authentication rejection
// from a reachable database server (as opposed to a transport, TLS, timeout, or
// configuration error).
func isAuthError(err error) bool {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		// PostgreSQL Class 28 (Invalid Authorization Specification):
		// 28000 (invalid_authorization_specification), 28P01 (invalid_password).
		return pqErr.Code == "28P01" || pqErr.Code == "28000"
	}

	var mysqlErr *mysql.MySQLError
	if errors.As(err, &mysqlErr) {
		// MySQL ER_ACCESS_DENIED_ERROR (1045), ER_ACCESS_DENIED_NO_PASSWORD_ERROR (1698).
		return mysqlErr.Number == 1045 || mysqlErr.Number == 1698
	}

	var mssqlErr mssql.Error
	if errors.As(err, &mssqlErr) {
		// SQL Server Login failed for user (18456).
		if mssqlErr.Number == 18456 {
			return true
		}
		for _, e := range mssqlErr.All {
			if e.Number == 18456 {
				return true
			}
		}
	}

	return false
}

// ExtractJDBCComponents parses a JDBC URL and dispatches to the appropriate
// DB-specific extraction function based on the detected protocol.
// It supports PostgreSQL, MySQL, and SQL Server JDBC URL formats.
// The input is assumed to be a valid JDBC URL (already validated by the detector).
func ExtractJDBCComponents(rawURL string) (JDBCParsedURL, error) {
	// Normalize: strip "jdbc:" prefix and extract lowercased protocol while
	// preserving original casing for the rest of the URL.
	protocol, rest, ok := normalizeJDBCURL(rawURL)
	if !ok {
		return JDBCParsedURL{FullURL: rawURL}, errors.New("could not parse JDBC URL")
	}

	switch baseProtocol(protocol) {
	case "postgresql", "postgres":
		return extractPostgreSQLComponents(rawURL, protocol, rest), nil
	case "mysql", "mysqlx":
		return extractMySQLComponents(rawURL, protocol, rest), nil
	case "sqlserver":
		return extractSQLServerComponents(rawURL, protocol, rest), nil
	default:
		return JDBCParsedURL{FullURL: rawURL}, fmt.Errorf("unsupported JDBC protocol %q", protocol)
	}
}

// Connect attempts to connect to the database using the extracted JDBC components.
// It tries each host in order; if any one host connects successfully, it returns nil.
// If all hosts fail, it prefers returning a non-authentication error if any host
// could not be verified due to a transport/setup error; otherwise it returns the
// last authentication error.
func (r *SQLDBConnector) Connect(ctx context.Context, parsed JDBCParsedURL) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	baseProto := baseProtocol(parsed.Protocol)
	switch baseProto {
	case "postgresql", "postgres", "mysql", "mysqlx", "sqlserver":
	default:
		return fmt.Errorf("unsupported protocol: %s", parsed.Protocol)
	}

	if len(parsed.Hosts) == 0 {
		return errors.New("no hosts provided")
	}

	var lastNonAuthErr error
	var lastAuthErr error
	for _, h := range parsed.Hosts {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := r.connectHost(ctx, baseProto, parsed, h)
		if err == nil {
			return nil
		}
		if isAuthError(err) {
			lastAuthErr = err
		} else {
			lastNonAuthErr = err
		}
	}

	if lastNonAuthErr != nil {
		return lastNonAuthErr
	}
	return lastAuthErr
}

func (r *SQLDBConnector) connectHost(ctx context.Context, baseProto string, parsed JDBCParsedURL, h JDBCHost) error {
	host := h.Host
	if host == "" {
		return errors.New("empty host")
	}

	switch baseProto {
	case "postgresql", "postgres":
		return r.connectPostgres(ctx, parsed, host, h.Port)
	case "mysql", "mysqlx":
		return r.connectMySQL(ctx, parsed, host, h.Port)
	case "sqlserver":
		return r.connectSQLServer(ctx, parsed, host, h.Port)
	default:
		return fmt.Errorf("unsupported protocol: %s", parsed.Protocol)
	}
}

func (r *SQLDBConnector) connectPostgres(ctx context.Context, parsed JDBCParsedURL, host, rawPort string) error {
	// Reject Unix domain socket and filesystem paths so pq always connects over TCP.
	if strings.HasPrefix(host, "@") || strings.ContainsAny(host, `/\`) || filepath.IsAbs(host) {
		return fmt.Errorf("invalid PostgreSQL host %q", host)
	}

	portNum, err := parsePort(rawPort, defaultPostgresPort)
	if err != nil {
		return fmt.Errorf("invalid PostgreSQL port: %w", err)
	}
	addr := net.JoinHostPort(host, strconv.FormatUint(uint64(portNum), 10))

	pgUser := parsed.Username
	if pgUser == "" {
		pgUser = "postgres"
	}

	modes := postgresSSLModes(parsed.SSLMode)
	for i, mode := range modes {
		cfg := pq.Config{
			Host:           host,
			Port:           portNum,
			User:           pgUser,
			Password:       parsed.Password,
			Database:       parsed.Database,
			SSLMode:        mode,
			SSLSNI:         true,
			ConnectTimeout: connectTimeout,
		}
		connector, err := pq.NewConnectorConfig(cfg)
		if err != nil {
			return fmt.Errorf("host %s connector creation failed: %w", addr, err)
		}

		err = r.ping(ctx, connector)
		if err == nil {
			return nil
		}
		// Only fall back from TLS to plaintext when the mode prefers TLS and the
		// server explicitly reports that SSL is not supported.
		if i+1 < len(modes) && errors.Is(err, pq.ErrSSLNotSupported) {
			continue
		}
		return fmt.Errorf("host %s ping failed: %w", addr, err)
	}

	return fmt.Errorf("host %s ping failed", addr)
}

func (r *SQLDBConnector) connectMySQL(ctx context.Context, parsed JDBCParsedURL, host, rawPort string) error {
	portNum, err := parsePort(rawPort, defaultMySQLPort)
	if err != nil {
		return fmt.Errorf("invalid MySQL port: %w", err)
	}
	addr := net.JoinHostPort(host, strconv.FormatUint(uint64(portNum), 10))

	mysqlUser := parsed.Username
	if mysqlUser == "" {
		mysqlUser = "root"
	}

	cfg := mysql.NewConfig()
	cfg.User = mysqlUser
	cfg.Passwd = parsed.Password
	cfg.Net = "tcp"
	cfg.Addr = addr
	cfg.DBName = parsed.Database
	cfg.TLSConfig = mysqlTLSConfig(parsed.SSLMode)
	cfg.Timeout = connectTimeout

	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return fmt.Errorf("host %s connector creation failed: %w", addr, err)
	}

	if err := r.ping(ctx, connector); err != nil {
		return fmt.Errorf("host %s ping failed: %w", addr, err)
	}
	return nil
}

func (r *SQLDBConnector) connectSQLServer(ctx context.Context, parsed JDBCParsedURL, host, rawPort string) error {
	portNum, err := parsePort(rawPort, defaultSQLServerPort)
	if err != nil {
		return fmt.Errorf("invalid SQL Server port: %w", err)
	}
	addr := net.JoinHostPort(host, strconv.FormatUint(uint64(portNum), 10))

	encryption, tlsCfg, err := sqlServerTLS(host, parsed.SSLMode, parsed.TrustServerCertificate)
	if err != nil {
		return fmt.Errorf("host %s TLS setup failed: %w", addr, err)
	}

	cfg := msdsn.Config{
		Host:        host,
		Port:        uint64(portNum),
		User:        parsed.Username,
		Password:    parsed.Password,
		Database:    parsed.Database,
		Encryption:  encryption,
		TLSConfig:   tlsCfg,
		Protocols:   []string{"tcp"},
		DialTimeout: connectTimeout,
		Encoding: msdsn.EncodeParameters{
			Timezone: time.UTC,
		},
	}

	connector := mssql.NewConnectorConfig(cfg)
	if err := r.ping(ctx, connector); err != nil {
		return fmt.Errorf("host %s ping failed: %w", addr, err)
	}
	return nil
}

func (r *SQLDBConnector) ping(ctx context.Context, connector driver.Connector) error {
	openDBFn := r.OpenDBFunc
	if openDBFn == nil {
		openDBFn = sql.OpenDB
	}
	db := openDBFn(connector)
	defer func() { _ = db.Close() }()

	pingCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	return db.PingContext(pingCtx)
}

func parsePort(rawPort string, defaultPort uint16) (uint16, error) {
	if rawPort == "" {
		return defaultPort, nil
	}
	p, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || p == 0 {
		return 0, fmt.Errorf("port %q out of range", rawPort)
	}
	return uint16(p), nil
}

func postgresSSLModes(sslMode string) []pq.SSLMode {
	switch strings.ToLower(strings.TrimSpace(sslMode)) {
	case "disable":
		return []pq.SSLMode{pq.SSLModeDisable}
	case "require":
		return []pq.SSLMode{pq.SSLModeRequire}
	case "verify-ca":
		return []pq.SSLMode{pq.SSLModeVerifyCA}
	case "verify-full":
		return []pq.SSLMode{pq.SSLModeVerifyFull}
	case "prefer", "allow":
		// Explicitly requested fallback mode: try TLS first and only fall back to
		// plaintext if the server does not support SSL.
		return []pq.SSLMode{pq.SSLModeRequire, pq.SSLModeDisable}
	default:
		// Unspecified or unrecognized sslmode: default to verified TLS without
		// plaintext fallback to avoid MITM/downgrade attacks.
		return []pq.SSLMode{pq.SSLModeVerifyFull}
	}
}

func mysqlTLSConfig(sslMode string) string {
	switch strings.ToLower(strings.TrimSpace(sslMode)) {
	case "disabled", "disable", "false":
		return "false"
	case "required", "require", "skip-verify":
		return "skip-verify"
	case "preferred", "prefer":
		return "preferred"
	case "verify_ca", "verify_identity", "verify-ca", "verify-full", "true":
		return "true"
	default:
		// Unspecified or unrecognized TLS value: default to verified TLS without
		// plaintext fallback to avoid MITM/downgrade attacks.
		return "true"
	}
}

func sqlServerTLS(host, encryptMode, trustServerCert string) (msdsn.Encryption, *tls.Config, error) {
	enc := strings.ToLower(strings.TrimSpace(encryptMode))
	trust := strings.ToLower(strings.TrimSpace(trustServerCert))

	var encryption msdsn.Encryption
	insecureSkipVerify := false

	switch enc {
	case "disable", "disabled":
		return msdsn.EncryptionDisabled, nil, nil
	case "strict":
		tlsCfg, err := msdsn.SetupTLS("", "", false, host, "")
		return msdsn.EncryptionStrict, tlsCfg, err
	case "false", "optional", "no", "0", "f":
		encryption = msdsn.EncryptionOff
	case "true", "mandatory", "yes", "1", "t", "require", "required":
		encryption = msdsn.EncryptionRequired
	default:
		// Unspecified or unrecognized encrypt value: default to required verified
		// TLS (matching Microsoft JDBC Driver 10.2+ defaults) to avoid MITM or
		// plaintext downgrade attacks.
		encryption = msdsn.EncryptionRequired
	}

	switch trust {
	case "true", "yes", "1", "t":
		insecureSkipVerify = true
	case "false", "no", "0", "f":
		insecureSkipVerify = false
	}

	tlsCfg, err := msdsn.SetupTLS("", "", insecureSkipVerify, host, "")
	return encryption, tlsCfg, err
}

// JDBCParsedURL holds all extracted components from a JDBC URL.
type JDBCParsedURL struct {
	Protocol string
	Hosts    []JDBCHost
	Username string
	Password string
	Database string
	FullURL  string
	// SSLMode holds the normalized TLS/encryption mode extracted from the URL
	// (e.g. "require", "disable", "true", "strict"), or empty if unspecified.
	SSLMode string
	// TrustServerCertificate holds the normalized SQL Server
	// trustServerCertificate parameter, or empty if unspecified.
	TrustServerCertificate string
}

// normalizeJDBCURL splits rawURL on "://", lowercases only the scheme/protocol
// portion (stripping any "jdbc:" prefix and sub-protocol), and preserves the
// original casing for rest.
func normalizeJDBCURL(rawURL string) (protocol, rest string, ok bool) {
	schemePart, rest, found := strings.Cut(rawURL, "://")
	if !found {
		return "", "", false
	}
	scheme := strings.ToLower(schemePart)
	scheme, _ = strings.CutPrefix(scheme, "jdbc:")
	// Remove sub-protocol (e.g. "mysql+srv:replication" -> "mysql+srv").
	if before, _, hasSub := strings.Cut(scheme, ":"); hasSub {
		scheme = before
	}
	return scheme, rest, true
}

// baseProtocol strips "+srv" or similar suffixes from a protocol string
// for base protocol matching (e.g. "mysql+srv" -> "mysql").
func baseProtocol(protocol string) string {
	if before, _, found := strings.Cut(protocol, "+"); found {
		return before
	}
	return protocol
}

// extractUserInfoCreds extracts username and password from the authority
// userinfo portion (user:pass@) of rest and sets them on result.
func extractUserInfoCreds(rest string, result *JDBCParsedURL) {
	userinfo, _, found := splitAuthorityUserInfo(rest)
	if !found {
		return
	}
	rawUser, rawPass, hasPass := strings.Cut(userinfo, ":")
	if u, err := url.PathUnescape(rawUser); err == nil {
		result.Username = u
	} else {
		result.Username = rawUser
	}
	if hasPass {
		if p, err := url.PathUnescape(rawPass); err == nil {
			result.Password = p
		} else {
			result.Password = rawPass
		}
	}
}

// parseQueryParams extracts query parameters from hostAndRest (after "?" and
// before any "#"), returning lowercased keys with original-case values.
func parseQueryParams(hostAndRest string) map[string]string {
	_, queryStr, found := strings.Cut(hostAndRest, "?")
	if !found {
		return nil
	}
	if before, _, hasFrag := strings.Cut(queryStr, "#"); hasFrag {
		queryStr = before
	}
	values, _ := url.ParseQuery(queryStr)
	if len(values) == 0 {
		return nil
	}
	params := make(map[string]string, len(values))
	for k, v := range values {
		if len(v) > 0 {
			params[strings.ToLower(k)] = v[0]
		}
	}
	return params
}

// extractQueryParamCreds overrides username and password on result using
// query parameters (?user=...&password=...) if present.
func extractQueryParamCreds(params map[string]string, result *JDBCParsedURL) {
	if u := params["user"]; u != "" {
		result.Username = u
	}
	if p := params["password"]; p != "" {
		result.Password = p
	}
}

// extractPostgreSQLComponents parses a PostgreSQL JDBC URL and extracts protocol,
// hosts, username, password, database name, and TLS settings.
func extractPostgreSQLComponents(rawURL string, protocol, rest string) JDBCParsedURL {
	result := JDBCParsedURL{FullURL: rawURL, Protocol: protocol}
	result.Hosts = ExtractJDBCHosts(rawURL)

	// Extract credentials from authority userinfo (user:pass@).
	extractUserInfoCreds(rest, &result)

	// Extract host/path and query parameters after authority userinfo.
	_, hostAndRest, _ := splitAuthorityUserInfo(rest)
	params := parseQueryParams(hostAndRest)
	extractQueryParamCreds(params, &result)

	if sslMode := strings.ToLower(strings.TrimSpace(params["sslmode"])); sslMode != "" {
		result.SSLMode = sslMode
	} else if ssl := strings.ToLower(strings.TrimSpace(params["ssl"])); ssl != "" {
		switch ssl {
		case "true", "1", "yes":
			result.SSLMode = "verify-full"
		case "false", "0", "no":
			result.SSLMode = "disable"
		}
	}

	// Extract database name from the URL path (e.g. /testdb), ignoring query and fragment.
	hostAndPath := hostAndRest
	if before, _, hasQuery := strings.Cut(hostAndPath, "?"); hasQuery {
		hostAndPath = before
	}
	if before, _, hasFrag := strings.Cut(hostAndPath, "#"); hasFrag {
		hostAndPath = before
	}
	if _, dbPart, found := strings.Cut(hostAndPath, "/"); found {
		result.Database = strings.TrimRight(dbPart, "/")
	}

	return result
}

// extractMySQLComponents parses a MySQL JDBC URL and extracts protocol,
// hosts, username, password, database name, and TLS settings.
func extractMySQLComponents(rawURL string, protocol, rest string) JDBCParsedURL {
	result := JDBCParsedURL{FullURL: rawURL, Protocol: protocol}
	result.Hosts = ExtractJDBCHosts(rawURL)

	// Extract credentials from authority userinfo (user:pass@).
	extractUserInfoCreds(rest, &result)

	// Extract host/path and query parameters after authority userinfo.
	_, hostAndRest, _ := splitAuthorityUserInfo(rest)
	params := parseQueryParams(hostAndRest)
	extractQueryParamCreds(params, &result)

	if sslMode := strings.ToLower(strings.TrimSpace(params["sslmode"])); sslMode != "" {
		result.SSLMode = sslMode
	} else if tlsParam := strings.ToLower(strings.TrimSpace(params["tls"])); tlsParam != "" {
		result.SSLMode = tlsParam
	} else if useSSL := strings.ToLower(strings.TrimSpace(params["usessl"])); useSSL != "" {
		switch useSSL {
		case "false", "0", "no":
			result.SSLMode = "disabled"
		case "true", "1", "yes":
			if strings.EqualFold(strings.TrimSpace(params["verifyservercertificate"]), "true") {
				result.SSLMode = "verify_identity"
			} else {
				result.SSLMode = "required"
			}
		}
	}

	result.Database = extractMySQLDatabase(hostAndRest)
	return result
}

// extractMySQLDatabase extracts the database name from the path portion of a
// MySQL JDBC URL, handling bracket-enclosed host lists and parenthesized
// addresses, and stopping immediately at the first '/', '?', or '#' outside parentheses.
func extractMySQLDatabase(hostAndPath string) string {
	// Strip bracket-enclosed host lists (not IPv6 brackets).
	if strings.HasPrefix(hostAndPath, "[") && !strings.HasPrefix(hostAndPath, "[::") {
		if _, after, found := strings.Cut(hostAndPath, "]"); found {
			hostAndPath = after
		}
	}

	depth := 0
	for i := range len(hostAndPath) {
		switch hostAndPath[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '?', '#':
			if depth == 0 {
				return ""
			}
		case '/':
			if depth == 0 {
				dbPart := hostAndPath[i+1:]
				if before, _, found := strings.Cut(dbPart, "?"); found {
					dbPart = before
				}
				if before, _, found := strings.Cut(dbPart, "#"); found {
					dbPart = before
				}
				return strings.TrimRight(dbPart, "/")
			}
		}
	}
	return ""
}

// extractSQLServerComponents parses a SQL Server JDBC URL and extracts protocol,
// hosts, username, password, database name, and TLS settings from
// semicolon-separated parameters.
func extractSQLServerComponents(rawURL, protocol, rest string) JDBCParsedURL {
	result := JDBCParsedURL{FullURL: rawURL, Protocol: protocol}
	result.Hosts = ExtractJDBCHosts(rawURL)

	// Parse semicolon-separated parameters for credentials, database name, and TLS.
	for p := range strings.SplitSeq(rest, ";") {
		p = strings.TrimSpace(p)
		key, val, found := strings.Cut(p, "=")
		if !found {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "databasename", "database":
			result.Database = val
		case "user", "username":
			result.Username = val
		case "password":
			result.Password = val
		case "encrypt":
			result.SSLMode = strings.ToLower(strings.TrimSpace(val))
		case "trustservercertificate":
			result.TrustServerCertificate = strings.ToLower(strings.TrimSpace(val))
		}
	}

	return result
}
