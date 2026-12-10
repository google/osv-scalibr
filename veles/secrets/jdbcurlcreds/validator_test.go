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

package jdbcurlcreds_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sqlmock "github.com/DATA-DOG/go-sqlmock"
	"github.com/go-sql-driver/mysql"
	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/jdbcurlcreds"
	"github.com/google/osv-scalibr/veles/velestest"
	"github.com/lib/pq"
	mssql "github.com/microsoft/go-mssqldb"
)

type stubConnector struct {
	connectFn func(ctx context.Context, parsed jdbcurlcreds.JDBCParsedURL) error
}

func (s *stubConnector) Connect(ctx context.Context, parsed jdbcurlcreds.JDBCParsedURL) error {
	return s.connectFn(ctx, parsed)
}

func TestAcceptValidator(t *testing.T) {
	velestest.AcceptValidator(
		t,
		jdbcurlcreds.NewValidator(),
		velestest.WithMalformedSecrets(
			jdbcurlcreds.Credentials{FullURL: "not-a-jdbc-url"},
			jdbcurlcreds.Credentials{FullURL: "jdbc:oracle://user:secret@localhost:1521/db"},
			jdbcurlcreds.Credentials{FullURL: "jdbc:postgresql:///db"},
		),
		velestest.WithTrueNegatives(
			jdbcurlcreds.Credentials{FullURL: "jdbc:postgresql://user:wrong@127.0.0.1:5432/testdb"},
		),
		velestest.WithBrokenTransport(func(v *jdbcurlcreds.Validator) {
			v.Connector = &stubConnector{
				connectFn: func(_ context.Context, _ jdbcurlcreds.JDBCParsedURL) error {
					return &net.OpError{
						Op:  "dial",
						Net: "tcp",
						Err: errors.New("simulated connection refused"),
					}
				},
			}
		}),
		velestest.WithoutOnline[jdbcurlcreds.Credentials](),
	)
}

func TestExtractJDBCComponents(t *testing.T) {
	cases := []struct {
		name    string
		url     string
		want    jdbcurlcreds.JDBCParsedURL
		wantErr bool
	}{
		// === PostgreSQL formats ===
		{
			name: "postgresql_simple_userinfo",
			url:  "jdbc:postgresql://postgres:mysecretpassword@localhost:5432/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "5432"}},
				Username: "postgres",
				Password: "mysecretpassword",
				Database: "testdb",
				FullURL:  "jdbc:postgresql://postgres:mysecretpassword@localhost:5432/testdb",
			},
		},
		{
			name: "postgresql_preserves_case_in_credentials_and_db",
			url:  "JDBC:PostgreSQL://AdminUser:MySecretP@ss123@localhost:5432/ProdDB",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "5432"}},
				Username: "AdminUser",
				Password: "MySecretP@ss123",
				Database: "ProdDB",
				FullURL:  "JDBC:PostgreSQL://AdminUser:MySecretP@ss123@localhost:5432/ProdDB",
			},
		},
		{
			name: "postgresql_trust_auth_no_password",
			url:  "jdbc:postgresql://postgres@localhost:5433/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "5433"}},
				Username: "postgres",
				Password: "",
				Database: "testdb",
				FullURL:  "jdbc:postgresql://postgres@localhost:5433/testdb",
			},
		},
		{
			name: "postgresql_query_param_credentials",
			url:  "jdbc:postgresql://localhost:5432/testdb?user=postgres&password=mysecretpassword",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "5432"}},
				Username: "postgres",
				Password: "mysecretpassword",
				Database: "testdb",
				FullURL:  "jdbc:postgresql://localhost:5432/testdb?user=postgres&password=mysecretpassword",
			},
		},
		{
			name: "postgresql_query_param_at_sign_and_case_and_sslmode",
			url:  "jdbc:postgresql://localhost:5432/MyDB?user=Admin&password=P@ssWord&sslmode=verify-full",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "5432"}},
				Username: "Admin",
				Password: "P@ssWord",
				Database: "MyDB",
				FullURL:  "jdbc:postgresql://localhost:5432/MyDB?user=Admin&password=P@ssWord&sslmode=verify-full",
				SSLMode:  "verify-full",
			},
		},
		{
			name: "postgresql_ssl_true_query_param",
			url:  "jdbc:postgresql://localhost:5432/testdb?user=postgres&password=secret&ssl=true",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "5432"}},
				Username: "postgres",
				Password: "secret",
				Database: "testdb",
				FullURL:  "jdbc:postgresql://localhost:5432/testdb?user=postgres&password=secret&ssl=true",
				SSLMode:  "verify-full",
			},
		},
		{
			name: "postgresql_empty_path_with_slash_in_query",
			url:  "jdbc:postgresql://localhost:5432/?callback=http://example.com&user=u&password=p",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "5432"}},
				Username: "u",
				Password: "p",
				Database: "",
				FullURL:  "jdbc:postgresql://localhost:5432/?callback=http://example.com&user=u&password=p",
			},
		},
		{
			name: "postgresql_multi_host",
			url:  "jdbc:postgresql://postgres:mysecretpassword@localhost:5432,localhost:5433/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts: []jdbcurlcreds.JDBCHost{
					{Host: "localhost", Port: "5432"},
					{Host: "localhost", Port: "5433"},
				},
				Username: "postgres",
				Password: "mysecretpassword",
				Database: "testdb",
				FullURL:  "jdbc:postgresql://postgres:mysecretpassword@localhost:5432,localhost:5433/testdb",
			},
		},
		{
			name: "postgresql_no_jdbc_prefix",
			url:  "postgresql://postgres:mysecretpassword@localhost:5432/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "5432"}},
				Username: "postgres",
				Password: "mysecretpassword",
				Database: "testdb",
				FullURL:  "postgresql://postgres:mysecretpassword@localhost:5432/testdb",
			},
		},
		{
			name: "postgresql_ipv6_host",
			url:  "jdbc:postgresql://postgres:mysecretpassword@[::1]:5432/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "::1", Port: "5432"}},
				Username: "postgres",
				Password: "mysecretpassword",
				Database: "testdb",
				FullURL:  "jdbc:postgresql://postgres:mysecretpassword@[::1]:5432/testdb",
			},
		},
		// === MySQL formats ===
		{
			name: "mysql_simple_userinfo",
			url:  "jdbc:mysql://username:password@localhost:3306/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3306"}},
				Username: "username",
				Password: "password",
				Database: "testdb",
				FullURL:  "jdbc:mysql://username:password@localhost:3306/testdb",
			},
		},
		{
			name: "mysql_preserves_case_and_tls_params",
			url:  "Jdbc:MySQL://AdminUser:UpperPass!@localhost:3306/AppDB?sslMode=VERIFY_IDENTITY",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3306"}},
				Username: "AdminUser",
				Password: "UpperPass!",
				Database: "AppDB",
				FullURL:  "Jdbc:MySQL://AdminUser:UpperPass!@localhost:3306/AppDB?sslMode=VERIFY_IDENTITY",
				SSLMode:  "verify_identity",
			},
		},
		{
			name: "mysql_empty_path_with_slash_in_query",
			url:  "jdbc:mysql://localhost:3306/?callback=http://example.com&user=Root&password=P@ss",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3306"}},
				Username: "Root",
				Password: "P@ss",
				Database: "",
				FullURL:  "jdbc:mysql://localhost:3306/?callback=http://example.com&user=Root&password=P@ss",
			},
		},
		{
			name: "mysql_no_slash_with_slash_in_query",
			url:  "jdbc:mysql://localhost:3306?callback=http://example.com&useSSL=false",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3306"}},
				Database: "",
				FullURL:  "jdbc:mysql://localhost:3306?callback=http://example.com&useSSL=false",
				SSLMode:  "disabled",
			},
		},
		{
			name: "mysql_paren_in_password_and_at_in_query",
			url:  "jdbc:mysql://user:p(ss@10.0.0.1:3306/db?q=x)@evil.com/y",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "10.0.0.1", Port: "3306"}},
				Username: "user",
				Password: "p(ss",
				Database: "db",
				FullURL:  "jdbc:mysql://user:p(ss@10.0.0.1:3306/db?q=x)@evil.com/y",
			},
		},
		{
			name: "mysql_no_password",
			url:  "jdbc:mysql://root@localhost:3307/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3307"}},
				Username: "root",
				Password: "",
				Database: "testdb",
				FullURL:  "jdbc:mysql://root@localhost:3307/testdb",
			},
		},
		{
			name: "mysql_query_param_credentials",
			url:  "jdbc:mysql://localhost:3306/testdb?user=username&password=password",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3306"}},
				Username: "username",
				Password: "password",
				Database: "testdb",
				FullURL:  "jdbc:mysql://localhost:3306/testdb?user=username&password=password",
			},
		},
		{
			name: "mysql_address_syntax",
			url:  "jdbc:mysql://address=(host=localhost)(port=3307)/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3307"}},
				Username: "",
				Password: "",
				Database: "testdb",
				FullURL:  "jdbc:mysql://address=(host=localhost)(port=3307)/testdb",
			},
		},
		{
			name: "mysql_parenthesized_key_value",
			url:  "jdbc:mysql://(host=localhost,port=3307)/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3307"}},
				Username: "",
				Password: "",
				Database: "testdb",
				FullURL:  "jdbc:mysql://(host=localhost,port=3307)/testdb",
			},
		},
		{
			name: "mysql_bracket_multi_host",
			url:  "jdbc:mysql://username:password@[localhost:3306,localhost:3307]/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts: []jdbcurlcreds.JDBCHost{
					{Host: "localhost", Port: "3306"},
					{Host: "localhost", Port: "3307"},
				},
				Username: "username",
				Password: "password",
				Database: "testdb",
				FullURL:  "jdbc:mysql://username:password@[localhost:3306,localhost:3307]/testdb",
			},
		},
		{
			name: "mysql_bracket_address_syntax",
			url:  "jdbc:mysql://username:password@[address=(host=localhost)(port=3306),address=(host=localhost)(port=3307)]/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts: []jdbcurlcreds.JDBCHost{
					{Host: "localhost", Port: "3306"},
					{Host: "localhost", Port: "3307"},
				},
				Username: "username",
				Password: "password",
				Database: "testdb",
				FullURL:  "jdbc:mysql://username:password@[address=(host=localhost)(port=3306),address=(host=localhost)(port=3307)]/testdb",
			},
		},
		{
			name: "mysql_mixed_plain_and_parenthesized",
			url:  "jdbc:mysql://root:@localhost:3306,(host=localhost,port=3307)/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts: []jdbcurlcreds.JDBCHost{
					{Host: "localhost", Port: "3306"},
					{Host: "localhost", Port: "3307"},
				},
				Username: "root",
				Password: "",
				Database: "testdb",
				FullURL:  "jdbc:mysql://root:@localhost:3306,(host=localhost,port=3307)/testdb",
			},
		},
		{
			name: "mysql_srv_scheme",
			url:  "jdbc:mysql+srv://username:password@localhost:3306/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql+srv",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3306"}},
				Username: "username",
				Password: "password",
				Database: "testdb",
				FullURL:  "jdbc:mysql+srv://username:password@localhost:3306/testdb",
			},
		},
		{
			name: "mysql_srv_replication_sub_protocol",
			url:  "jdbc:mysql+srv:replication://username:password@localhost:3306/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql+srv",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3306"}},
				Username: "username",
				Password: "password",
				Database: "testdb",
				FullURL:  "jdbc:mysql+srv:replication://username:password@localhost:3306/testdb",
			},
		},
		{
			name: "mysql_srv_no_jdbc_prefix",
			url:  "mysql+srv://username:password@localhost:3306/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql+srv",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3306"}},
				Username: "username",
				Password: "password",
				Database: "testdb",
				FullURL:  "mysql+srv://username:password@localhost:3306/testdb",
			},
		},
		{
			name: "mysqlx_scheme",
			url:  "mysqlx://username:password@localhost:3306/testdb",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysqlx",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3306"}},
				Username: "username",
				Password: "password",
				Database: "testdb",
				FullURL:  "mysqlx://username:password@localhost:3306/testdb",
			},
		},
		// === SQL Server formats ===
		{
			name: "sqlserver_semicolon_params_with_port",
			url:  "jdbc:sqlserver://localhost:1433;databaseName=master;user=sa;password=YourStr0ngP@ss;encrypt=true;trustServerCertificate=true;",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol:               "sqlserver",
				Hosts:                  []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "1433"}},
				Username:               "sa",
				Password:               "YourStr0ngP@ss",
				Database:               "master",
				FullURL:                "jdbc:sqlserver://localhost:1433;databaseName=master;user=sa;password=YourStr0ngP@ss;encrypt=true;trustServerCertificate=true;",
				SSLMode:                "true",
				TrustServerCertificate: "true",
			},
		},
		{
			name: "sqlserver_mixed_case_jdbc_prefix",
			url:  "Jdbc:SqlServer://localhost:1433;databaseName=ProdDB;user=SA;password=YourStr0ngP@ss;encrypt=strict;trustServerCertificate=false;",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol:               "sqlserver",
				Hosts:                  []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "1433"}},
				Username:               "SA",
				Password:               "YourStr0ngP@ss",
				Database:               "ProdDB",
				FullURL:                "Jdbc:SqlServer://localhost:1433;databaseName=ProdDB;user=SA;password=YourStr0ngP@ss;encrypt=strict;trustServerCertificate=false;",
				SSLMode:                "strict",
				TrustServerCertificate: "false",
			},
		},
		{
			name: "sqlserver_without_port",
			url:  "jdbc:sqlserver://localhost;user=sa;password=YourStr0ngP@ss;encrypt=true;trustServerCertificate=true;",
			want: jdbcurlcreds.JDBCParsedURL{
				Protocol:               "sqlserver",
				Hosts:                  []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: ""}},
				Username:               "sa",
				Password:               "YourStr0ngP@ss",
				Database:               "",
				FullURL:                "jdbc:sqlserver://localhost;user=sa;password=YourStr0ngP@ss;encrypt=true;trustServerCertificate=true;",
				SSLMode:                "true",
				TrustServerCertificate: "true",
			},
		},
		// === Error cases ===
		{
			name:    "invalid_url",
			url:     "not-a-jdbc-url",
			wantErr: true,
		},
		{
			name:    "unsupported_protocol",
			url:     "jdbc:oracle://admin:SuperSecretPass@localhost:1521/testdb",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := jdbcurlcreds.ExtractJDBCComponents(tc.url)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ExtractJDBCComponents(%q) expected error, got nil", tc.url)
				}
				return
			}
			if err != nil {
				t.Fatalf("ExtractJDBCComponents(%q) unexpected error: %v", tc.url, err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ExtractJDBCComponents(%q) diff (-want +got):\n%s", tc.url, diff)
			}
		})
	}
}

func TestValidatorValidate(t *testing.T) {
	cases := []struct {
		name       string
		fullURL    string
		connectErr error
		wantStatus veles.ValidationStatus
		wantErr    bool
	}{
		{
			name:       "valid_credentials",
			fullURL:    "jdbc:postgresql://admin:secret@localhost:5432/testdb",
			connectErr: nil,
			wantStatus: veles.ValidationValid,
			wantErr:    false,
		},
		{
			name:       "postgresql_invalid_password_28P01",
			fullURL:    "jdbc:postgresql://admin:wrong@localhost:5432/testdb",
			connectErr: &pq.Error{Code: "28P01", Message: "password authentication failed"},
			wantStatus: veles.ValidationInvalid,
			wantErr:    false,
		},
		{
			name:       "postgresql_invalid_auth_spec_28000",
			fullURL:    "jdbc:postgresql://admin:wrong@localhost:5432/testdb",
			connectErr: &pq.Error{Code: "28000", Message: "no pg_hba.conf entry"},
			wantStatus: veles.ValidationInvalid,
			wantErr:    false,
		},
		{
			name:       "postgresql_non_auth_error_returns_failed",
			fullURL:    "jdbc:postgresql://admin:secret@localhost:5432/testdb",
			connectErr: &pq.Error{Code: "53300", Message: "too many connections"},
			wantStatus: veles.ValidationFailed,
			wantErr:    true,
		},
		{
			name:       "mysql_access_denied_1045",
			fullURL:    "jdbc:mysql://root:wrong@localhost:3306/testdb",
			connectErr: &mysql.MySQLError{Number: 1045, Message: "Access denied for user"},
			wantStatus: veles.ValidationInvalid,
			wantErr:    false,
		},
		{
			name:       "mysql_access_denied_no_password_1698",
			fullURL:    "jdbc:mysql://root@localhost:3306/testdb",
			connectErr: &mysql.MySQLError{Number: 1698, Message: "Access denied for user"},
			wantStatus: veles.ValidationInvalid,
			wantErr:    false,
		},
		{
			name:       "mysql_non_auth_error_returns_failed",
			fullURL:    "jdbc:mysql://root:secret@localhost:3306/testdb",
			connectErr: &mysql.MySQLError{Number: 1040, Message: "Too many connections"},
			wantStatus: veles.ValidationFailed,
			wantErr:    true,
		},
		{
			name:       "sqlserver_login_failed_18456",
			fullURL:    "jdbc:sqlserver://localhost:1433;user=sa;password=wrong;",
			connectErr: mssql.Error{Number: 18456, Message: "Login failed for user 'sa'"},
			wantStatus: veles.ValidationInvalid,
			wantErr:    false,
		},
		{
			name:    "sqlserver_login_failed_in_all_chain",
			fullURL: "jdbc:sqlserver://localhost:1433;user=sa;password=wrong;",
			connectErr: mssql.Error{
				Number: 4060,
				All: []mssql.Error{
					{Number: 18456, Message: "Login failed for user 'sa'"},
					{Number: 4060, Message: "Cannot open database"},
				},
			},
			wantStatus: veles.ValidationInvalid,
			wantErr:    false,
		},
		{
			name:       "sqlserver_non_auth_error_returns_failed",
			fullURL:    "jdbc:sqlserver://localhost:1433;user=sa;password=secret;",
			connectErr: mssql.Error{Number: 4060, Message: "Cannot open database"},
			wantStatus: veles.ValidationFailed,
			wantErr:    true,
		},
		{
			name:       "network_error_returns_failed",
			fullURL:    "jdbc:postgresql://admin:secret@localhost:5432/testdb",
			connectErr: errors.New("connection refused"),
			wantStatus: veles.ValidationFailed,
			wantErr:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := &jdbcurlcreds.Validator{
				Connector: &stubConnector{
					connectFn: func(_ context.Context, _ jdbcurlcreds.JDBCParsedURL) error {
						return tc.connectErr
					},
				},
			}
			got, err := v.Validate(t.Context(), jdbcurlcreds.Credentials{FullURL: tc.fullURL})
			if got != tc.wantStatus {
				t.Errorf("Validate(%q) status = %v, want %v", tc.fullURL, got, tc.wantStatus)
			}
			if tc.wantErr && err == nil {
				t.Errorf("Validate(%q) returned nil error, want non-nil error", tc.fullURL)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("Validate(%q) unexpected error: %v", tc.fullURL, err)
			}
		})
	}
}

func TestValidatorErrorsDoNotExposeCredentials(t *testing.T) {
	const sensitiveSecret = "SuperSensitiveP@ssw0rd123"
	cases := []struct {
		name    string
		fullURL string
	}{
		{
			name:    "unparseable_url_with_secret",
			fullURL: "not-a-url-" + sensitiveSecret,
		},
		{
			name:    "unsupported_protocol_with_secret",
			fullURL: "jdbc:oracle://admin:" + sensitiveSecret + "@localhost:1521/orcl",
		},
		{
			name:    "no_hosts_with_secret_in_userinfo",
			fullURL: "jdbc:postgresql://admin:" + sensitiveSecret + "@/testdb",
		},
		{
			name:    "no_hosts_with_secret_in_query",
			fullURL: "jdbc:mysql:///testdb?user=admin&password=" + sensitiveSecret,
		},
	}

	v := jdbcurlcreds.NewValidator()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, err := v.Validate(t.Context(), jdbcurlcreds.Credentials{FullURL: tc.fullURL})
			if status != veles.ValidationFailed {
				t.Errorf("Validate(%q) status = %v, want %v", tc.fullURL, status, veles.ValidationFailed)
			}
			if err == nil {
				t.Fatalf("Validate(%q) returned nil error, want non-nil error", tc.fullURL)
			}
			if strings.Contains(err.Error(), sensitiveSecret) {
				t.Errorf("Validate(%q) error exposed credentials: %q", tc.fullURL, err.Error())
			}
		})
	}
}

func TestRealSQLDBConnectorConnectSingleHost(t *testing.T) {
	cases := []struct {
		name      string
		parsed    jdbcurlcreds.JDBCParsedURL
		setupMock func(mock sqlmock.Sqlmock)
		wantErr   bool
		errSubstr string
	}{
		{
			name: "postgresql_ping_success",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "5432"}},
				Username: "admin",
				Password: "secret",
				Database: "testdb",
			},
			setupMock: func(mock sqlmock.Sqlmock) {
				mock.ExpectPing()
			},
		},
		{
			name: "postgresql_ping_failure",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "5432"}},
				Username: "admin",
				Password: "wrong",
				Database: "testdb",
			},
			setupMock: func(mock sqlmock.Sqlmock) {
				mock.ExpectPing().WillReturnError(&pq.Error{Code: "28P01", Message: "authentication failed"})
			},
			wantErr:   true,
			errSubstr: "ping failed",
		},
		{
			name: "postgresql_default_port_and_user",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "dbhost", Port: ""}},
				Username: "",
				Password: "secret",
				Database: "mydb",
			},
			setupMock: func(mock sqlmock.Sqlmock) {
				mock.ExpectPing()
			},
		},
		{
			name: "postgresql_rejects_unix_socket_host",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "/var/run/postgresql", Port: "5432"}},
				Username: "postgres",
				Password: "secret",
				Database: "mydb",
			},
			setupMock: nil,
			wantErr:   true,
			errSubstr: "invalid PostgreSQL host",
		},
		{
			name: "postgresql_rejects_abstract_unix_socket_host",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "@postgres", Port: "5432"}},
				Username: "postgres",
				Password: "secret",
				Database: "mydb",
			},
			setupMock: nil,
			wantErr:   true,
			errSubstr: "invalid PostgreSQL host",
		},
		{
			name: "postgresql_rejects_windows_path_host",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: `C:\postgresql`, Port: "5432"}},
				Username: "postgres",
				Password: "secret",
				Database: "mydb",
			},
			setupMock: nil,
			wantErr:   true,
			errSubstr: "invalid PostgreSQL host",
		},
		{
			name: "mysql_ping_success",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3306"}},
				Username: "myuser",
				Password: "mypass",
				Database: "mydb",
			},
			setupMock: func(mock sqlmock.Sqlmock) {
				mock.ExpectPing()
			},
		},
		{
			name: "mysql_ping_failure",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "3306"}},
				Username: "myuser",
				Password: "wrong",
				Database: "mydb",
			},
			setupMock: func(mock sqlmock.Sqlmock) {
				mock.ExpectPing().WillReturnError(&mysql.MySQLError{Number: 1045, Message: "access denied"})
			},
			wantErr:   true,
			errSubstr: "ping failed",
		},
		{
			name: "mysql_default_port_and_user",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "dbhost", Port: ""}},
				Username: "",
				Password: "secret",
				Database: "mydb",
			},
			setupMock: func(mock sqlmock.Sqlmock) {
				mock.ExpectPing()
			},
		},
		{
			name: "sqlserver_ping_success",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "sqlserver",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "1433"}},
				Username: "sa",
				Password: "P@ssw0rd",
				Database: "master",
			},
			setupMock: func(mock sqlmock.Sqlmock) {
				mock.ExpectPing()
			},
		},
		{
			name: "sqlserver_ipv6_host_ping_success",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol:               "sqlserver",
				Hosts:                  []jdbcurlcreds.JDBCHost{{Host: "::1", Port: "1433"}},
				Username:               "sa",
				Password:               "P@ssw0rd",
				Database:               "master",
				SSLMode:                "true",
				TrustServerCertificate: "true",
			},
			setupMock: func(mock sqlmock.Sqlmock) {
				mock.ExpectPing()
			},
		},
		{
			name: "sqlserver_ping_failure",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "sqlserver",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "1433"}},
				Username: "sa",
				Password: "wrong",
				Database: "master",
			},
			setupMock: func(mock sqlmock.Sqlmock) {
				mock.ExpectPing().WillReturnError(mssql.Error{Number: 18456, Message: "login failed"})
			},
			wantErr:   true,
			errSubstr: "ping failed",
		},
		{
			name: "sqlserver_default_port",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "sqlserver",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "dbhost", Port: ""}},
				Username: "sa",
				Password: "secret",
				Database: "testdb",
			},
			setupMock: func(mock sqlmock.Sqlmock) {
				mock.ExpectPing()
			},
		},
		{
			name: "unsupported_protocol",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "oracle",
				Hosts:    []jdbcurlcreds.JDBCHost{{Host: "localhost", Port: "1521"}},
				Username: "admin",
				Password: "secret",
				Database: "testdb",
			},
			setupMock: nil,
			wantErr:   true,
			errSubstr: "unsupported protocol",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			if tc.setupMock == nil {
				connector := &jdbcurlcreds.SQLDBConnector{
					OpenDBFunc: func(_ driver.Connector) *sql.DB {
						t.Fatal("OpenDBFunc should not be called")
						return nil
					},
				}
				err := connector.Connect(ctx, tc.parsed)
				if !tc.wantErr {
					t.Fatalf("Connect() unexpected error: %v", err)
				}
				if err == nil {
					t.Fatal("Connect() returned nil error, want non-nil error")
				}
				if !strings.Contains(err.Error(), tc.errSubstr) {
					t.Errorf("Connect() error = %q, want substring %q", err.Error(), tc.errSubstr)
				}
				return
			}

			db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
			if err != nil {
				t.Fatalf("failed to create sqlmock: %v", err)
			}
			defer func(db *sql.DB) {
				_ = db.Close()
			}(db)

			tc.setupMock(mock)

			connector := &jdbcurlcreds.SQLDBConnector{
				OpenDBFunc: func(c driver.Connector) *sql.DB {
					if c == nil {
						t.Fatal("OpenDBFunc received nil driver.Connector")
					}
					return db
				},
			}

			err = connector.Connect(ctx, tc.parsed)

			if tc.wantErr {
				if err == nil {
					t.Fatal("Connect() returned nil error, want non-nil error")
				}
				if tc.errSubstr != "" && !strings.Contains(err.Error(), tc.errSubstr) {
					t.Errorf("Connect() error = %q, want substring %q", err.Error(), tc.errSubstr)
				}
			} else if err != nil {
				t.Fatalf("Connect() unexpected error: %v", err)
			}

			if err := mock.ExpectationsWereMet(); err != nil {
				t.Errorf("unfulfilled sqlmock expectations: %v", err)
			}
		})
	}
}

func TestSQLDBConnectorConnectMultiHost(t *testing.T) {
	protocols := []struct {
		name    string
		parsed  jdbcurlcreds.JDBCParsedURL
		authErr error
	}{
		{
			name: "postgresql",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "postgresql",
				Hosts: []jdbcurlcreds.JDBCHost{
					{Host: "host1", Port: "5432"},
					{Host: "host2", Port: "5432"},
				},
				Username: "admin",
				Password: "secret",
				Database: "testdb",
			},
			authErr: &pq.Error{Code: "28P01", Message: "password authentication failed"},
		},
		{
			name: "mysql",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "mysql",
				Hosts: []jdbcurlcreds.JDBCHost{
					{Host: "host1", Port: "3306"},
					{Host: "host2", Port: "3306"},
				},
				Username: "root",
				Password: "secret",
				Database: "testdb",
			},
			authErr: &mysql.MySQLError{Number: 1045, Message: "Access denied"},
		},
		{
			name: "sqlserver",
			parsed: jdbcurlcreds.JDBCParsedURL{
				Protocol: "sqlserver",
				Hosts: []jdbcurlcreds.JDBCHost{
					{Host: "host1", Port: "1433"},
					{Host: "host2", Port: "1433"},
				},
				Username: "sa",
				Password: "secret",
				Database: "master",
			},
			authErr: mssql.Error{Number: 18456, Message: "Login failed"},
		},
	}

	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			t.Run("first_fails_second_succeeds", func(t *testing.T) {
				callCount := 0
				connector := &jdbcurlcreds.SQLDBConnector{
					OpenDBFunc: func(_ driver.Connector) *sql.DB {
						callCount++
						db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
						if err != nil {
							t.Fatalf("failed to create sqlmock: %v", err)
						}
						if callCount == 1 {
							mock.ExpectPing().WillReturnError(errors.New("host1 unreachable"))
						}
						if callCount == 2 {
							mock.ExpectPing()
						}
						return db
					},
				}
				if err := connector.Connect(t.Context(), p.parsed); err != nil {
					t.Fatalf("Connect() unexpected error: %v", err)
				}
			})

			t.Run("all_fail_transport", func(t *testing.T) {
				connector := &jdbcurlcreds.SQLDBConnector{
					OpenDBFunc: func(_ driver.Connector) *sql.DB {
						db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
						if err != nil {
							t.Fatalf("failed to create sqlmock: %v", err)
						}
						mock.ExpectPing().WillReturnError(errors.New("unreachable"))
						return db
					},
				}
				err := connector.Connect(t.Context(), p.parsed)
				if err == nil {
					t.Fatal("Connect() returned nil error, want non-nil error")
				}
				if !strings.Contains(err.Error(), "ping failed") {
					t.Errorf("Connect() error = %q, want substring %q", err.Error(), "ping failed")
				}
			})

			t.Run("all_fail_auth_returns_invalid", func(t *testing.T) {
				v := &jdbcurlcreds.Validator{
					Connector: &jdbcurlcreds.SQLDBConnector{
						OpenDBFunc: func(_ driver.Connector) *sql.DB {
							db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
							if err != nil {
								t.Fatalf("failed to create sqlmock: %v", err)
							}
							mock.ExpectPing().WillReturnError(p.authErr)
							return db
						},
					},
				}
				if p.name == "sqlserver" {
					// SQL Server uses semicolon syntax for single host; test multi-host via Connect directly.
					connErr := v.Connector.Connect(t.Context(), p.parsed)
					if connErr == nil {
						t.Fatal("Connect() returned nil error, want auth error")
					}
					return
				}
				fullURL := "jdbc:" + p.name + "://u:p@host1,host2/db"
				status, err := v.Validate(t.Context(), jdbcurlcreds.Credentials{FullURL: fullURL})
				if status != veles.ValidationInvalid {
					t.Errorf("Validate(%q) status = %v, want %v (err=%v)", fullURL, status, veles.ValidationInvalid, err)
				}
				if err != nil {
					t.Errorf("Validate(%q) unexpected error: %v", fullURL, err)
				}
			})

			t.Run("mixed_auth_and_transport_returns_failed", func(t *testing.T) {
				callCount := 0
				v := &jdbcurlcreds.Validator{
					Connector: &jdbcurlcreds.SQLDBConnector{
						OpenDBFunc: func(_ driver.Connector) *sql.DB {
							callCount++
							db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
							if err != nil {
								t.Fatalf("failed to create sqlmock: %v", err)
							}
							if callCount == 1 {
								mock.ExpectPing().WillReturnError(p.authErr)
							} else {
								mock.ExpectPing().WillReturnError(errors.New("connection refused"))
							}
							return db
						},
					},
				}
				if p.name == "sqlserver" {
					connErr := v.Connector.Connect(t.Context(), p.parsed)
					if connErr == nil || !strings.Contains(connErr.Error(), "connection refused") {
						t.Errorf("Connect() error = %v, want connection refused", connErr)
					}
					return
				}
				fullURL := "jdbc:" + p.name + "://u:p@host1,host2/db"
				status, err := v.Validate(t.Context(), jdbcurlcreds.Credentials{FullURL: fullURL})
				if status != veles.ValidationFailed {
					t.Errorf("Validate(%q) status = %v, want %v", fullURL, status, veles.ValidationFailed)
				}
				if err == nil {
					t.Errorf("Validate(%q) returned nil error, want non-nil error", fullURL)
				}
			})
		})
	}
}

func TestPostgresTLSNegotiationAndFallback(t *testing.T) {
	startNoSSLServer := func(t *testing.T) (string, string, *atomic.Int32) {
		t.Helper()
		l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		var conns atomic.Int32
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				conns.Add(1)
				wg.Add(1)
				go func(conn net.Conn) {
					defer wg.Done()
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

					// Read the full PostgreSQL packet (4-byte big-endian inclusive length)
					// before replying so closing the socket never leaves unread bytes in
					// the receive buffer (which triggers TCP RST on Windows).
					var hdr [4]byte
					if _, err := io.ReadFull(conn, hdr[:]); err != nil {
						return
					}
					pktLen := binary.BigEndian.Uint32(hdr[:])
					if pktLen < 8 || pktLen > 1<<16 {
						return
					}
					body := make([]byte, pktLen-4)
					if _, err := io.ReadFull(conn, body); err != nil {
						return
					}

					// PostgreSQL SSLRequest is 8 bytes: length=8, code=80877103 (0x04d2162f).
					if pktLen == 8 && binary.BigEndian.Uint32(body) == 80877103 {
						// Tell client SSL is not supported.
						_, _ = conn.Write([]byte{'N'})
					} else {
						// For plaintext startup packet, reply with PostgreSQL ErrorResponse (28P01).
						payload := []byte("SFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00")
						msgLen := len(payload) + 4
						resp := make([]byte, 0, 1+msgLen)
						resp = append(resp, 'E', byte(msgLen>>24), byte(msgLen>>16), byte(msgLen>>8), byte(msgLen))
						resp = append(resp, payload...)
						_, _ = conn.Write(resp)
					}

					// Half-close write side and wait for client EOF so the client reliably
					// reads the response before the socket closes.
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
					_, _ = io.Copy(io.Discard, conn)
				}(c)
			}
		}()
		t.Cleanup(func() {
			_ = l.Close()
			wg.Wait()
		})

		host, port, err := net.SplitHostPort(l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return host, port, &conns
	}

	cases := []struct {
		name       string
		urlForAddr func(addr string) string
		wantStatus veles.ValidationStatus
		wantErr    error
		wantConns  int32
	}{
		{
			name: "default_requires_tls_without_plaintext_fallback",
			urlForAddr: func(addr string) string {
				return "jdbc:postgresql://admin:wrong@" + addr + "/testdb"
			},
			wantStatus: veles.ValidationFailed,
			wantErr:    pq.ErrSSLNotSupported,
			wantConns:  1,
		},
		{
			name: "sslmode_prefer_falls_back_on_no_ssl",
			urlForAddr: func(addr string) string {
				return "jdbc:postgresql://admin:wrong@" + addr + "/testdb?sslmode=prefer"
			},
			wantStatus: veles.ValidationInvalid,
			wantErr:    nil,
			wantConns:  2,
		},
		{
			name: "sslmode_require_does_not_fall_back_to_plaintext",
			urlForAddr: func(addr string) string {
				return "jdbc:postgresql://admin:wrong@" + addr + "/testdb?sslmode=require"
			},
			wantStatus: veles.ValidationFailed,
			wantErr:    pq.ErrSSLNotSupported,
			wantConns:  1,
		},
		{
			name: "dsn_injection_in_password_cannot_override_pq_params",
			urlForAddr: func(addr string) string {
				// Space-delimited parameters in password would inject sslcert/sslmode in a DSN string.
				return "jdbc:postgresql://" + addr + "/testdb?user=admin&password=foo%20sslmode=disable%20sslcert=/nonexistent/cert&sslmode=require"
			},
			wantStatus: veles.ValidationFailed,
			wantErr:    pq.ErrSSLNotSupported,
			wantConns:  1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, port, conns := startNoSSLServer(t)
			v := jdbcurlcreds.NewValidator()
			fullURL := tc.urlForAddr(net.JoinHostPort(host, port))
			status, err := v.Validate(t.Context(), jdbcurlcreds.Credentials{FullURL: fullURL})
			if status != tc.wantStatus {
				t.Errorf("Validate(%q) status = %v, want %v", fullURL, status, tc.wantStatus)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Validate(%q) error = %v, want %v", fullURL, err, tc.wantErr)
			}
			if got := conns.Load(); got != tc.wantConns {
				t.Errorf("Validate(%q) server received %d connections, want %d", fullURL, got, tc.wantConns)
			}
		})
	}
}

func TestMySQLDatabaseCannotRedirectHost(t *testing.T) {
	// Bind two local loopback listeners so the test never dials an external host
	// even if a regression reintroduces DSN host redirection.
	intended, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	decoy, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		_ = intended.Close()
		t.Fatal(err)
	}

	var intendedConns atomic.Int32
	var decoyConns atomic.Int32
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := intended.Accept()
			if err != nil {
				return
			}
			intendedConns.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

				// Reply with a MySQL Initial Handshake ERR packet (1045 / 28000) so the
				// driver exits cleanly without unexpected EOF noise or TCP RST races.
				payload := append([]byte{0xff, byte(1045 & 0xff), byte(1045 >> 8), '#', '2', '8', '0', '0', '0'}, []byte("Access denied")...)
				pkt := make([]byte, 4+len(payload))
				pkt[0] = byte(len(payload))
				pkt[1] = byte(len(payload) >> 8)
				pkt[2] = byte(len(payload) >> 16)
				pkt[3] = 0 // sequence 0
				copy(pkt[4:], payload)
				_, _ = conn.Write(pkt)

				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := decoy.Accept()
			if err != nil {
				return
			}
			decoyConns.Add(1)
			_ = c.Close()
		}
	}()

	t.Cleanup(func() {
		_ = intended.Close()
		_ = decoy.Close()
		wg.Wait()
	})

	// Previously, "/" in Database caused mysql.ParseDSN to redirect to the
	// injected @tcp(...) address instead of the URL's authority host.
	fullURL := "jdbc:mysql://u:p@" + intended.Addr().String() + "/ignored/@tcp(" + decoy.Addr().String() + ")/db"
	v := jdbcurlcreds.NewValidator()
	status, err := v.Validate(t.Context(), jdbcurlcreds.Credentials{FullURL: fullURL})
	if status != veles.ValidationInvalid {
		t.Errorf("Validate(%q) status = %v, want %v", fullURL, status, veles.ValidationInvalid)
	}
	if err != nil {
		t.Errorf("Validate(%q) unexpected error: %v", fullURL, err)
	}
	if got := intendedConns.Load(); got != 1 {
		t.Errorf("Validate(%q) intended server received %d connections, want 1", fullURL, got)
	}
	if got := decoyConns.Load(); got != 0 {
		t.Errorf("Validate(%q) decoy server received %d connections, want 0 (possible host redirection)", fullURL, got)
	}
}
