// Copyright (c) 2026 Linx Software, Inc.
//
// linx-agent-sa is licensed under Mulan PSL v2.
//
// You can use this software according to the terms and conditions of the Mulan PSL v2.
// You may obtain a copy of Mulan PSL v2 at:
//
// http://license.coscl.org.cn/MulanPSL2
//
// THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
// EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
// MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
// See the Mulan PSL v2 for more details.

package ai

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"example.com/linx-agent-sa/internal/common"
)

const openAIChatCompletionsPath = "chat/completions"

func NormalizeEndpoint(raw string) (endpoint string, apiURL string, host string, err error) {
	if strings.TrimSpace(raw) != raw || raw == "" || strings.Contains(raw, "\\") {
		return "", "", "", moduleError(common.ErrorCFGSchemaInvalid, "AI endpoint is invalid", nil, nil)
	}
	parsed, parseErr := url.Parse(raw)
	if parseErr != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", "", moduleError(common.ErrorCFGSchemaInvalid, "AI endpoint must be an HTTPS base URL", parseErr, nil)
	}
	if parsed.RawPath != "" || containsEncodedPathControl(parsed.EscapedPath()) {
		return "", "", "", moduleError(common.ErrorCFGSchemaInvalid, "AI endpoint contains an unsafe encoded path", nil, nil)
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == "." || segment == ".." {
			return "", "", "", moduleError(common.ErrorCFGSchemaInvalid, "AI endpoint path contains traversal segments", nil, nil)
		}
	}
	host, parseErr = normalizeHost(parsed.Hostname())
	if parseErr != nil {
		return "", "", "", parseErr
	}
	port := parsed.Port()
	if port != "" {
		if _, parseErr := net.LookupPort("tcp", port); parseErr != nil {
			return "", "", "", moduleError(common.ErrorCFGSchemaInvalid, "AI endpoint port is invalid", parseErr, nil)
		}
	}
	cleanPath := path.Clean("/" + strings.TrimPrefix(parsed.Path, "/"))
	if cleanPath == "/." || strings.Contains(cleanPath, "..") {
		return "", "", "", moduleError(common.ErrorCFGSchemaInvalid, "AI endpoint path is invalid", nil, nil)
	}
	if cleanPath == "/" {
		cleanPath = ""
	}
	parsed.Scheme = "https"
	parsed.Host = host
	if port != "" {
		parsed.Host = net.JoinHostPort(host, port)
	}
	parsed.Path = cleanPath
	parsed.RawPath = ""
	endpoint = strings.TrimSuffix(parsed.String(), "/")
	api := *parsed
	api.Path = path.Join(cleanPath, openAIChatCompletionsPath)
	apiURL = api.String()
	return endpoint, apiURL, host, nil
}

func containsEncodedPathControl(value string) bool {
	lower := strings.ToLower(value)
	for _, token := range []string{"%2f", "%5c", "%2e", "%00"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

type restrictedClient struct {
	client    *http.Client
	transport *http.Transport
}

func newRestrictedClient(endpoint string, allowedHosts []string, verifyTLS bool, roots *x509.CertPool) (*restrictedClient, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, moduleError(common.ErrorCFGSchemaInvalid, "AI endpoint cannot be parsed", err, nil)
	}
	host, err := normalizeHost(parsed.Hostname())
	if err != nil || !containsString(allowedHosts, host) {
		return nil, moduleError(common.ErrorCFGSchemaInvalid, "AI endpoint host is outside the allowlist", err, nil)
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	if roots != nil {
		// CertPool is mutable. Keep the provider's frozen transport policy
		// isolated from later caller changes and from other concurrent Jobs.
		roots = roots.Clone()
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:               nil,
		DisableCompression:  true,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			RootCAs:            roots,
			ServerName:         host,
			InsecureSkipVerify: !verifyTLS,
		},
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		addressHost, addressPort, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			return nil, moduleError(common.ErrorAINetwork, "AI connection address is invalid", splitErr, nil)
		}
		normalized, normalizeErr := normalizeHost(addressHost)
		if normalizeErr != nil || normalized != host || addressPort != port {
			return nil, moduleError(common.ErrorAINetwork, "AI connection target differs from the frozen endpoint", normalizeErr, nil)
		}
		addresses, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if lookupErr != nil || len(addresses) == 0 {
			return nil, moduleError(common.ErrorAINetwork, "AI endpoint DNS resolution failed", lookupErr, nil)
		}
		sort.Slice(addresses, func(i, j int) bool { return addresses[i].IP.String() < addresses[j].IP.String() })
		var failures []error
		for _, candidate := range addresses {
			connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.IP.String(), port))
			if dialErr == nil {
				return connection, nil
			}
			failures = append(failures, dialErr)
		}
		return nil, moduleError(common.ErrorAINetwork, "AI endpoint connection failed", errors.Join(failures...), nil)
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return fmt.Errorf("redirects are disabled")
		},
	}
	return &restrictedClient{client: client, transport: transport}, nil
}

func (c *restrictedClient) Close() error {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	return nil
}
