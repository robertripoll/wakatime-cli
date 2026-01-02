package api_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wakatime/wakatime-cli/pkg/api"
	"github.com/wakatime/wakatime-cli/pkg/version"

	"github.com/Azure/go-ntlmssp"
	"github.com/matishsiao/goInfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOption_WithAuth(t *testing.T) {
	ctx := t.Context()

	tests := map[string]struct {
		User            string
		AuthHeaderValue string
	}{
		"auth with user": {
			User:            "john",
			AuthHeaderValue: "Basic am9objpzZWNyZXQ=",
		},
		"auth without user": {
			AuthHeaderValue: "Basic c2VjcmV0",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			url, router, tearDown := setupTestServer()
			defer tearDown()

			var numCalls int

			router.HandleFunc("/", func(_ http.ResponseWriter, req *http.Request) {
				assert.Equal(t, []string{test.AuthHeaderValue}, req.Header["Authorization"])

				numCalls++
			})

			withAuth, err := api.WithAuth(api.BasicAuth{
				User:   test.User,
				Secret: "secret",
			})
			require.NoError(t, err)

			req, err := http.NewRequest(http.MethodGet, url, nil)
			require.NoError(t, err)

			c := api.NewClient("", []api.Option{withAuth}...)

			resp, err := c.Do(ctx, req)
			require.NoError(t, err)

			defer resp.Body.Close()

			assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
		})
	}
}

func TestOption_WithHostname(t *testing.T) {
	url, router, tearDown := setupTestServer()
	defer tearDown()

	var numCalls int

	router.HandleFunc("/", func(_ http.ResponseWriter, req *http.Request) {
		assert.Equal(t, []string{"my-computer"}, req.Header["X-Machine-Name"])

		numCalls++
	})

	opts := []api.Option{api.WithHostname("my-computer")}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)

	c := api.NewClient("", opts...)

	resp, err := c.Do(t.Context(), req)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
}

func TestOption_WithInvalidHostname(t *testing.T) {
	url, router, tearDown := setupTestServer()
	defer tearDown()

	var numCalls int

	router.HandleFunc("/", func(_ http.ResponseWriter, req *http.Request) {
		assert.Equal(t, []string{"my%2Bcomputer%0A"}, req.Header["X-Machine-Name"])

		numCalls++
	})

	opts := []api.Option{api.WithHostname("my+computer\n")}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)

	c := api.NewClient("", opts...)

	resp, err := c.Do(t.Context(), req)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
}

func TestOption_WithNTLM(t *testing.T) {
	ctx := t.Context()

	tests := map[string]string{
		"default":  `domain\\john:123456`,
		"useronly": `domain\\john`,
	}

	for name, proxyURL := range tests {
		t.Run(name, func(t *testing.T) {
			url, router, close := setupTestServer()
			defer close()

			var numCalls int

			router.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
				authHeader, ok := req.Header["Authorization"]
				if !ok {
					w.Header().Set("Www-Authenticate", "Basic xyxyxyx")
					w.WriteHeader(http.StatusUnauthorized)

					return
				}

				if strings.HasPrefix(authHeader[0], "Basic ") {
					w.Header().Set("Www-Authenticate", "NTLM xyxyxyx")
					w.WriteHeader(http.StatusUnauthorized)

					return
				}

				msg, err := ntlmssp.NewNegotiateMessage("", "")
				require.NoError(t, err)

				numCalls++

				assert.Equal(t, []string{"NTLM " + base64.StdEncoding.EncodeToString(msg)}, authHeader)

				w.WriteHeader(http.StatusOK)
			})

			withNTLM, err := api.WithNTLM(proxyURL)
			require.NoError(t, err)

			req, err := http.NewRequest(http.MethodGet, url+"/", nil)
			require.NoError(t, err)

			c := api.NewClient(url, []api.Option{withNTLM}...)

			resp, err := c.Do(ctx, req)
			require.NoError(t, err)

			assert.Equal(t, http.StatusOK, resp.StatusCode)

			defer resp.Body.Close()

			assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
		})
	}
}

func TestOption_WithNTLMRequestRetry(t *testing.T) {
	url, router, close := setupTestServer()
	defer close()

	ctx := t.Context()

	var numCalls int

	router.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		// provoking a request error on first request to trigger ntlm retry
		if numCalls == 0 {
			numCalls++

			hj, ok := w.(http.Hijacker)
			require.True(t, ok)

			conn, _, err := hj.Hijack()
			require.NoError(t, err)
			conn.Close()

			return
		}

		authHeader, ok := req.Header["Authorization"]
		if !ok {
			w.Header().Set("Www-Authenticate", "Basic xyxyxyx")
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		if strings.HasPrefix(authHeader[0], "Basic ") {
			w.Header().Set("WWW-Authenticate", "NTLM xyxyxyx")
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		msg, err := ntlmssp.NewNegotiateMessage("", "")
		require.NoError(t, err)

		numCalls++

		assert.Equal(t, []string{"NTLM " + base64.StdEncoding.EncodeToString(msg)}, authHeader)

		w.WriteHeader(http.StatusOK)
	})

	withNTLMRetry, err := api.WithNTLMRequestRetry(ctx, `domain\\john:secret`)
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)

	c := api.NewClient("", []api.Option{withNTLMRetry}...)

	resp, err := c.Do(ctx, req)
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	defer resp.Body.Close()

	assert.Eventually(t, func() bool { return numCalls == 2 }, time.Second, 50*time.Millisecond)
}

func TestOption_WithProxy(t *testing.T) {
	url, router, tearDown := setupTestServer()
	defer tearDown()

	var numCalls int

	router.HandleFunc("/", func(_ http.ResponseWriter, _ *http.Request) {
		numCalls++
	})

	withProxy, err := api.WithProxy(url)
	require.NoError(t, err)

	opts := []api.Option{withProxy}

	req, err := http.NewRequest(http.MethodGet, "http://example.org", nil)
	require.NoError(t, err)

	c := api.NewClient("", opts...)

	resp, err := c.Do(t.Context(), req)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
}

func TestOption_WithUserAgent(t *testing.T) {
	url, router, tearDown := setupTestServer()
	defer tearDown()

	ctx := t.Context()

	var numCalls int

	router.HandleFunc("/", func(_ http.ResponseWriter, req *http.Request) {
		info, err := goInfo.GetInfo()
		require.NoError(t, err)

		expected := fmt.Sprintf(
			"wakatime/%s (%s-%s-%s) %s testplugin",
			version.Version,
			runtime.GOOS,
			info.Core,
			info.Platform,
			runtime.Version(),
		)
		assert.Equal(t, []string{expected}, req.Header["User-Agent"])

		numCalls++
	})

	opts := []api.Option{api.WithUserAgent(ctx, "testplugin")}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)

	c := api.NewClient("", opts...)

	resp, err := c.Do(ctx, req)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
}

func TestOption_WithUserAgentUnknownPlugin(t *testing.T) {
	url, router, tearDown := setupTestServer()
	defer tearDown()

	ctx := t.Context()

	var numCalls int

	router.HandleFunc("/", func(_ http.ResponseWriter, req *http.Request) {
		info, err := goInfo.GetInfo()
		require.NoError(t, err)

		expected := fmt.Sprintf(
			"wakatime/%s (%s-%s-%s) %s Unknown/0",
			version.Version,
			runtime.GOOS,
			info.Core,
			info.Platform,
			runtime.Version(),
		)
		assert.Equal(t, []string{expected}, req.Header["User-Agent"])

		numCalls++
	})

	opts := []api.Option{api.WithUserAgent(ctx, "")}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)

	c := api.NewClient("", opts...)

	resp, err := c.Do(ctx, req)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
}

func TestOption_WithTimezone(t *testing.T) {
	url, router, tearDown := setupTestServer()
	defer tearDown()

	var numCalls int

	router.HandleFunc("/", func(_ http.ResponseWriter, req *http.Request) {
		assert.Equal(t, []string{"America/Sao_Paulo"}, req.Header["Timezone"])

		numCalls++
	})

	opts := []api.Option{api.WithTimezone("America/Sao_Paulo")}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)

	c := api.NewClient("", opts...)

	resp, err := c.Do(t.Context(), req)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
}

func TestOption_WithCustomHeaders(t *testing.T) {
	url, router, tearDown := setupTestServer()
	defer tearDown()

	var numCalls int

	router.HandleFunc("/", func(_ http.ResponseWriter, req *http.Request) {
		assert.Equal(t, []string{"value1"}, req.Header["X-Custom-Header-1"])
		assert.Equal(t, []string{"value2"}, req.Header["X-Custom-Header-2"])

		numCalls++
	})

	customHeaders := map[string]string{
		"X-Custom-Header-1": "value1",
		"X-Custom-Header-2": "value2",
	}

	opts := []api.Option{api.WithCustomHeaders(customHeaders)}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)

	c := api.NewClient("", opts...)

	resp, err := c.Do(t.Context(), req)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
}

func TestOption_WithCustomHeaders_Empty(t *testing.T) {
	url, router, tearDown := setupTestServer()
	defer tearDown()

	var numCalls int

	router.HandleFunc("/", func(_ http.ResponseWriter, _ *http.Request) {
		numCalls++
	})

	customHeaders := map[string]string{}

	opts := []api.Option{api.WithCustomHeaders(customHeaders)}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)

	c := api.NewClient("", opts...)

	resp, err := c.Do(t.Context(), req)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
}

func TestOption_WithCustomHeaders_RestrictedHeaders(t *testing.T) {
	url, router, tearDown := setupTestServer()
	defer tearDown()

	var numCalls int

	router.HandleFunc("/", func(_ http.ResponseWriter, req *http.Request) {
		// Verify restricted standard HTTP headers are NOT overridden
		assert.NotEqual(t, "evil.com", req.Header.Get("Host"))
		assert.NotEqual(t, "999", req.Header.Get("Content-Length"))
		
		// Verify restricted WakaTime CLI headers are NOT overridden
		assert.NotEqual(t, "evil-user-agent", req.Header.Get("User-Agent"))
		assert.NotEqual(t, "evil-auth", req.Header.Get("Authorization"))
		assert.NotEqual(t, "text/plain", req.Header.Get("Accept"))
		assert.NotEqual(t, "text/plain", req.Header.Get("Content-Type"))
		assert.NotEqual(t, "evil-host", req.Header.Get("X-Machine-Name"))
		assert.NotEqual(t, "UTC", req.Header.Get("Timezone"))
		
		// Verify non-restricted header IS set
		assert.Equal(t, "allowed-value", req.Header.Get("X-Allowed-Header"))

		numCalls++
	})

	customHeaders := map[string]string{
		// Standard HTTP headers that should be filtered out
		"Host":              "evil.com",
		"Content-Length":    "999",
		"Connection":        "keep-alive",
		"Transfer-Encoding": "chunked",
		
		// WakaTime CLI headers that should be filtered out
		"User-Agent":     "evil-user-agent",
		"Authorization":  "evil-auth",
		"Accept":         "text/plain",
		"Content-Type":   "text/plain",
		"X-Machine-Name": "evil-host",
		"Timezone":       "UTC",
		
		// Non-restricted header that should be allowed
		"X-Allowed-Header": "allowed-value",
	}

	opts := []api.Option{api.WithCustomHeaders(customHeaders)}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)

	c := api.NewClient("", opts...)

	resp, err := c.Do(t.Context(), req)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
}

func TestOption_WithCustomHeaders_Nil(t *testing.T) {
	url, router, tearDown := setupTestServer()
	defer tearDown()

	var numCalls int

	router.HandleFunc("/", func(_ http.ResponseWriter, _ *http.Request) {
		numCalls++
	})

	opts := []api.Option{api.WithCustomHeaders(nil)}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)

	c := api.NewClient("", opts...)

	resp, err := c.Do(t.Context(), req)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Eventually(t, func() bool { return numCalls == 1 }, time.Second, 50*time.Millisecond)
}
