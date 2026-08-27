package metrics

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"

	"github.com/cloudflare/cloudflared/diagnostic"
)

const (
	loopbackRemoteAddr    = "127.0.0.1:54321"
	nonLoopbackRemoteAddr = "192.0.2.1:54321"
)

func testHandler(t *testing.T) *http.ServeMux {
	t.Helper()

	log := zerolog.Nop()
	return newMetricsHandler(Config{
		DiagnosticHandler: diagnostic.NewDiagnosticHandler(
			&log, 0, nil, uuid.Nil, uuid.Nil, nil, map[string]string{}, nil,
		),
	}, &log)
}

func request(handler *http.ServeMux, target, remoteAddr string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.RemoteAddr = remoteAddr
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	return w
}

func TestPprofCmdlineEndpointIsBlocked(t *testing.T) {
	t.Parallel()

	handler := testHandler(t)

	assert.Equal(t, http.StatusForbidden, request(handler, "/debug/pprof/cmdline", loopbackRemoteAddr).Code)
	assert.Equal(t, http.StatusForbidden, request(handler, "/debug/pprof/cmdline", nonLoopbackRemoteAddr).Code)
}

func TestOtherPprofEndpointsStillWorkFromLoopback(t *testing.T) {
	t.Parallel()

	handler := testHandler(t)

	// /debug/pprof/ index should still be served by DefaultServeMux
	assert.Equal(t, http.StatusOK, request(handler, "/debug/pprof/", loopbackRemoteAddr).Code)
}

func TestSensitiveEndpointsAreLoopbackOnly(t *testing.T) {
	t.Parallel()

	handler := testHandler(t)
	targets := []string{
		"/debug/pprof/",
		"/debug/pprof/heap",
		"/debug/requests",
		"/debug/events",
		"/diag/configuration",
	}

	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, http.StatusForbidden, request(handler, target, nonLoopbackRemoteAddr).Code)
			assert.NotEqual(t, http.StatusForbidden, request(handler, target, loopbackRemoteAddr).Code)
		})
	}

	// The remaining diagnostic endpoints need collectors that are not wired up
	// in this handler, so only the rejection of non-loopback peers is asserted.
	for _, target := range []string{"/diag/tunnel", "/diag/system"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, http.StatusForbidden, request(handler, target, nonLoopbackRemoteAddr).Code)
		})
	}
}

func TestConfigEndpointIsLoopbackOnly(t *testing.T) {
	t.Parallel()

	log := zerolog.Nop()
	handler := newMetricsHandler(Config{
		DiagnosticHandler: diagnostic.NewDiagnosticHandler(
			&log, 0, nil, uuid.Nil, uuid.Nil, nil, map[string]string{}, nil,
		),
		Orchestrator: staticOrchestrator{},
	}, &log)

	assert.Equal(t, http.StatusForbidden, request(handler, "/config", nonLoopbackRemoteAddr).Code)

	local := request(handler, "/config", loopbackRemoteAddr)
	assert.Equal(t, http.StatusOK, local.Code)
	assert.JSONEq(t, `{"version":1}`, local.Body.String())
}

func TestPublicEndpointsAreNotRestricted(t *testing.T) {
	t.Parallel()

	handler := testHandler(t)
	targets := []string{"/metrics", "/healthcheck", "/quicktunnel"}

	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, http.StatusOK, request(handler, target, nonLoopbackRemoteAddr).Code)
		})
	}
}

func TestIsLoopbackRequest(t *testing.T) {
	t.Parallel()

	tests := []struct {
		remoteAddr string
		expected   bool
	}{
		{"127.0.0.1:1234", true},
		{"127.0.0.53:1234", true},
		{"[::1]:1234", true},
		{"192.0.2.1:1234", false},
		{"10.0.0.5:1234", false},
		{"[2001:db8::1]:1234", false},
		{"", false},
		{"not-an-ip", false},
		{"localhost:1234", false},
	}

	for _, test := range tests {
		t.Run(test.remoteAddr, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequest(http.MethodGet, "/config", nil)
			req.RemoteAddr = test.remoteAddr
			assert.Equal(t, test.expected, isLoopbackRequest(req))
		})
	}
}

type staticOrchestrator struct{}

func (staticOrchestrator) GetVersionedConfigJSON() ([]byte, error) {
	return []byte(`{"version":1}`), nil
}
