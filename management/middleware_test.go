package management

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateAccessTokenQueryMiddleware(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	foreignKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	validator := testTokenValidator(t, key)
	r := chi.NewRouter()
	r.Use(ValidateAccessTokenQueryMiddleware(validator))
	r.Get("/valid", func(w http.ResponseWriter, r *http.Request) {
		claims, ok := r.Context().Value(accessClaimsCtxKey).(*managementTokenClaims)
		assert.True(t, ok)
		assert.True(t, claims.verify())
		w.WriteHeader(http.StatusOK)
	})
	r.Get("/invalid", func(w http.ResponseWriter, r *http.Request) {
		_, ok := r.Context().Value(accessClaimsCtxKey).(*managementTokenClaims)
		assert.False(t, ok)
		w.WriteHeader(http.StatusOK)
	})

	ts := httptest.NewServer(r)
	defer ts.Close()

	// valid: with access_token query param
	path := "/valid?access_token=" + signToken(t, validManagementClaims(), key)
	resp, responseErr := testRequest(t, ts, "GET", path, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// invalid: token signed by a foreign key
	path = "/invalid?access_token=" + signToken(t, validManagementClaims(), foreignKey)
	resp, responseErr = testRequest(t, ts, "GET", path, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.NotNil(t, responseErr)
	assert.Equal(t, errMissingAccessToken, responseErr.Errors[0])

	// invalid: unset token
	path = "/invalid"
	resp, responseErr = testRequest(t, ts, "GET", path, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.NotNil(t, responseErr)
	assert.Equal(t, errMissingAccessToken, responseErr.Errors[0])

	// invalid: invalid token
	path = "/invalid?access_token=eyJ"
	resp, responseErr = testRequest(t, ts, "GET", path, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.NotNil(t, responseErr)
	assert.Equal(t, errMissingAccessToken, responseErr.Errors[0])
}

func TestValidateAccessTokenQueryMiddlewareNilValidator(t *testing.T) {
	t.Parallel()
	r := chi.NewRouter()
	r.Use(ValidateAccessTokenQueryMiddleware(nil))
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	ts := httptest.NewServer(r)
	defer ts.Close()

	resp, err := testRequest(t, ts, "GET", "/?access_token=anything", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.NotNil(t, err)
	require.Equal(t, errManagementDisabled, err.Errors[0])
}

func testRequest(t *testing.T, ts *httptest.Server, method, path string, body io.Reader) (*http.Response, *managementErrorResponse) {
	req, err := http.NewRequest(method, ts.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var claims managementErrorResponse
	err = json.NewDecoder(resp.Body).Decode(&claims)
	if err != nil {
		return resp, nil
	}
	defer resp.Body.Close()

	return resp, &claims
}
