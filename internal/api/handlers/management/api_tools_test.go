package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v7/sdk/config"
)

type apiToolsRecordingStore struct {
	mu    sync.Mutex
	saves []*coreauth.Auth
}

func (s *apiToolsRecordingStore) List(context.Context) ([]*coreauth.Auth, error) {
	return nil, nil
}

func (s *apiToolsRecordingStore) Save(_ context.Context, auth *coreauth.Auth) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves = append(s.saves, auth.Clone())
	return auth.FileName, nil
}

func (s *apiToolsRecordingStore) Delete(context.Context, string) error {
	return nil
}

func (s *apiToolsRecordingStore) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves = nil
}

func (s *apiToolsRecordingStore) lastSave() *coreauth.Auth {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.saves) == 0 {
		return nil
	}
	return s.saves[len(s.saves)-1].Clone()
}

func TestAPICallTransportDirectBypassesGlobalProxy(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			SDKConfig: sdkconfig.SDKConfig{ProxyURL: "http://global-proxy.example.com:8080"},
		},
	}

	transport := h.apiCallTransport(&coreauth.Auth{ProxyURL: "direct"})
	httpTransport, ok := transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", transport)
	}
	if httpTransport.Proxy != nil {
		t.Fatal("expected direct transport to disable proxy function")
	}
}

func TestAPICallTransportInvalidAuthFallsBackToGlobalProxy(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			SDKConfig: sdkconfig.SDKConfig{ProxyURL: "http://global-proxy.example.com:8080"},
		},
	}

	transport := h.apiCallTransport(&coreauth.Auth{ProxyURL: "bad-value"})
	httpTransport, ok := transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", transport)
	}

	req, errRequest := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if errRequest != nil {
		t.Fatalf("http.NewRequest returned error: %v", errRequest)
	}

	proxyURL, errProxy := httpTransport.Proxy(req)
	if errProxy != nil {
		t.Fatalf("httpTransport.Proxy returned error: %v", errProxy)
	}
	if proxyURL == nil || proxyURL.String() != "http://global-proxy.example.com:8080" {
		t.Fatalf("proxy URL = %v, want http://global-proxy.example.com:8080", proxyURL)
	}
}

func TestAPICallTransportAPIKeyAuthFallsBackToConfigProxyURL(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			SDKConfig: sdkconfig.SDKConfig{ProxyURL: "http://global-proxy.example.com:8080"},
			GeminiKey: []config.GeminiKey{{
				APIKey:   "gemini-key",
				ProxyURL: "http://gemini-proxy.example.com:8080",
			}},
			ClaudeKey: []config.ClaudeKey{{
				APIKey:   "claude-key",
				ProxyURL: "http://claude-proxy.example.com:8080",
			}},
			CodexKey: []config.CodexKey{{
				APIKey:   "codex-key",
				ProxyURL: "http://codex-proxy.example.com:8080",
			}},
			XAIKey: []config.XAIKey{{
				APIKey:   "xai-key",
				ProxyURL: "http://xai-proxy.example.com:8080",
			}},
			OpenAICompatibility: []config.OpenAICompatibility{{
				Name:    "bohe",
				BaseURL: "https://bohe.example.com",
				APIKeyEntries: []config.OpenAICompatibilityAPIKey{{
					APIKey:   "compat-key",
					ProxyURL: "http://compat-proxy.example.com:8080",
				}},
			}},
		},
	}

	cases := []struct {
		name      string
		auth      *coreauth.Auth
		wantProxy string
	}{
		{
			name: "gemini",
			auth: &coreauth.Auth{
				Provider:   "gemini",
				Attributes: map[string]string{"api_key": "gemini-key"},
			},
			wantProxy: "http://gemini-proxy.example.com:8080",
		},
		{
			name: "claude",
			auth: &coreauth.Auth{
				Provider:   "claude",
				Attributes: map[string]string{"api_key": "claude-key"},
			},
			wantProxy: "http://claude-proxy.example.com:8080",
		},
		{
			name: "codex",
			auth: &coreauth.Auth{
				Provider:   "codex",
				Attributes: map[string]string{"api_key": "codex-key"},
			},
			wantProxy: "http://codex-proxy.example.com:8080",
		},
		{
			name: "xai",
			auth: &coreauth.Auth{
				Provider:   "xai",
				Attributes: map[string]string{"api_key": "xai-key"},
			},
			wantProxy: "http://xai-proxy.example.com:8080",
		},
		{
			name: "openai-compatibility",
			auth: &coreauth.Auth{
				Provider: "bohe",
				Attributes: map[string]string{
					"api_key":      "compat-key",
					"compat_name":  "bohe",
					"provider_key": "bohe",
				},
			},
			wantProxy: "http://compat-proxy.example.com:8080",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			transport := h.apiCallTransport(tc.auth)
			httpTransport, ok := transport.(*http.Transport)
			if !ok {
				t.Fatalf("transport type = %T, want *http.Transport", transport)
			}

			req, errRequest := http.NewRequest(http.MethodGet, "https://example.com", nil)
			if errRequest != nil {
				t.Fatalf("http.NewRequest returned error: %v", errRequest)
			}

			proxyURL, errProxy := httpTransport.Proxy(req)
			if errProxy != nil {
				t.Fatalf("httpTransport.Proxy returned error: %v", errProxy)
			}
			if proxyURL == nil || proxyURL.String() != tc.wantProxy {
				t.Fatalf("proxy URL = %v, want %s", proxyURL, tc.wantProxy)
			}
		})
	}
}

func TestAuthByIndexDistinguishesSharedAPIKeysAcrossProviders(t *testing.T) {
	t.Parallel()

	manager := coreauth.NewManager(nil, nil, nil)
	geminiAuth := &coreauth.Auth{
		ID:       "gemini:apikey:123",
		Provider: "gemini",
		Attributes: map[string]string{
			"api_key": "shared-key",
		},
	}
	compatAuth := &coreauth.Auth{
		ID:       "openai-compatibility:bohe:456",
		Provider: "bohe",
		Label:    "bohe",
		Attributes: map[string]string{
			"api_key":      "shared-key",
			"compat_name":  "bohe",
			"provider_key": "bohe",
		},
	}

	if _, errRegister := manager.Register(context.Background(), geminiAuth); errRegister != nil {
		t.Fatalf("register gemini auth: %v", errRegister)
	}
	if _, errRegister := manager.Register(context.Background(), compatAuth); errRegister != nil {
		t.Fatalf("register compat auth: %v", errRegister)
	}

	geminiIndex := geminiAuth.EnsureIndex()
	compatIndex := compatAuth.EnsureIndex()
	if geminiIndex == compatIndex {
		t.Fatalf("shared api key produced duplicate auth_index %q", geminiIndex)
	}

	h := &Handler{authManager: manager}

	gotGemini := h.authByIndex(geminiIndex)
	if gotGemini == nil {
		t.Fatal("expected gemini auth by index")
	}
	if gotGemini.ID != geminiAuth.ID {
		t.Fatalf("authByIndex(gemini) returned %q, want %q", gotGemini.ID, geminiAuth.ID)
	}

	gotCompat := h.authByIndex(compatIndex)
	if gotCompat == nil {
		t.Fatal("expected compat auth by index")
	}
	if gotCompat.ID != compatAuth.ID {
		t.Fatalf("authByIndex(compat) returned %q, want %q", gotCompat.ID, compatAuth.ID)
	}
}

func TestResolveTokenForAuthRefreshesAndPersistsExpiredXAIOAuth(t *testing.T) {
	t.Parallel()

	var gotFormMu sync.Mutex
	var gotForm map[string]string
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if errParseForm := r.ParseForm(); errParseForm != nil {
			t.Errorf("ParseForm() error = %v", errParseForm)
		}
		gotFormMu.Lock()
		gotForm = map[string]string{
			"grant_type":    r.Form.Get("grant_type"),
			"client_id":     r.Form.Get("client_id"),
			"refresh_token": r.Form.Get("refresh_token"),
		}
		gotFormMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "new-access",
			"refresh_token": "new-refresh",
			"token_type":    "Bearer",
			"expires_in":    21600,
		})
	}))
	defer tokenServer.Close()

	store := &apiToolsRecordingStore{}
	manager := coreauth.NewManager(store, nil, nil)
	auth := &coreauth.Auth{
		ID:       "xai-expired.json",
		FileName: "xai-expired.json",
		Provider: "xai",
		Disabled: true,
		Status:   coreauth.StatusDisabled,
		Metadata: map[string]any{
			"type":           "xai",
			"auth_kind":      "oauth",
			"access_token":   "old-access",
			"refresh_token":  "old-refresh",
			"token_endpoint": tokenServer.URL,
			"expired":        time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
			"disabled":       true,
		},
	}
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("Register() error = %v", errRegister)
	}
	store.reset()

	managedAuth, ok := manager.GetByID(auth.ID)
	if !ok || managedAuth == nil {
		t.Fatal("expected registered xAI auth")
	}
	h := &Handler{authManager: manager}
	token, errResolve := h.resolveTokenForAuth(context.Background(), managedAuth)
	if errResolve != nil {
		t.Fatalf("resolveTokenForAuth() error = %v", errResolve)
	}
	if token != "new-access" {
		t.Fatalf("token = %q, want new-access", token)
	}

	gotFormMu.Lock()
	form := gotForm
	gotFormMu.Unlock()
	if form["grant_type"] != "refresh_token" {
		t.Fatalf("grant_type = %q, want refresh_token", form["grant_type"])
	}
	if strings.TrimSpace(form["client_id"]) == "" {
		t.Fatal("client_id is empty")
	}
	if form["refresh_token"] != "old-refresh" {
		t.Fatalf("refresh_token = %q, want old-refresh", form["refresh_token"])
	}

	saved := store.lastSave()
	if saved == nil {
		t.Fatal("expected refreshed auth to be persisted")
	}
	if !saved.Disabled || saved.Status != coreauth.StatusDisabled {
		t.Fatalf("disabled/status = %v/%s, want disabled", saved.Disabled, saved.Status)
	}
	if got := stringValue(saved.Metadata, "access_token"); got != "new-access" {
		t.Fatalf("persisted access_token = %q, want new-access", got)
	}
	if got := stringValue(saved.Metadata, "refresh_token"); got != "new-refresh" {
		t.Fatalf("persisted refresh_token = %q, want new-refresh", got)
	}
	if got := stringValue(saved.Metadata, "last_refresh"); got == "" {
		t.Fatal("persisted last_refresh is empty")
	}
	if disabled, okDisabled := saved.Metadata["disabled"].(bool); !okDisabled || !disabled {
		t.Fatalf("persisted metadata.disabled = %#v, want true", saved.Metadata["disabled"])
	}
}

func TestResolveTokenForAuthKeepsFreshXAIOAuthToken(t *testing.T) {
	t.Parallel()

	auth := &coreauth.Auth{
		Provider: "xai",
		Metadata: map[string]any{
			"auth_kind":     "oauth",
			"access_token":  "current-access",
			"refresh_token": "unused-refresh",
			"expired":       time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		},
	}
	token, errResolve := (&Handler{}).resolveTokenForAuth(context.Background(), auth)
	if errResolve != nil {
		t.Fatalf("resolveTokenForAuth() error = %v", errResolve)
	}
	if token != "current-access" {
		t.Fatalf("token = %q, want current-access", token)
	}
}

func TestResolveTokenForAuthUsesXAIAPIKey(t *testing.T) {
	t.Parallel()

	auth := &coreauth.Auth{
		Provider:   "xai",
		Attributes: map[string]string{"api_key": "xai-api-key"},
	}
	token, errResolve := (&Handler{}).resolveTokenForAuth(context.Background(), auth)
	if errResolve != nil {
		t.Fatalf("resolveTokenForAuth() error = %v", errResolve)
	}
	if token != "xai-api-key" {
		t.Fatalf("token = %q, want xai-api-key", token)
	}
}
