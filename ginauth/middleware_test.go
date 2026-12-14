package ginauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ardynlabs/ardyncommon/api"
	"github.com/ardynlabs/ardyncommon/auth"
	"github.com/ardynlabs/ardyncommon/authorization"
	"github.com/gin-gonic/gin"
)

const (
	unauthorizedDetail = "Valid authentication credentials are required."
	forbiddenDetail    = "You do not have permission to perform this action."
)

func TestMain(m *testing.M) {
	gin.SetMode(gin.TestMode)
	os.Exit(m.Run())
}

type verifierFunc func(string) (auth.Claims, error)

func (function verifierFunc) Verify(token string) (auth.Claims, error) { return function(token) }

func testPolicy(resource, method string, roles ...string) authorization.ResourcePolicy {
	return authorization.ResourcePolicy{Resource: resource, Method: method, Roles: roles}
}

func testPolicies(resources ...authorization.ResourcePolicy) []authorization.ResourcePolicy {
	return resources
}

func testClaims(userID string, roles ...string) auth.Claims {
	return auth.Claims{Subject: auth.Subject{UserID: userID, Roles: roles}}
}

func newTestMiddleware(t *testing.T, verifier auth.Verifier, resources []authorization.ResourcePolicy) *Middleware {
	t.Helper()
	middleware, err := NewWithPolicies(verifier, resources)
	if err != nil {
		t.Fatalf("NewWithPolicies() error = %v", err)
	}
	if middleware == nil {
		t.Fatal("NewWithPolicies() returned nil middleware")
	}
	return middleware
}

func newTestVerifier(calls *atomic.Int64, tokenClaims map[string]auth.Claims) verifierFunc {
	return func(token string) (auth.Claims, error) {
		if calls != nil {
			calls.Add(1)
		}
		if token == "verifier-error" {
			return auth.Claims{}, errors.New("verifier failed")
		}
		claims, ok := tokenClaims[token]
		if !ok {
			return auth.Claims{}, errors.New("invalid token")
		}
		claims.Roles = append([]string(nil), claims.Roles...)
		return claims, nil
	}
}

func testMiddleware(t *testing.T, tokens map[string]auth.Claims, resources ...authorization.ResourcePolicy) (*Middleware, *atomic.Int64) {
	t.Helper()
	calls := &atomic.Int64{}
	return newTestMiddleware(t, newTestVerifier(calls, tokens), resources), calls
}

func noContent(context *gin.Context) {
	context.Status(http.StatusNoContent)
}

func serve(router *gin.Engine, method, target, authorizationHeader string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, nil)
	if authorizationHeader != "" {
		request.Header.Set("Authorization", authorizationHeader)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func assertProblem(t *testing.T, response *httptest.ResponseRecorder, status int, title, detail string) {
	t.Helper()
	if response.Code != status {
		t.Fatalf("status = %d, want %d; body = %s", response.Code, status, response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Fatalf("Content-Type = %q, want application/problem+json", got)
	}
	var problem api.Problem
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem response %q: %v", response.Body.String(), err)
	}
	want := api.Problem{Status: status, Title: title, Detail: detail}
	if problem != want {
		t.Fatalf("problem = %#v, want %#v", problem, want)
	}
}

func assertResponse(t *testing.T, response *httptest.ResponseRecorder, status int) {
	t.Helper()
	switch status {
	case http.StatusUnauthorized:
		assertProblem(t, response, status, "Unauthorized", unauthorizedDetail)
	case http.StatusForbidden:
		assertProblem(t, response, status, "Forbidden", forbiddenDetail)
	default:
		if response.Code != status {
			t.Fatalf("status = %d, want %d; body = %s", response.Code, status, response.Body.String())
		}
	}
}

func checkCalls(t *testing.T, calls *atomic.Int64, want int64) {
	t.Helper()
	if got := calls.Load(); got != want {
		t.Fatalf("verifier calls = %d, want %d", got, want)
	}
}

func TestExtractBearerNeverPanicsOnMalformedHeaders(t *testing.T) {
	t.Parallel()
	for _, header := range []string{"", "Basic abc", "Bearer", "Bearer    ", "x", "Bearer a b"} {
		if _, err := ExtractBearer(header); !errors.Is(err, ErrInvalidBearerHeader) {
			t.Errorf("ExtractBearer(%q) error = %v, want ErrInvalidBearerHeader", header, err)
		}
	}
	if token, err := ExtractBearer("bearer token"); err != nil || token != "token" {
		t.Fatalf("ExtractBearer() = %q, %v", token, err)
	}
}

func TestNewWithPoliciesValidation(t *testing.T) {
	verifier := verifierFunc(func(string) (auth.Claims, error) {
		return testClaims("user-1", "reader"), nil
	})
	for name, resources := range map[string][]authorization.ResourcePolicy{
		"nil resources":   nil,
		"empty resources": {},
	} {
		t.Run(name, func(t *testing.T) {
			middleware, err := NewWithPolicies(verifier, resources)
			if err != nil || middleware == nil || !middleware.initialized || middleware.policies == nil {
				t.Fatalf("NewWithPolicies() = %#v, %v; want initialized middleware", middleware, err)
			}
		})
	}
	if middleware, err := NewWithPolicies(nil, nil); err != nil || middleware == nil || !middleware.initialized {
		t.Fatalf("NewWithPolicies(nil verifier, nil resources) = %#v, %v; want initialized middleware", middleware, err)
	}

	invalid := []struct {
		name      string
		resources []authorization.ResourcePolicy
	}{
		{"invalid method", testPolicies(testPolicy("/users", "FETCH", "reader"))},
		{"malformed resource", testPolicies(testPolicy("/users?active=true", "GET", "reader"))},
		{"missing roles", testPolicies(authorization.ResourcePolicy{Resource: "/users", Method: "GET"})},
		{"duplicate policy", testPolicies(testPolicy("/users", "get", "reader"), testPolicy("/users", "GET", "editor"))},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			middleware, err := NewWithPolicies(verifier, test.resources)
			if err == nil || middleware != nil {
				t.Fatalf("NewWithPolicies() = %#v, %v; want nil middleware and validation error", middleware, err)
			}
		})
	}
}

func TestRequireAuthenticationBehavior(t *testing.T) {
	middleware, calls := testMiddleware(t, map[string]auth.Claims{
		"valid":       testClaims("user-1", "reader", "editor"),
		"any-role":    testClaims("user-1", "outsider", "reader"),
		"analyst":     testClaims("user-1", "analyst"),
		"wrong-role":  testClaims("user-1", "writer"),
		"no-roles":    testClaims("user-1"),
		"empty-roles": auth.Claims{Subject: auth.Subject{UserID: "user-1", Roles: []string{}}},
		"reader":      testClaims("user-1", "reader"),
		"downloader":  testClaims("user-1", "downloader"),
		"guest":       testClaims("user-1", "guest"),
		"Reader":      testClaims("user-1", "Reader"),
		"admin":       testClaims("user-1", "admin"),
	},
		testPolicy("/protected", http.MethodGet, "reader", "analyst"),
		testPolicy("/users/:id", http.MethodGet, "reader"),
		testPolicy("/files/*path", http.MethodGet, "downloader"),
	)

	called := ""
	var capturedClaims auth.Claims
	var capturedClaimsOK bool
	var capturedUserID string
	var capturedRoles []string
	router := gin.New()
	router.GET("/public", func(context *gin.Context) {
		called = "public"
		if _, ok := ClaimsFromContext(context); ok {
			context.Status(http.StatusInternalServerError)
			return
		}
		noContent(context)
	})
	router.GET("/protected", middleware.RequireAuthentication(), func(context *gin.Context) {
		called = "protected"
		capturedClaims, capturedClaimsOK = ClaimsFromContext(context)
		capturedUserID = context.GetString(UserIDContextKey)
		rawRoles, exists := context.Get(RolesContextKey)
		capturedRoles, _ = rawRoles.([]string)
		if !capturedClaimsOK || !exists {
			context.Status(http.StatusInternalServerError)
			return
		}
		noContent(context)
	})
	router.GET("/health", middleware.RequireAuthentication(), func(context *gin.Context) {
		called = "health"
		noContent(context)
	})
	router.GET("/users/:id", middleware.RequireAuthentication(), func(context *gin.Context) {
		called = "user"
		if context.Param("id") != "42" || context.Query("verbose") != "true" {
			context.Status(http.StatusInternalServerError)
			return
		}
		noContent(context)
	})
	router.POST("/users/:id", middleware.RequireAuthentication(), func(context *gin.Context) {
		called = "post-user"
		noContent(context)
	})
	router.GET("/files/*path", middleware.RequireAuthentication(), func(context *gin.Context) {
		called = "files"
		if context.Param("path") == "" || context.Query("download") != "1" {
			context.Status(http.StatusInternalServerError)
			return
		}
		noContent(context)
	})

	tests := []struct {
		name, method, target, header string
		status                       int
		calls                        int64
		called                       string
		checkContext                 bool
	}{
		{"missing credentials", http.MethodGet, "/protected", "", http.StatusUnauthorized, 0, "", false},
		{"malformed header", http.MethodGet, "/protected", "Basic abc", http.StatusUnauthorized, 0, "", false},
		{"verifier error", http.MethodGet, "/protected", "Bearer verifier-error", http.StatusUnauthorized, 1, "", false},
		{"invalid token", http.MethodGet, "/protected", "Bearer invalid", http.StatusUnauthorized, 1, "", false},
		{"wrong role denied", http.MethodGet, "/protected", "Bearer wrong-role", http.StatusForbidden, 1, "", false},
		{"nil roles denied", http.MethodGet, "/protected", "Bearer no-roles", http.StatusForbidden, 1, "", false},
		{"empty roles denied", http.MethodGet, "/protected", "Bearer empty-roles", http.StatusForbidden, 1, "", false},
		{"case-sensitive role denied", http.MethodGet, "/protected", "Bearer Reader", http.StatusForbidden, 1, "", false},
		{"admin has no bypass", http.MethodGet, "/protected", "Bearer admin", http.StatusForbidden, 1, "", false},
		{"allowed role sets verified context", http.MethodGet, "/protected", "Bearer valid", http.StatusNoContent, 1, "protected", true},
		{"any listed role allowed", http.MethodGet, "/protected", "Bearer analyst", http.StatusNoContent, 1, "protected", false},
		{"any token role matches", http.MethodGet, "/protected", "Bearer any-role", http.StatusNoContent, 1, "protected", false},
		{"param and query route allowed", http.MethodGet, "/users/42?verbose=true", "Bearer reader", http.StatusNoContent, 1, "user", false},
		{"param route wrong role denied", http.MethodGet, "/users/42?verbose=true", "Bearer guest", http.StatusForbidden, 1, "", false},
		{"catch-all and query allowed", http.MethodGet, "/files/a/b.txt?download=1", "Bearer downloader", http.StatusNoContent, 1, "files", false},
		{"catch-all wrong role denied", http.MethodGet, "/files/a/b.txt?download=1", "Bearer guest", http.StatusForbidden, 1, "", false},
		{"unlisted path still requires JWT", http.MethodGet, "/health", "", http.StatusUnauthorized, 0, "", false},
		{"unlisted path allows JWT without roles", http.MethodGet, "/health", "Bearer no-roles", http.StatusNoContent, 1, "health", false},
		{"unlisted method allows guest", http.MethodPost, "/users/42", "Bearer guest", http.StatusNoContent, 1, "post-user", false},
		{"unlisted method allows JWT without roles", http.MethodPost, "/users/42", "Bearer no-roles", http.StatusNoContent, 1, "post-user", false},
		{"public route without middleware", http.MethodGet, "/public", "", http.StatusNoContent, 0, "public", false},
		{"public route ignores malformed token", http.MethodGet, "/public", "Basic abc", http.StatusNoContent, 0, "public", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			calls.Store(0)
			called = ""
			capturedClaims, capturedClaimsOK, capturedUserID, capturedRoles = auth.Claims{}, false, "", nil
			assertResponse(t, serve(router, test.method, test.target, test.header), test.status)
			checkCalls(t, calls, test.calls)
			if called != test.called {
				t.Fatalf("handler called = %q, want %q", called, test.called)
			}
			if !test.checkContext {
				return
			}
			if !capturedClaimsOK || capturedClaims.UserID != "user-1" || !slices.Equal(capturedClaims.Roles, []string{"reader", "editor"}) {
				t.Fatalf("context claims = %#v, ok = %v", capturedClaims, capturedClaimsOK)
			}
			if capturedUserID != "user-1" || !slices.Equal(capturedRoles, []string{"reader", "editor"}) {
				t.Fatalf("context user ID = %q, roles = %v", capturedUserID, capturedRoles)
			}
		})
	}
	if _, ok := ClaimsFromContext(nil); ok {
		t.Fatal("ClaimsFromContext(nil) = true, want false")
	}
}

func TestRequireAnyRoleCombinesExplicitAndConfiguredRestrictions(t *testing.T) {
	middleware, calls := testMiddleware(t, map[string]auth.Claims{
		"reader": testClaims("user-1", "reader"),
		"editor": testClaims("user-1", "editor"),
		"both":   testClaims("user-1", "reader", "editor"),
		"admin":  testClaims("user-1", "admin"),
	}, testPolicy("/protected", http.MethodGet, "reader", "analyst"))

	called := ""
	mark := func(name string) gin.HandlerFunc {
		return func(context *gin.Context) {
			called = name
			noContent(context)
		}
	}
	router := gin.New()
	router.GET("/protected", middleware.RequireAnyRole("editor"), mark("protected"))
	router.GET("/unlisted", middleware.RequireAnyRole("admin"), mark("unlisted"))
	router.GET("/empty", middleware.RequireAnyRole(), mark("empty"))

	tests := []struct {
		name, target, header string
		status               int
		calls                int64
		called               string
	}{
		{"policy allows reader but explicit role fails", "/protected", "Bearer reader", http.StatusForbidden, 1, ""},
		{"explicit role allows editor but policy fails", "/protected", "Bearer editor", http.StatusForbidden, 1, ""},
		{"both restrictions pass", "/protected", "Bearer both", http.StatusNoContent, 1, "protected"},
		{"admin has no bypass", "/protected", "Bearer admin", http.StatusForbidden, 1, ""},
		{"missing auth remains 401", "/protected", "", http.StatusUnauthorized, 0, ""},
		{"unlisted explicit admin passes", "/unlisted", "Bearer admin", http.StatusNoContent, 1, "unlisted"},
		{"unlisted explicit reader denied", "/unlisted", "Bearer reader", http.StatusForbidden, 1, ""},
		{"unlisted missing auth", "/unlisted", "", http.StatusUnauthorized, 0, ""},
		{"empty explicit role list denies", "/empty", "Bearer admin", http.StatusForbidden, 1, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			calls.Store(0)
			called = ""
			assertResponse(t, serve(router, http.MethodGet, test.target, test.header), test.status)
			checkCalls(t, calls, test.calls)
			if called != test.called {
				t.Fatalf("handler called = %q, want %q", called, test.called)
			}
		})
	}
}

func TestCachedRolesIndependentFromExportedContextClaims(t *testing.T) {
	middleware, calls := testMiddleware(t, map[string]auth.Claims{
		"valid": testClaims("user-1", "reader"),
	}, testPolicy("/protected", http.MethodGet, "reader"))

	handlerCalled := false
	router := gin.New()
	router.GET("/protected",
		middleware.RequireAuthentication(),
		func(context *gin.Context) {
			claims, ok := ClaimsFromContext(context)
			if !ok || len(claims.Roles) == 0 {
				context.AbortWithStatus(http.StatusInternalServerError)
				return
			}
			claims.Roles[0] = "admin"
			context.Set(ClaimsContextKey, claims)
			if rawRoles, exists := context.Get(RolesContextKey); exists {
				if roles, ok := rawRoles.([]string); ok && len(roles) > 0 {
					roles[0] = "admin"
				}
			}
			context.Set(RolesContextKey, []string{"admin"})
		},
		middleware.RequireAnyRole("admin"),
		func(context *gin.Context) {
			handlerCalled = true
			noContent(context)
		},
	)

	assertResponse(t, serve(router, http.MethodGet, "/protected", "Bearer valid"), http.StatusForbidden)
	if handlerCalled {
		t.Fatal("handler called after exported context role mutation")
	}
	checkCalls(t, calls, 1)
}

func TestChainedMiddlewareVerifiesOnce(t *testing.T) {
	type step func(*Middleware) gin.HandlerFunc
	requireAuth := func(middleware *Middleware) gin.HandlerFunc { return middleware.RequireAuthentication() }
	requireReader := func(middleware *Middleware) gin.HandlerFunc { return middleware.RequireAnyRole("reader") }
	enforce := func(middleware *Middleware) gin.HandlerFunc { return middleware.EnforcePolicies() }
	chains := []struct {
		path  string
		steps []step
	}{
		{"/double-auth", []step{requireAuth, requireAuth}},
		{"/auth-role", []step{requireAuth, requireReader}},
		{"/role-auth", []step{requireReader, requireAuth}},
		{"/enforce-auth", []step{enforce, requireAuth}},
		{"/enforce-role", []step{enforce, requireReader}},
		{"/auth-enforce", []step{requireAuth, enforce}},
		{"/enforce-enforce", []step{enforce, enforce}},
	}
	var resources []authorization.ResourcePolicy
	for _, chain := range chains {
		resources = append(resources, testPolicy(chain.path, http.MethodGet, "reader"))
	}
	middleware, calls := testMiddleware(t, map[string]auth.Claims{
		"valid": testClaims("user-1", "reader"),
	}, resources...)
	router := gin.New()
	for _, chain := range chains {
		handlers := []gin.HandlerFunc{}
		for _, step := range chain.steps {
			handlers = append(handlers, step(middleware))
		}
		handlers = append(handlers, noContent)
		router.GET(chain.path, handlers...)
	}
	for _, chain := range chains {
		t.Run(chain.path, func(t *testing.T) {
			calls.Store(0)
			assertResponse(t, serve(router, http.MethodGet, chain.path, "Bearer valid"), http.StatusNoContent)
			checkCalls(t, calls, 1)
		})
	}
	t.Run("invalid token verified once", func(t *testing.T) {
		calls.Store(0)
		assertResponse(t, serve(router, http.MethodGet, "/auth-enforce", "Bearer invalid"), http.StatusUnauthorized)
		checkCalls(t, calls, 1)
	})
}

func TestEnforcePoliciesPassesPublicRoutesAndProtectsListedRoutes(t *testing.T) {
	middleware, calls := testMiddleware(t, map[string]auth.Claims{
		"reader": testClaims("user-1", "reader"),
		"guest":  testClaims("user-1", "guest"),
	}, testPolicy("/users/:id", http.MethodGet, "reader"))

	publicHandler := func(context *gin.Context) {
		if _, ok := ClaimsFromContext(context); ok {
			context.Status(http.StatusInternalServerError)
			return
		}
		noContent(context)
	}
	protectedCalled := false
	router := gin.New()
	router.Use(middleware.EnforcePolicies())
	router.GET("/public", publicHandler)
	router.POST("/users/:id", publicHandler)
	router.GET("/users/:id", func(context *gin.Context) {
		claims, ok := ClaimsFromContext(context)
		if !ok || claims.UserID != "user-1" || !slices.Equal(claims.Roles, []string{"reader"}) {
			context.Status(http.StatusInternalServerError)
			return
		}
		protectedCalled = true
		noContent(context)
	})

	tests := []struct {
		name, method, target, header string
		status                       int
		calls                        int64
		protected                    bool
	}{
		{"public route without token", http.MethodGet, "/public", "", http.StatusNoContent, 0, false},
		{"public route ignores malformed header", http.MethodGet, "/public", "Basic abc", http.StatusNoContent, 0, false},
		{"unlisted method passes without auth", http.MethodPost, "/users/42", "", http.StatusNoContent, 0, false},
		{"listed route requires auth", http.MethodGet, "/users/42", "", http.StatusUnauthorized, 0, false},
		{"listed route rejects invalid token", http.MethodGet, "/users/42", "Bearer invalid", http.StatusUnauthorized, 1, false},
		{"listed route rejects wrong role", http.MethodGet, "/users/42", "Bearer guest", http.StatusForbidden, 1, false},
		{"listed route allows configured role", http.MethodGet, "/users/42", "Bearer reader", http.StatusNoContent, 1, true},
		{"listed route uses FullPath with query", http.MethodGet, "/users/42?verbose=1", "Bearer reader", http.StatusNoContent, 1, true},
		{"unmatched route passes through", http.MethodGet, "/missing", "", http.StatusNotFound, 0, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			calls.Store(0)
			protectedCalled = false
			assertResponse(t, serve(router, test.method, test.target, test.header), test.status)
			checkCalls(t, calls, test.calls)
			if protectedCalled != test.protected {
				t.Fatalf("protected handler called = %v, want %v", protectedCalled, test.protected)
			}
		})
	}
}

func TestEnforcePoliciesWithEmptyPoliciesDoesNotAuthenticate(t *testing.T) {
	middleware, calls := testMiddleware(t, nil)
	if !middleware.initialized {
		t.Fatal("valid nil policy input produced uninitialized middleware")
	}
	called := false
	router := gin.New()
	router.Use(middleware.EnforcePolicies())
	router.GET("/public", func(context *gin.Context) {
		if _, ok := ClaimsFromContext(context); ok {
			context.Status(http.StatusInternalServerError)
			return
		}
		called = true
		noContent(context)
	})
	assertResponse(t, serve(router, http.MethodGet, "/public", ""), http.StatusNoContent)
	if !called {
		t.Fatal("public handler was not called")
	}
	checkCalls(t, calls, 0)
}

func TestEnforcePoliciesComposesWithExplicitRolesWithoutDoubleVerification(t *testing.T) {
	middleware, calls := testMiddleware(t, map[string]auth.Claims{
		"reader": testClaims("user-1", "reader"),
		"editor": testClaims("user-1", "editor"),
		"both":   testClaims("user-1", "reader", "editor"),
		"admin":  testClaims("user-1", "admin"),
	}, testPolicy("/listed", http.MethodGet, "reader", "analyst"))

	called := ""
	router := gin.New()
	router.Use(middleware.EnforcePolicies())
	router.GET("/listed", middleware.RequireAnyRole("editor"), func(context *gin.Context) {
		called = "listed"
		noContent(context)
	})
	router.GET("/unlisted", middleware.RequireAnyRole("admin"), func(context *gin.Context) {
		called = "unlisted"
		noContent(context)
	})

	tests := []struct {
		name, target, header string
		status               int
		calls                int64
		called               string
	}{
		{"listed route passes both checks", "/listed", "Bearer both", http.StatusNoContent, 1, "listed"},
		{"listed route policy passes explicit fails", "/listed", "Bearer reader", http.StatusForbidden, 1, ""},
		{"listed route explicit passes policy fails", "/listed", "Bearer editor", http.StatusForbidden, 1, ""},
		{"unlisted route explicit admin passes", "/unlisted", "Bearer admin", http.StatusNoContent, 1, "unlisted"},
		{"unlisted route explicit reader fails", "/unlisted", "Bearer reader", http.StatusForbidden, 1, ""},
		{"unlisted route missing auth", "/unlisted", "", http.StatusUnauthorized, 0, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			calls.Store(0)
			called = ""
			assertResponse(t, serve(router, http.MethodGet, test.target, test.header), test.status)
			checkCalls(t, calls, test.calls)
			if called != test.called {
				t.Fatalf("handler called = %q, want %q", called, test.called)
			}
		})
	}
}

func TestValidateRoutes(t *testing.T) {
	verifier := verifierFunc(func(string) (auth.Claims, error) {
		return auth.Claims{}, errors.New("unused")
	})
	newRouter := func() *gin.Engine {
		router := gin.New()
		router.GET("/users/:id", noContent)
		router.POST("/users", noContent)
		router.Any("/any", noContent)
		router.GET("/public", noContent)
		return router
	}

	// ValidateRoutes checks configured route existence only, so these routes need no middleware.
	router := newRouter()
	middleware := newTestMiddleware(t, verifier, testPolicies(
		testPolicy("/users/:id", "get", "reader"),
		testPolicy("/users", "POST", "writer"),
		testPolicy("/any", "PATCH", "patcher"),
	))
	if err := middleware.ValidateRoutes(router); err != nil {
		t.Fatalf("ValidateRoutes() error = %v, want nil", err)
	}
	if err := newTestMiddleware(t, verifier, nil).ValidateRoutes(router); err != nil {
		t.Fatalf("ValidateRoutes() with empty policies error = %v, want nil", err)
	}

	tests := []struct {
		name      string
		resources []authorization.ResourcePolicy
		contains  []string
		ordered   bool
	}{
		{"path typo", testPolicies(testPolicy("/users/:user_id", "GET", "reader")), []string{"GET /users/:user_id", "do not match"}, false},
		{"method mismatch", testPolicies(testPolicy("/users/:id", "DELETE", "reader")), []string{"DELETE /users/:id"}, false},
		{
			"multiple missing routes are ordered",
			testPolicies(testPolicy("/missing-b", "POST", "writer"), testPolicy("/missing-a", "GET", "reader")),
			[]string{"GET /missing-a", "POST /missing-b"},
			true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := newTestMiddleware(t, verifier, test.resources).ValidateRoutes(router)
			if err == nil {
				t.Fatal("ValidateRoutes() error = nil, want mismatch error")
			}
			for _, substring := range test.contains {
				if !strings.Contains(err.Error(), substring) {
					t.Fatalf("ValidateRoutes() error = %q, want substring %q", err, substring)
				}
			}
			if test.ordered && strings.Index(err.Error(), test.contains[0]) > strings.Index(err.Error(), test.contains[1]) {
				t.Fatalf("ValidateRoutes() error order = %q, want %q before %q", err, test.contains[0], test.contains[1])
			}
		})
	}
	t.Run("nil router", func(t *testing.T) {
		if err := middleware.ValidateRoutes(nil); err == nil {
			t.Fatal("ValidateRoutes(nil) error = nil, want error")
		}
	})
	t.Run("nil or zero middleware", func(t *testing.T) {
		var nilMiddleware *Middleware
		if err := nilMiddleware.ValidateRoutes(router); err == nil {
			t.Fatal("nil Middleware.ValidateRoutes() error = nil, want error")
		}
		if err := (&Middleware{}).ValidateRoutes(router); err == nil {
			t.Fatal("zero Middleware.ValidateRoutes() error = nil, want error")
		}
	})
}

func TestMiddlewareInstancesAreIsolated(t *testing.T) {
	verifierCalls := &atomic.Int64{}
	verifier := newTestVerifier(verifierCalls, map[string]auth.Claims{
		"reader": testClaims("user-1", "reader"),
		"admin":  testClaims("user-1", "admin"),
	})
	readerMiddleware := newTestMiddleware(t, verifier, testPolicies(testPolicy("/shared", http.MethodGet, "reader")))
	adminMiddleware := newTestMiddleware(t, verifier, testPolicies(testPolicy("/shared", http.MethodGet, "admin")))
	readerRouter := gin.New()
	readerRouter.GET("/shared", readerMiddleware.RequireAuthentication(), noContent)
	adminRouter := gin.New()
	adminRouter.GET("/shared", adminMiddleware.RequireAuthentication(), noContent)

	tests := []struct {
		name   string
		router *gin.Engine
		header string
		status int
	}{
		{"reader middleware allows reader", readerRouter, "Bearer reader", http.StatusNoContent},
		{"reader middleware denies admin", readerRouter, "Bearer admin", http.StatusForbidden},
		{"admin middleware allows admin", adminRouter, "Bearer admin", http.StatusNoContent},
		{"admin middleware denies reader", adminRouter, "Bearer reader", http.StatusForbidden},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			verifierCalls.Store(0)
			assertResponse(t, serve(test.router, http.MethodGet, "/shared", test.header), test.status)
			checkCalls(t, verifierCalls, 1)
		})
	}
}

func TestMiddlewareConcurrentRequests(t *testing.T) {
	middleware, calls := testMiddleware(t, map[string]auth.Claims{
		"reader": testClaims("user-1", "reader"),
		"admin":  testClaims("user-1", "admin"),
		"guest":  testClaims("user-1", "guest"),
	}, testPolicy("/users/:id", http.MethodGet, "reader"), testPolicy("/admin", http.MethodGet, "admin"))
	router := gin.New()
	router.GET("/users/:id", middleware.RequireAuthentication(), noContent)
	router.GET("/admin", middleware.RequireAuthentication(), noContent)

	requests := []struct {
		target, header string
		status         int
	}{
		{"/users/1", "Bearer reader", http.StatusNoContent},
		{"/users/1", "Bearer guest", http.StatusForbidden},
		{"/admin", "Bearer admin", http.StatusNoContent},
		{"/admin", "Bearer reader", http.StatusForbidden},
		{"/users/1", "", http.StatusUnauthorized},
		{"/users/1", "Bearer invalid", http.StatusUnauthorized},
	}
	const goroutines = 8
	const iterations = 25
	expectedCalls := int64(goroutines * iterations * 5)
	failures := make(chan string, goroutines)
	report := func(message string) {
		select {
		case failures <- message:
		default:
		}
	}
	var waitGroup sync.WaitGroup
	for worker := 0; worker < goroutines; worker++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			for iteration := 0; iteration < iterations; iteration++ {
				for _, expected := range requests {
					response := serve(router, http.MethodGet, expected.target, expected.header)
					if response.Code != expected.status {
						report(fmt.Sprintf("status %d for %s, want %d", response.Code, expected.target, expected.status))
					}
				}
			}
		}()
	}
	waitGroup.Wait()
	close(failures)
	for failure := range failures {
		t.Error(failure)
	}
	checkCalls(t, calls, expectedCalls)
}

func TestUninitializedMiddlewareRejectedConsistently(t *testing.T) {
	calls := &atomic.Int64{}
	verifier := newTestVerifier(calls, nil)
	failedMiddleware, err := NewWithPolicies(verifier, testPolicies(testPolicy("/users", "FETCH", "reader")))
	if err == nil || failedMiddleware != nil {
		t.Fatalf("NewWithPolicies() = %#v, %v; want nil middleware and validation error", failedMiddleware, err)
	}

	tests := []struct {
		name       string
		middleware *Middleware
		requireJWT bool
	}{
		{"failed constructor result EnforcePolicies", failedMiddleware, false},
		{"nil middleware EnforcePolicies", nil, false},
		{"zero middleware EnforcePolicies", &Middleware{}, false},
		{"zero middleware RequireAuthentication", &Middleware{}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			calls.Store(0)
			handlerCalled := false
			handler := test.middleware.EnforcePolicies()
			if test.requireJWT {
				handler = test.middleware.RequireAuthentication()
			}
			router := gin.New()
			router.GET("/public", handler, func(context *gin.Context) {
				handlerCalled = true
				noContent(context)
			})
			assertResponse(t, serve(router, http.MethodGet, "/public", ""), http.StatusUnauthorized)
			if handlerCalled {
				t.Fatal("handler called for uninitialized middleware")
			}
			checkCalls(t, calls, 0)
		})
	}

	validMiddleware, err := NewWithPolicies(verifier, nil)
	if err != nil || validMiddleware == nil || !validMiddleware.initialized {
		t.Fatalf("NewWithPolicies() with nil resources = %#v, %v; want initialized middleware", validMiddleware, err)
	}
	handlerCalled := false
	router := gin.New()
	router.Use(validMiddleware.EnforcePolicies())
	router.GET("/public", func(context *gin.Context) {
		handlerCalled = true
		noContent(context)
	})
	assertResponse(t, serve(router, http.MethodGet, "/public", ""), http.StatusNoContent)
	if !handlerCalled {
		t.Fatal("valid nil-policy middleware did not pass public route")
	}
	checkCalls(t, calls, 0)
}
