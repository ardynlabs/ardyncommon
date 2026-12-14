// Package ginauth adapts auth.Verifier and compiled authorization policies to
// Gin. Generic JWT code remains in package auth so non-HTTP consumers do not
// depend on Gin. Mount RequireAuthentication on protected routes, or
// EnforcePolicies when a router mixes public routes with explicitly listed
// policies.
package ginauth

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/ardynlabs/ardyncommon/api"
	"github.com/ardynlabs/ardyncommon/auth"
	"github.com/ardynlabs/ardyncommon/authorization"
	"github.com/gin-gonic/gin"
)

const (
	ClaimsContextKey = "ardyn.auth.claims"
	UserIDContextKey = "ardyn.auth.user_id"
	RolesContextKey  = "ardyn.auth.roles"

	authenticatedContextKey = "ardyn.auth.authenticated"
)

var ErrInvalidBearerHeader = errors.New("authorization header must contain a Bearer token")

type authenticationState struct {
	middleware *Middleware
	roles      []string
}

// Middleware creates Gin authentication and role-authorization handlers.
type Middleware struct {
	verifier    auth.Verifier
	policies    *authorization.Policies
	initialized bool
}

// NewWithPolicies compiles resource policies once and creates Gin
// authentication and authorization handlers. Nil or empty resources are allowed
// and leave RequireAuthentication as JWT-only authentication.
func NewWithPolicies(verifier auth.Verifier, resources []authorization.ResourcePolicy) (*Middleware, error) {
	policies, err := authorization.New(resources)
	if err != nil {
		return nil, err
	}
	return &Middleware{verifier: verifier, policies: policies, initialized: true}, nil
}

// RequireAuthentication rejects missing or invalid credentials with 401, stores
// verified claims in context, and applies any compiled resource policy for the
// matched Gin route template and request method. Routes or methods without a
// configured policy perform no role check. Mount it on protected routes or
// groups so public routes do not pass through JWT verification.
func (middleware *Middleware) RequireAuthentication() gin.HandlerFunc {
	return func(context *gin.Context) {
		middleware.authenticate(context)
	}
}

// EnforcePolicies is an optional middleware for routers that mix public routes
// with explicitly listed routes. Unmatched method and route template pairs pass
// through without authentication. Explicitly listed pairs authenticate and
// enforce their configured roles, reusing any authentication already performed
// by the same Middleware instance. A nil or zero Middleware rejects requests
// with 401 instead of silently allowing them.
func (middleware *Middleware) EnforcePolicies() gin.HandlerFunc {
	return func(context *gin.Context) {
		if middleware == nil || !middleware.initialized {
			abortProblem(context, http.StatusUnauthorized, "Unauthorized", "Valid authentication credentials are required.")
			return
		}
		method := ""
		if context.Request != nil {
			method = context.Request.Method
		}
		if !middleware.policies.HasPolicy(method, context.FullPath()) {
			return
		}
		middleware.authenticate(context)
	}
}

// RequireAnyRole authenticates, applies configured resource policies, and then
// additionally requires at least one of the explicitly supplied roles. A valid
// identity that lacks permission receives 403, never 401.
func (middleware *Middleware) RequireAnyRole(roles ...string) gin.HandlerFunc {
	required := make(map[string]struct{}, len(roles))
	for _, role := range roles {
		if role != "" {
			required[role] = struct{}{}
		}
	}

	return func(context *gin.Context) {
		state, ok := middleware.authenticate(context)
		if !ok {
			return
		}
		for _, role := range state.roles {
			if _, permitted := required[role]; permitted {
				return
			}
		}
		abortProblem(context, http.StatusForbidden, "Forbidden", "You do not have permission to perform this action.")
	}
}

// ValidateRoutes checks after route registration that every compiled policy
// names a registered Gin route with the exact method and path template. It is
// optional startup validation intended to catch policy typos before serving.
// It proves only that matching routes exist, not that this middleware is mounted
// on them or that every route has a policy.
func (middleware *Middleware) ValidateRoutes(router *gin.Engine) error {
	if router == nil {
		return errors.New("gin engine is required to validate authorization routes")
	}
	if middleware == nil {
		return errors.New("ginauth middleware is required to validate authorization routes")
	}
	if !middleware.initialized {
		return errors.New("ginauth middleware is not initialized")
	}

	type routeKey struct {
		method string
		path   string
	}
	routes := router.Routes()
	registered := make(map[routeKey]struct{}, len(routes))
	for _, route := range routes {
		registered[routeKey{method: route.Method, path: route.Path}] = struct{}{}
	}

	var missing []string
	for _, policy := range middleware.policies.ResourcePolicies() {
		if _, ok := registered[routeKey{method: policy.Method, path: policy.Resource}]; ok {
			continue
		}
		missing = append(missing, policy.Method+" "+policy.Resource)
	}
	if len(missing) > 0 {
		return fmt.Errorf("authorization policies do not match registered Gin routes: %s", strings.Join(missing, ", "))
	}
	return nil
}

func (middleware *Middleware) authenticate(context *gin.Context) (authenticationState, bool) {
	if middleware == nil || !middleware.initialized || middleware.verifier == nil {
		abortProblem(context, http.StatusUnauthorized, "Unauthorized", "Valid authentication credentials are required.")
		return authenticationState{}, false
	}
	if value, ok := context.Get(authenticatedContextKey); ok {
		if state, ok := value.(authenticationState); ok && state.middleware == middleware {
			return state, true
		}
	}
	rawToken, err := ExtractBearer(context.GetHeader("Authorization"))
	if err != nil {
		abortProblem(context, http.StatusUnauthorized, "Unauthorized", "Valid authentication credentials are required.")
		return authenticationState{}, false
	}
	claims, err := middleware.verifier.Verify(rawToken)
	if err != nil {
		abortProblem(context, http.StatusUnauthorized, "Unauthorized", "Valid authentication credentials are required.")
		return authenticationState{}, false
	}

	verifiedRoles := append([]string(nil), claims.Roles...)
	contextClaims := claims
	contextClaims.Roles = append([]string(nil), verifiedRoles...)
	context.Set(ClaimsContextKey, contextClaims)
	context.Set(UserIDContextKey, claims.UserID)
	context.Set(RolesContextKey, append([]string(nil), verifiedRoles...))

	method := ""
	if context.Request != nil {
		method = context.Request.Method
	}
	if !middleware.policies.Allows(method, context.FullPath(), verifiedRoles) {
		abortProblem(context, http.StatusForbidden, "Forbidden", "You do not have permission to perform this action.")
		return authenticationState{}, false
	}

	state := authenticationState{middleware: middleware, roles: verifiedRoles}
	context.Set(authenticatedContextKey, state)
	return state, true
}

func abortProblem(context *gin.Context, status int, title, detail string) {
	context.Header("Content-Type", "application/problem+json")
	context.AbortWithStatusJSON(status, api.NewProblem(status, title, detail))
}

// ExtractBearer safely parses an Authorization header. It deliberately uses
// Fields instead of slicing so malformed or short headers cannot panic.
func ExtractBearer(header string) (string, error) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", ErrInvalidBearerHeader
	}
	return parts[1], nil
}

// ClaimsFromContext retrieves claims safely for handlers that ran after this
// middleware. It never assumes a context key's type.
func ClaimsFromContext(context *gin.Context) (auth.Claims, bool) {
	if context == nil {
		return auth.Claims{}, false
	}
	value, ok := context.Get(ClaimsContextKey)
	if !ok {
		return auth.Claims{}, false
	}
	claims, ok := value.(auth.Claims)
	return claims, ok
}
