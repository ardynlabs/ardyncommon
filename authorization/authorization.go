// Package authorization validates and compiles transport-independent resource
// policies. It does not depend on Gin, read configuration files, or hold global
// state.
package authorization

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ResourcePolicy authorizes any of Roles for an HTTP Method and exact route
// template Resource. It is intended for a service's policies.resources YAML.
type ResourcePolicy struct {
	Resource string   `yaml:"resource"`
	Method   string   `yaml:"method"`
	Roles    []string `yaml:"roles"`
}

// Policies is an immutable compiled set of resource policies. It is safe for
// concurrent use after construction.
type Policies struct {
	byMethod  map[string]map[string]map[string]struct{}
	resources []ResourcePolicy
}

// New validates and compiles resource policies once. Nil or empty input
// produces an empty policy set. On error, no partially compiled set is returned.
func New(resources []ResourcePolicy) (*Policies, error) {
	compiled := &Policies{byMethod: make(map[string]map[string]map[string]struct{})}
	if len(resources) == 0 {
		return compiled, nil
	}

	compiled.resources = make([]ResourcePolicy, 0, len(resources))
	for index, policy := range resources {
		method, err := normalizeMethod(policy.Method)
		if err != nil {
			return nil, fmt.Errorf("authorization policy %d: %w", index, err)
		}
		if err := validateResource(policy.Resource); err != nil {
			return nil, fmt.Errorf("authorization policy %d (%s %s): %w", index, method, policy.Resource, err)
		}
		roles, err := validateRoles(policy.Roles)
		if err != nil {
			return nil, fmt.Errorf("authorization policy %d (%s %s): %w", index, method, policy.Resource, err)
		}

		byResource := compiled.byMethod[method]
		if byResource == nil {
			byResource = make(map[string]map[string]struct{})
			compiled.byMethod[method] = byResource
		}
		if _, duplicate := byResource[policy.Resource]; duplicate {
			return nil, fmt.Errorf("authorization policy %d: duplicate policy for %s %s", index, method, policy.Resource)
		}
		byResource[policy.Resource] = roles
		compiled.resources = append(compiled.resources, ResourcePolicy{
			Resource: policy.Resource,
			Method:   method,
			Roles:    append([]string(nil), policy.Roles...),
		})
	}

	sort.Slice(compiled.resources, func(i, j int) bool {
		if compiled.resources[i].Method != compiled.resources[j].Method {
			return compiled.resources[i].Method < compiled.resources[j].Method
		}
		return compiled.resources[i].Resource < compiled.resources[j].Resource
	})
	return compiled, nil
}

// Allows reports whether roles may access the exact registered route template
// under the HTTP method. A method or route without a configured policy is
// allowed without any role check. A configured policy requires at least one
// exact, case-sensitive role match and grants no special treatment to any role
// name.
func (policies *Policies) Allows(method, resource string, roles []string) bool {
	permitted, configured := policies.policyRoles(method, resource)
	if !configured {
		return true
	}
	for _, role := range roles {
		if _, ok := permitted[role]; ok {
			return true
		}
	}
	return false
}

// HasPolicy reports whether an exact policy is configured for the HTTP method
// and route template. It performs no role evaluation.
func (policies *Policies) HasPolicy(method, resource string) bool {
	_, configured := policies.policyRoles(method, resource)
	return configured
}

func (policies *Policies) policyRoles(method, resource string) (map[string]struct{}, bool) {
	if policies == nil {
		return nil, false
	}
	byResource := policies.byMethod[strings.ToUpper(method)]
	if byResource == nil {
		return nil, false
	}
	permitted, configured := byResource[resource]
	return permitted, configured
}

// ResourcePolicies returns a deep copy of the compiled policies ordered by
// method and resource. Callers may mutate the returned slice without affecting
// the compiled policy set.
func (policies *Policies) ResourcePolicies() []ResourcePolicy {
	if policies == nil || len(policies.resources) == 0 {
		return nil
	}
	result := make([]ResourcePolicy, len(policies.resources))
	for i, policy := range policies.resources {
		result[i] = ResourcePolicy{
			Resource: policy.Resource,
			Method:   policy.Method,
			Roles:    append([]string(nil), policy.Roles...),
		}
	}
	return result
}

func normalizeMethod(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("method is required")
	}
	method := strings.ToUpper(raw)
	if !isStandardMethod(method) {
		return "", fmt.Errorf("invalid HTTP method %q", raw)
	}
	return method, nil
}

func isStandardMethod(method string) bool {
	switch method {
	case http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
		http.MethodConnect,
		http.MethodOptions,
		http.MethodTrace:
		return true
	default:
		return false
	}
}

func validateResource(resource string) error {
	if resource == "" {
		return errors.New("resource is required")
	}
	if resource[0] != '/' {
		return fmt.Errorf("resource %q must be an origin-form path beginning with /", resource)
	}
	if strings.HasPrefix(resource, "//") {
		return fmt.Errorf("resource %q must not begin with //", resource)
	}
	if !utf8.ValidString(resource) {
		return fmt.Errorf("resource %q must be valid UTF-8", resource)
	}
	for _, character := range resource {
		switch {
		case character == '?':
			return fmt.Errorf("resource %q must not contain a query string", resource)
		case character == '#':
			return fmt.Errorf("resource %q must not contain a fragment", resource)
		case character == '\\':
			return fmt.Errorf("resource %q must not contain backslashes", resource)
		case unicode.IsSpace(character) || unicode.IsControl(character):
			return fmt.Errorf("resource %q must not contain whitespace or control characters", resource)
		}
	}
	if resource == "/" {
		return nil
	}

	segments := strings.Split(resource[1:], "/")
	seenWildcards := make(map[string]struct{})
	for index, segment := range segments {
		isLast := index == len(segments)-1
		if segment == "" {
			if isLast {
				continue
			}
			return fmt.Errorf("resource %q must not contain empty path segments", resource)
		}
		if segment == "." || segment == ".." {
			return fmt.Errorf("resource %q must not contain dot segments", resource)
		}
		switch {
		case strings.HasPrefix(segment, "*"):
			if !isLast {
				return fmt.Errorf("resource %q catch-all wildcard must be the final segment", resource)
			}
			if err := validateWildcard(resource, segment[1:], "catch-all", seenWildcards); err != nil {
				return err
			}
		case strings.HasPrefix(segment, ":"):
			if err := validateWildcard(resource, segment[1:], "parameter", seenWildcards); err != nil {
				return err
			}
		case strings.ContainsAny(segment, ":*"):
			return fmt.Errorf("resource %q contains a malformed wildcard segment %q", resource, segment)
		}
	}
	return nil
}

func validateWildcard(resource, name, kind string, seen map[string]struct{}) error {
	if name == "" {
		return fmt.Errorf("resource %q has an unnamed %s wildcard", resource, kind)
	}
	if strings.ContainsAny(name, ":*") {
		return fmt.Errorf("resource %q has a malformed %s wildcard %q", resource, kind, name)
	}
	if _, duplicate := seen[name]; duplicate {
		return fmt.Errorf("resource %q repeats wildcard name %q", resource, name)
	}
	seen[name] = struct{}{}
	return nil
}

func validateRoles(raw []string) (map[string]struct{}, error) {
	if len(raw) == 0 {
		return nil, errors.New("at least one role is required")
	}
	roles := make(map[string]struct{}, len(raw))
	for _, role := range raw {
		if role == "" {
			return nil, errors.New("roles must not contain empty values")
		}
		if strings.TrimSpace(role) != role {
			return nil, fmt.Errorf("role %q must not have leading or trailing whitespace", role)
		}
		if _, duplicate := roles[role]; duplicate {
			return nil, fmt.Errorf("role %q is duplicated", role)
		}
		roles[role] = struct{}{}
	}
	return roles, nil
}
