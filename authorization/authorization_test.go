package authorization_test

import (
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/ardynlabs/ardyncommon/authorization"
)

func policy(resource, method string, roles ...string) authorization.ResourcePolicy {
	return authorization.ResourcePolicy{Resource: resource, Method: method, Roles: roles}
}

func TestNewAllowsNilAndEmptyPolicies(t *testing.T) {
	t.Parallel()

	inputs := map[string][]authorization.ResourcePolicy{
		"nil":   nil,
		"empty": {},
	}
	for name, input := range inputs {
		t.Run(name, func(t *testing.T) {
			policies, err := authorization.New(input)
			if err != nil {
				t.Fatalf("New() error = %v, want nil", err)
			}
			if policies == nil {
				t.Fatal("New() returned nil policies")
			}
			for _, roles := range [][]string{nil, {}, {"admin"}} {
				if !policies.Allows(http.MethodGet, "/anything", roles) {
					t.Fatalf("Allows() = false for unlisted route with roles %v", roles)
				}
			}
			if policies.HasPolicy(http.MethodGet, "/anything") {
				t.Fatal("HasPolicy() = true for unlisted route")
			}
			if got := policies.ResourcePolicies(); len(got) != 0 {
				t.Fatalf("ResourcePolicies() len = %d, want 0", len(got))
			}
		})
	}

	var nilPolicies *authorization.Policies
	if !nilPolicies.Allows(http.MethodGet, "/anything", nil) {
		t.Fatal("nil Policies Allows() = false, want true")
	}
	if nilPolicies.HasPolicy(http.MethodGet, "/anything") {
		t.Fatal("nil Policies HasPolicy() = true, want false")
	}
	if got := nilPolicies.ResourcePolicies(); len(got) != 0 {
		t.Fatalf("nil Policies ResourcePolicies() len = %d, want 0", len(got))
	}
}

func TestNewCompilesPoliciesAndNormalizesMethods(t *testing.T) {
	t.Parallel()

	resources := []authorization.ResourcePolicy{
		policy("/users/:id", "get", "reader", "editor"),
		policy("/users", "POST", "writer"),
		policy("/files/*path", "head", "viewer"),
		policy("/*path", "OPTIONS", "browser"),
		policy("/", "trace", "tracer"),
		policy("/connect", "CONNECT", "connector"),
		policy("/patch", "patch", "patcher"),
		policy("/put", "Put", "putter"),
		policy("/delete", "DELETE", "deleter"),
	}
	policies, err := authorization.New(resources)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	want := []authorization.ResourcePolicy{
		policy("/connect", "CONNECT", "connector"),
		policy("/delete", "DELETE", "deleter"),
		policy("/users/:id", "GET", "reader", "editor"),
		policy("/files/*path", "HEAD", "viewer"),
		policy("/*path", "OPTIONS", "browser"),
		policy("/patch", "PATCH", "patcher"),
		policy("/users", "POST", "writer"),
		policy("/put", "PUT", "putter"),
		policy("/", "TRACE", "tracer"),
	}
	got := policies.ResourcePolicies()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ResourcePolicies() = %#v, want %#v", got, want)
	}
	if !sort.SliceIsSorted(got, func(i, j int) bool {
		if got[i].Method != got[j].Method {
			return got[i].Method < got[j].Method
		}
		return got[i].Resource < got[j].Resource
	}) {
		t.Fatal("ResourcePolicies() is not ordered by method and resource")
	}

	for _, expected := range want {
		if !policies.HasPolicy(expected.Method, expected.Resource) {
			t.Errorf("HasPolicy(%s, %s) = false, want true", expected.Method, expected.Resource)
		}
	}
	if policies.HasPolicy(http.MethodGet, "/users") {
		t.Error("HasPolicy(GET, /users) = true, want false")
	}
	if policies.HasPolicy(http.MethodPost, "/users/:id") {
		t.Error("HasPolicy(POST, /users/:id) = true, want false")
	}
}

func TestNewAcceptsValidRouteTemplates(t *testing.T) {
	t.Parallel()

	for _, resource := range []string{
		"/",
		"/users",
		"/users/",
		"/users/:id",
		"/users/:id/",
		"/users/:id/posts/:post_id",
		"/users/:id/files/*rest",
		"/files/*path",
		"/*path",
		"/v1/health-check",
		"/café",
	} {
		t.Run(resource, func(t *testing.T) {
			policies, err := authorization.New([]authorization.ResourcePolicy{
				policy(resource, http.MethodGet, "reader"),
			})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			if !policies.HasPolicy(http.MethodGet, resource) {
				t.Fatalf("HasPolicy(GET, %q) = false, want true", resource)
			}
		})
	}
}

func TestNewRejectsInvalidPolicies(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		policy authorization.ResourcePolicy
	}{
		{name: "missing method", policy: policy("/users", "", "reader")},
		{name: "whitespace method", policy: policy("/users", " ", "reader")},
		{name: "padded method", policy: policy("/users", " get ", "reader")},
		{name: "invalid method", policy: policy("/users", "FETCH", "reader")},
		{name: "missing resource", policy: policy("", http.MethodGet, "reader")},
		{name: "absolute URL", policy: policy("https://example.com/users", http.MethodGet, "reader")},
		{name: "relative path", policy: policy("users", http.MethodGet, "reader")},
		{name: "protocol-relative URL", policy: policy("//example.com/users", http.MethodGet, "reader")},
		{name: "query string", policy: policy("/users?active=true", http.MethodGet, "reader")},
		{name: "fragment", policy: policy("/users#section", http.MethodGet, "reader")},
		{name: "embedded space", policy: policy("/users /list", http.MethodGet, "reader")},
		{name: "tab", policy: policy("/users\t", http.MethodGet, "reader")},
		{name: "newline", policy: policy("/users\n", http.MethodGet, "reader")},
		{name: "backslash", policy: policy("/users\\:id", http.MethodGet, "reader")},
		{name: "empty inner segment", policy: policy("/users//list", http.MethodGet, "reader")},
		{name: "dot segment", policy: policy("/users/./list", http.MethodGet, "reader")},
		{name: "dot-dot segment", policy: policy("/users/../admin", http.MethodGet, "reader")},
		{name: "invalid UTF-8", policy: policy("/users/\xff", http.MethodGet, "reader")},
		{name: "unnamed parameter", policy: policy("/users/:", http.MethodGet, "reader")},
		{name: "unnamed catch-all", policy: policy("/files/*", http.MethodGet, "reader")},
		{name: "multiple wildcards in segment", policy: policy("/users/:id:name", http.MethodGet, "reader")},
		{name: "prefixed wildcard", policy: policy("/users/user:id", http.MethodGet, "reader")},
		{name: "wildcard with suffix", policy: policy("/users/:id*", http.MethodGet, "reader")},
		{name: "catch-all not terminal", policy: policy("/files/*path/more", http.MethodGet, "reader")},
		{name: "catch-all trailing slash", policy: policy("/files/*path/", http.MethodGet, "reader")},
		{name: "repeated parameter name", policy: policy("/users/:id/posts/:id", http.MethodGet, "reader")},
		{name: "repeated catch-all name", policy: policy("/users/:id/files/*id", http.MethodGet, "reader")},
		{
			name:   "missing roles",
			policy: authorization.ResourcePolicy{Resource: "/users", Method: http.MethodGet},
		},
		{
			name:   "empty roles",
			policy: authorization.ResourcePolicy{Resource: "/users", Method: http.MethodGet, Roles: []string{}},
		},
		{name: "empty role", policy: policy("/users", http.MethodGet, "")},
		{name: "whitespace-only role", policy: policy("/users", http.MethodGet, "   ")},
		{name: "leading whitespace role", policy: policy("/users", http.MethodGet, " reader")},
		{name: "trailing whitespace role", policy: policy("/users", http.MethodGet, "reader ")},
		{name: "tab-padded role", policy: policy("/users", http.MethodGet, "\treader")},
		{name: "duplicate role", policy: policy("/users", http.MethodGet, "reader", "reader")},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policies, err := authorization.New([]authorization.ResourcePolicy{test.policy})
			if err == nil {
				t.Fatalf("New() error = nil, want validation error for %#v", test.policy)
			}
			if policies != nil {
				t.Fatalf("New() policies = %#v, want nil on error", policies)
			}
		})
	}
}

func TestNewRejectsDuplicateNormalizedMethodAndResource(t *testing.T) {
	t.Parallel()

	duplicates := []struct {
		name      string
		resources []authorization.ResourcePolicy
	}{
		{
			name: "method case",
			resources: []authorization.ResourcePolicy{
				policy("/users/:id", "get", "reader"),
				policy("/users/:id", "GET", "editor"),
			},
		},
		{
			name: "identical policy",
			resources: []authorization.ResourcePolicy{
				policy("/users/:id", "GET", "reader"),
				policy("/users/:id", "GET", "reader"),
			},
		},
	}
	for _, test := range duplicates {
		t.Run(test.name, func(t *testing.T) {
			policies, err := authorization.New(test.resources)
			if err == nil || !strings.Contains(err.Error(), "duplicate") {
				t.Fatalf("New() error = %v, want duplicate policy error", err)
			}
			if policies != nil {
				t.Fatalf("New() policies = %#v, want nil on error", policies)
			}
		})
	}

	policies, err := authorization.New([]authorization.ResourcePolicy{
		policy("/users/:id", "GET", "reader"),
		policy("/users/:id", "POST", "writer"),
		policy("/users/:user_id", "GET", "editor"),
		policy("/Users/:id", "GET", "reader"),
	})
	if err != nil {
		t.Fatalf("New() distinct method/resource pairs error = %v", err)
	}
	for _, expected := range []struct {
		method   string
		resource string
	}{
		{http.MethodGet, "/users/:id"},
		{http.MethodPost, "/users/:id"},
		{http.MethodGet, "/users/:user_id"},
		{http.MethodGet, "/Users/:id"},
	} {
		if !policies.HasPolicy(expected.method, expected.resource) {
			t.Errorf("HasPolicy(%s, %s) = false, want true", expected.method, expected.resource)
		}
	}
}

func TestAllowsMatchesRolesExactlyAndOnlyForListedPairs(t *testing.T) {
	t.Parallel()

	policies, err := authorization.New([]authorization.ResourcePolicy{
		policy("/users", "GET", "reader", "editor"),
		policy("/admin", "GET", "Admin"),
		policy("/reports", "GET", "admin"),
		policy("/case-sensitive", "GET", "Reader", "reader"),
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	tests := []struct {
		name     string
		method   string
		resource string
		roles    []string
		want     bool
	}{
		{name: "exact role", method: "GET", resource: "/users", roles: []string{"reader"}, want: true},
		{name: "second configured role", method: "GET", resource: "/users", roles: []string{"editor"}, want: true},
		{name: "any matching role", method: "GET", resource: "/users", roles: []string{"outsider", "editor"}, want: true},
		{name: "wrong case role", method: "GET", resource: "/users", roles: []string{"Reader"}, want: false},
		{name: "nil roles on listed policy", method: "GET", resource: "/users", roles: nil, want: false},
		{name: "empty roles on listed policy", method: "GET", resource: "/users", roles: []string{}, want: false},
		{name: "unlisted role", method: "GET", resource: "/users", roles: []string{"outsider"}, want: false},
		{name: "admin has no bypass", method: "GET", resource: "/users", roles: []string{"admin"}, want: false},
		{name: "capitalized admin does not match lowercase policy role", method: "GET", resource: "/reports", roles: []string{"Admin"}, want: false},
		{name: "capitalized admin matches exact configured role", method: "GET", resource: "/admin", roles: []string{"Admin"}, want: true},
		{name: "lowercase admin matches configured lowercase role", method: "GET", resource: "/reports", roles: []string{"admin"}, want: true},
		{name: "case-distinct role values remain distinct", method: "GET", resource: "/case-sensitive", roles: []string{"Reader"}, want: true},
		{name: "lowercase role matches", method: "GET", resource: "/case-sensitive", roles: []string{"reader"}, want: true},
		{name: "unlisted resource allows nil roles", method: "GET", resource: "/unlisted", roles: nil, want: true},
		{name: "unlisted method allows nil roles", method: "POST", resource: "/users", roles: nil, want: true},
		{name: "unlisted method allows arbitrary roles", method: "POST", resource: "/users", roles: []string{"outsider"}, want: true},
		{name: "lookup normalizes method case", method: "get", resource: "/users", roles: []string{"reader"}, want: true},
		{name: "lookup rejects wrong case role even when method normalized", method: "get", resource: "/users", roles: []string{"Reader"}, want: false},
		{name: "invalid method is unlisted", method: "FETCH", resource: "/users", roles: nil, want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := policies.Allows(test.method, test.resource, test.roles); got != test.want {
				t.Fatalf("Allows(%q, %q, %v) = %v, want %v", test.method, test.resource, test.roles, got, test.want)
			}
		})
	}
}

func TestInputMutationAndInstancesRemainIsolated(t *testing.T) {
	t.Parallel()

	resources := []authorization.ResourcePolicy{
		policy("/users/:id", "GET", "reader"),
	}
	first, err := authorization.New(resources)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	second, err := authorization.New([]authorization.ResourcePolicy{
		policy("/users/:id", "GET", "admin"),
	})
	if err != nil {
		t.Fatalf("New() second error = %v", err)
	}

	resources[0].Method = "POST"
	resources[0].Resource = "/changed"
	resources[0].Roles[0] = "admin"
	resources = append(resources, policy("/new", "GET", "reader"))

	if !first.HasPolicy("GET", "/users/:id") {
		t.Fatal("first policy changed after input mutation")
	}
	if first.HasPolicy("POST", "/changed") || first.HasPolicy("GET", "/new") {
		t.Fatal("first set retained mutated input")
	}
	if !first.Allows("GET", "/users/:id", []string{"reader"}) {
		t.Fatal("first no longer allows original reader role")
	}
	if first.Allows("GET", "/users/:id", []string{"admin"}) {
		t.Fatal("first accepted mutated admin role")
	}
	if !second.Allows("GET", "/users/:id", []string{"admin"}) {
		t.Fatal("second lost its own admin role")
	}
	if second.Allows("GET", "/users/:id", []string{"reader"}) {
		t.Fatal("second accepted first instance reader role")
	}

	snapshot := first.ResourcePolicies()
	if len(snapshot) != 1 {
		t.Fatalf("ResourcePolicies() len = %d, want 1", len(snapshot))
	}
	snapshot[0].Method = "DELETE"
	snapshot[0].Roles[0] = "mutated"
	snapshot = append(snapshot, policy("/extra", "GET", "reader"))

	fresh := first.ResourcePolicies()
	want := []authorization.ResourcePolicy{policy("/users/:id", "GET", "reader")}
	if !reflect.DeepEqual(fresh, want) {
		t.Fatalf("ResourcePolicies() after snapshot mutation = %#v, want %#v", fresh, want)
	}
	if first.Allows("GET", "/users/:id", []string{"mutated"}) {
		t.Fatal("mutating ResourcePolicies() snapshot affected compiled policies")
	}
	if first.HasPolicy("GET", "/extra") {
		t.Fatal("appending to ResourcePolicies() snapshot affected compiled policies")
	}
}

func TestPoliciesSupportConcurrentReadsAndSnapshotCopies(t *testing.T) {
	t.Parallel()

	policies, err := authorization.New([]authorization.ResourcePolicy{
		policy("/users/:id", "GET", "reader"),
		policy("/files/*path", "POST", "writer"),
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	const goroutines = 16
	const iterations = 200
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
				if !policies.Allows("GET", "/users/:id", []string{"reader"}) {
					report("Allows() denied configured reader role")
					return
				}
				if policies.Allows("GET", "/users/:id", []string{"admin"}) {
					report("Allows() granted unlisted admin role")
					return
				}
				if policies.Allows("POST", "/files/*path", nil) {
					report("Allows() granted nil roles for configured policy")
					return
				}
				if !policies.Allows("DELETE", "/users/:id", nil) {
					report("Allows() denied unlisted method")
					return
				}
				if !policies.HasPolicy("GET", "/users/:id") || policies.HasPolicy("DELETE", "/users/:id") {
					report("HasPolicy() returned unexpected result")
					return
				}
				snapshot := policies.ResourcePolicies()
				if len(snapshot) != 2 {
					report("ResourcePolicies() returned unexpected length")
					return
				}
				snapshot[0].Roles[0] = "mutated"
			}
		}()
	}
	waitGroup.Wait()
	close(failures)
	for failure := range failures {
		t.Error(failure)
	}
}
