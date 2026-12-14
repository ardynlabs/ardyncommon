package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/ardynlabs/ardyncommon/authorization"
)

func TestLoadRejectsUnknownFields(t *testing.T) {
	t.Parallel()
	type configuration struct {
		Name string `yaml:"name"`
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("name: api\ntypo: value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var destination configuration
	if err := Load(path, &destination); err == nil {
		t.Fatal("Load() error = nil, want unknown-field error")
	}
}

func TestLoadRejectsInvalidDestinationAndMultipleDocuments(t *testing.T) {
	t.Parallel()
	if err := Load("unused", nil); !errors.Is(err, ErrDestination) {
		t.Fatalf("Load() error = %v, want ErrDestination", err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("name: api\n---\nname: worker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var destination struct {
		Name string `yaml:"name"`
	}
	if err := Load(path, &destination); err == nil {
		t.Fatal("Load() error = nil, want multi-document error")
	}
}

type policyConfiguration struct {
	Policies struct {
		Resources []authorization.ResourcePolicy `yaml:"resources"`
	} `yaml:"policies"`
}

func writeConfiguration(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadStrictPolicyResources(t *testing.T) {
	t.Parallel()

	t.Run("absent policies", func(t *testing.T) {
		var configuration policyConfiguration
		if err := Load(writeConfiguration(t, "{}\n"), &configuration); err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if len(configuration.Policies.Resources) != 0 {
			t.Fatalf("Resources len = %d, want 0", len(configuration.Policies.Resources))
		}
	})

	t.Run("empty policies and resources", func(t *testing.T) {
		for _, contents := range []string{
			"policies: {}\n",
			"policies:\n  resources: []\n",
		} {
			var configuration policyConfiguration
			if err := Load(writeConfiguration(t, contents), &configuration); err != nil {
				t.Fatalf("Load(%q) error = %v", contents, err)
			}
			if len(configuration.Policies.Resources) != 0 {
				t.Fatalf("Load(%q) Resources len = %d, want 0", contents, len(configuration.Policies.Resources))
			}
		}
	})

	t.Run("commented and null resources", func(t *testing.T) {
		for name, contents := range map[string]string{
			"commented resources list": `
policies:
  resources:
    # - resource: /resources/:id
    #   method: GET
    #   roles:
    #     - reader
`,
			"null resources":     "policies:\n  resources: null\n",
			"bare resources key": "policies:\n  resources:\n",
		} {
			t.Run(name, func(t *testing.T) {
				var configuration policyConfiguration
				if err := Load(writeConfiguration(t, contents), &configuration); err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if configuration.Policies.Resources != nil {
					t.Fatalf("Resources = %#v, want nil", configuration.Policies.Resources)
				}
				policies, err := authorization.New(configuration.Policies.Resources)
				if err != nil {
					t.Fatalf("authorization.New() error = %v", err)
				}
				if policies == nil || len(policies.ResourcePolicies()) != 0 {
					t.Fatalf("authorization.New() = %#v, want initialized empty policies", policies)
				}
			})
		}
	})

	t.Run("configured resources", func(t *testing.T) {
		contents := `
policies:
  resources:
    - resource: /users/:id
      method: get
      roles:
        - reader
        - editor
    - resource: /reports/*path
      method: GET
      roles: [analyst]
`
		var configuration policyConfiguration
		if err := Load(writeConfiguration(t, contents), &configuration); err != nil {
			t.Fatalf("Load() error = %v", err)
		}

		want := []authorization.ResourcePolicy{
			{Resource: "/users/:id", Method: "get", Roles: []string{"reader", "editor"}},
			{Resource: "/reports/*path", Method: "GET", Roles: []string{"analyst"}},
		}
		if !reflect.DeepEqual(configuration.Policies.Resources, want) {
			t.Fatalf("Resources = %#v, want %#v", configuration.Policies.Resources, want)
		}

		policies, err := authorization.New(configuration.Policies.Resources)
		if err != nil {
			t.Fatalf("authorization.New() error = %v", err)
		}
		if !policies.HasPolicy("GET", "/users/:id") {
			t.Fatal("HasPolicy(GET, /users/:id) = false, want true")
		}
		if !policies.Allows("GET", "/users/:id", []string{"editor"}) {
			t.Fatal("Allows() = false for configured editor role")
		}
		if policies.Allows("GET", "/users/:id", []string{"admin"}) {
			t.Fatal("Allows() = true for unlisted admin role")
		}
		if !policies.Allows("GET", "/reports/*path", []string{"analyst"}) {
			t.Fatal("Allows() = false for configured catch-all policy")
		}
		if !policies.Allows("POST", "/users/:id", nil) {
			t.Fatal("Allows() = false for unlisted method")
		}
	})

	t.Run("unknown resource field rejected", func(t *testing.T) {
		contents := `
policies:
  resources:
    - resource: /users
      method: GET
      roles: [reader]
      typo: true
`
		var configuration policyConfiguration
		if err := Load(writeConfiguration(t, contents), &configuration); err == nil {
			t.Fatal("Load() error = nil, want unknown-field error")
		}
	})
}
