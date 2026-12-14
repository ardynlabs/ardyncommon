# Ardyn Common

`github.com/ardynlabs/ardyncommon` is the small, shared Go 1.23 platform
library for Ardyn services. It contains cross-cutting contracts only; it has no
Citizen or other domain models, no database access, and no concrete Kafka
client. Services remain independently deployable and communicate with other
services exclusively through Kafka.

## Packages

- `config` loads one YAML configuration document strictly. Unknown fields and
  multiple documents fail fast.
- `auth` is transport-neutral RS256 JWT signing and verification. It keeps
  parsed RSA keys in memory, requires issuer/audience/expiry validation, and
  rejects every algorithm except exactly RS256.
- `authorization` validates and compiles transport-independent resource role
  policies. It has no Gin dependency, reads no files, and holds no global state.
- `ginauth` is the optional Gin adapter for `auth.Verifier` and compiled
  authorization policies. It safely parses Bearer credentials, returns 401 for
  authentication failures and 403 for role failures, stores typed claims in Gin
  context, and can validate configured policies against registered Gin routes.
- `api` exposes generic successful-response and RFC 9457 problem-details
  models.
- `messaging` defines the versioned JSON event envelope, correlation metadata,
  and publisher/consumer interfaces that a service-owned Kafka adapter
  implements.
- `banner` writes the shared Ardyn startup logo to an `io.Writer`.

## JWT usage

Load PEM files during startup with `auth.LoadRSAPrivateKeyFile` and
`auth.LoadRSAPublicKeyFile`, then create a manager with an explicit issuer and
audience. A manager may be signing-only, verification-only, or both. The
private key is never exposed as PEM bytes after loading.

```go
privateKey, _ := auth.LoadRSAPrivateKeyFile("/run/secrets/jwt-private.pem")
publicKey, _ := auth.LoadRSAPublicKeyFile("/run/secrets/jwt-public.pem")
tokens, _ := auth.New(privateKey, publicKey, "ardyn-identity", "ardyn-api")
```

## Route authorization

`authorization.ResourcePolicy` defines the shared `policies.resources` YAML shape.

```yaml
policies:
  resources:
    - resource: /v1/users/:id
      method: get
      roles: [reader, editor]
    - resource: /v1/reports/*path
      method: GET
      roles: [analyst]
```

Decode it through the existing strict `config.Load`. `resources` may be omitted,
empty, `null`, or contain only comments. Nil and empty input compile to
initialized middleware with no configured policies. Invalid methods, malformed
route templates, missing or invalid roles, and duplicate normalized method and
resource pairs fail startup. Methods are normalized to uppercase (`get` becomes
`GET`) and must be standard HTTP methods. Resources are origin-form Gin route
templates beginning with `/`. Full-segment `:param` values and one terminal
`*catchall` are supported with unique wildcard names per template. Roles must
be non-empty, unpadded, and unique within a policy. Matching is exact and
case-sensitive, any configured role is sufficient, and no role such as `admin`
bypasses the check. Routes and methods without a listed policy perform no role
check.

```go
type Config struct {
    Policies struct {
        Resources []authorization.ResourcePolicy `yaml:"resources"`
    } `yaml:"policies"`
}

func buildRouter(configPath, publicKeyPath string) (*gin.Engine, error) {
    var cfg Config
    if err := config.Load(configPath, &cfg); err != nil {
        return nil, err
    }
    publicKey, err := auth.LoadRSAPublicKeyFile(publicKeyPath)
    if err != nil {
        return nil, err
    }
    verifier, err := auth.New(nil, publicKey, "ardyn-identity", "ardyn-api")
    if err != nil {
        return nil, err
    }
    middleware, err := ginauth.NewWithPolicies(verifier, cfg.Policies.Resources)
    if err != nil {
        return nil, err
    }

    router := gin.New()
    // Mount before routes when public endpoints share a router with listed policies.
    router.Use(middleware.EnforcePolicies())
    router.GET("/health", healthHandler)

    protected := router.Group("/v1", middleware.RequireAuthentication())
    protected.GET("/users/:id", usersHandler)
    protected.GET("/reports/*path", reportsHandler)

    if err := middleware.ValidateRoutes(router); err != nil {
        return nil, err
    }
    return router, nil
}
```

`RequireAuthentication` requires a valid JWT on its protected group, stores
verified claims in context, and applies any listed policy for the matched Gin
`FullPath` route template. Query strings and concrete parameter values do not
affect lookup. `RequireAnyRole` adds explicit role requirements on top of
configured policies and reuses the same verification pass. Authentication
failures return 401, role denials return 403, handlers do not run on either, and
both use the existing `application/problem+json` format. A nil or zero
middleware, including the result of a failed `NewWithPolicies` call, rejects
requests with 401.

Public routes mounted without auth middleware remain public and never verify
JWTs. When a router mixes public routes with routes listed in policies,
`EnforcePolicies` passes unlisted method and route pairs without authenticating
and authenticates plus enforces roles for listed pairs. Mount it before
registering routes, as shown above. `RequireAuthentication` remains required on
protected groups for routes that must always require a JWT.

`ValidateRoutes` checks that every configured normalized method and exact route
template exists on the Gin engine after registration and before serving. It
checks route existence only. It does not prove that authentication or policy
middleware is mounted on those routes, and it does not require every registered
route to have a policy.

## Breaking migration from the legacy library

All legacy packages (`ardynconfig`, `ardynjwt`, `ardynmiddleware`,
`ardynstructs`, and `ardynlogo`) were removed and are intentionally not source
compatible. Migrate imports to the packages above. In particular, replace the
old untyped JWT API with `auth.Manager`, and replace direct Gin assumptions in
JWT code with `ginauth` middleware.

`ginauth.New` was replaced by `ginauth.NewWithPolicies(verifier, resources)`.
Pass nil or an empty `[]authorization.ResourcePolicy` to construct JWT-only
middleware.

`ardynwatcher` was removed completely, as was its `fsnotify` dependency. Do
not add an in-process file watcher: Kubernetes configuration deployment and
reload/restart policy owns that responsibility.
