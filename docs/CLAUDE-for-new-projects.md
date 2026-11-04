# Using SecurityBuilder in this project

<!-- Copy this file to the root of a project that uses SecurityBuilder and rename it CLAUDE.md.
     Add the project's own sections (what it is, its domain, its conventions) below the line at the end. -->

This project uses **SecurityBuilder**, the owner's own library for role-based access control on
resources plus field-level access control, applied to plain EF Core. It comes from NuGet; it is not
code in this repository.

- Source, design notes and the full rules: `C:\Users\Informatics\source\repos\TestPermissions`
  (its `CLAUDE.md` explains every decision). Read it when this file is not enough.
- **Do not change the library from here.** A missing feature or a bug is fixed in that repository, released
  as a new version, then upgraded here.
- All four packages share one version; never mix versions.

| Package | Use it for |
| --- | --- |
| `SecurityBuilder.AspNetCore` | DI, the sign-in middleware, `ICurrentUser`, 403 responses |
| `SecurityBuilder.EntityFrameworkCore` | Applying the rules to EF Core queries and `SaveChanges`; the role store |
| `SecurityBuilder.Identity` | Users, JWT access tokens, rotating refresh tokens (only if users live here) |
| `SecurityBuilder` | The core; pulled in by the others |

## Wiring (order matters)

```csharp
builder.Services.AddSecurityBuilder(typeof(Program).Assembly);   // finds IResourceSecurityConfiguration<T>

builder.Services.AddDbContext<AppDbContext>((services, options) => options
    .UseSqlServer(connectionString)
    .UseSecurity(services));                                       // NO DbContext pooling, ever

builder.Services.AddRolePermissionStore<AppDbContext>();

// Users and tokens (SecurityBuilder.Identity). Jwt:SigningKey from user-secrets, never in a committed file.
builder.Services.AddJwtTokens<AppDbContext>(options => builder.Configuration.GetSection("Jwt").Bind(options));
builder.Services.AddUsers<AppDbContext>();
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<IOptions<JwtOptions>>((bearer, jwt) => bearer.TokenValidationParameters = jwt.Value.ToValidationParameters());

// Every endpoint needs a signed-in user unless it says AllowAnonymous. An expired token then gets 401
// from JwtBearer, which is what tells the Flutter apps to refresh; 403 keeps meaning "not allowed".
builder.Services.AddAuthorization(options =>
    options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

builder.Services.AddProblemDetails();   // UseExceptionHandler() refuses to start without it
builder.Services.ConfigureHttpJsonOptions(json =>
    json.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));   // "Read, Set", not 6

var app = builder.Build();

app.UseExceptionHandler();              // turns AccessDeniedException into 403 with deniedFields
app.UseAuthentication();
app.UseSecurityBuilder();               // after UseAuthentication: role claims => permissions
app.UseAuthorization();
```

In `OnModelCreating`: `modelBuilder.ApplySecurityModel();` then `modelBuilder.ApplyIdentityModel();`.

If the project references `Microsoft.AspNetCore.Authentication.JwtBearer`, also reference
`Microsoft.IdentityModel.Protocols.OpenIdConnect` at the same version SecurityBuilder.Identity uses
(8.19.2 for SecurityBuilder 0.1.0): every `Microsoft.IdentityModel.*` assembly must be one version.

## Securing a resource

```csharp
public sealed class OrderSecurityConfiguration : IResourceSecurityConfiguration<Order>
{
    public void Configure(ResourceSecurityBuilder<Order> builder)
    {
        builder.SecureResource(ResourceActions.Read, ResourceActions.Set);   // no args = every action
        builder.SecureField(o => o.Total, FieldsActions.Read, FieldsActions.Set);
    }
}
```

- Not configured => open. Configured => denied until a role grants it.
- A role's permissions are the union of what its grants allow. There is no explicit deny.
- A user's permissions are the union of their roles.

## Rules for writing code here

- **Read through DTOs, never return entities.** A field the user may not read comes back `null` in a
  `Select` projection, so every field that can be hidden must be nullable in the DTO (`decimal?`, `Guid?`).
  Projecting it into a non-nullable type throws. In anonymous types write `Total = (decimal?)o.Total`.
- **Never filter or sort on a field the user may not read**: it throws `AccessDeniedException`, so a value
  cannot be guessed by filtering.
- Loading an entity to change or delete it needs `Read` on the resource.
- A write that sets a field the user may not set is rejected as a whole; the 403 lists `deniedFields`.
- **Never use `ExecuteUpdate`/`ExecuteDelete` on a secured resource**: they bypass every check.
- Background jobs and seeding have no user: wrap them in `securityContext.RunAsSystem()`.
- Use `ICurrentUser` for "who" (audit fields: created by, changed by); `SecurityContext` decides "may they".
- Every entity that creates its own `Guid` id must be mapped with `.ValueGeneratedNever()` on the key,
  or EF updates new child rows instead of inserting them (`DbUpdateConcurrencyException`, 0 rows).

## Roles and the admin side

- Permissions are edited as `PermissionGrant(resource, actions, fields)` and applied with
  `role.ApplyPermissions(grants, registry)`. It returns **every** error at once and leaves the role
  unchanged on any error: answer 400 with the errors.
- After saving a role, call `IRolePermissionCache.Invalidate(roleName)`. Otherwise the old permissions are
  used until the cache expires (5 minutes).
- Tokens carry role names only; permissions are looked up per request, so a change applies at once.
- Load a `Role` with `.AsSplitQuery()`: it brings its permissions and their fields with it, two levels of
  collections, and EF logs a warning (and runs one wide query) for every role load without it.
- Guard admin endpoints with `RequireRole("Admin")` (or this project's admin role).

## Users and tokens (SecurityBuilder.Identity)

- `UserAccountService<AppDbContext>`: `CreateAsync` (all errors at once), `SignInAsync` (null on any
  failure: answer 401 without saying why), `ChangePasswordAsync` and `DeactivateAsync` (both sign every
  session out).
- `ISecurityTokenService`: `RefreshAsync` throws `InvalidRefreshTokenException` (answer 401),
  `RevokeAsync` for logout.
- Access tokens last 15 minutes. Refresh tokens are **single use**: each refresh returns a new pair, and
  presenting a used refresh token again revokes the whole session.

## Flutter clients (admin app and client app)

- Keep the access token in memory and the refresh token in secure storage (`flutter_secure_storage`).
- On 401, call `POST /auth/refresh` once, store the new pair, retry the request. If refresh also answers
  401, send the user to the login screen.
- **Never run two refreshes at once.** Refresh tokens are single use, so two parallel requests that both
  refresh with the same token look like a stolen token and end the session. Queue requests behind one
  in-flight refresh.
- 403 means signed in but not allowed: show a message, do not refresh.
- A field may arrive as `null` because the user may not read it: model those fields as nullable in Dart.
- If the admin app runs as Flutter **web**, configure CORS for its origin; mobile apps do not need it.

## Upgrading SecurityBuilder

Update all four packages to the same new version together, then build and run the tests.

---

<!-- Below: this project's own sections. -->
