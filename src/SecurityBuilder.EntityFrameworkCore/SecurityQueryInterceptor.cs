using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Metadata;
using SecurityBuilder.Actions;

namespace SecurityBuilder.EntityFrameworkCore;

/// <summary>
/// Applies the read pipeline to every query before it is compiled:
///   step 1, the resource: Read denied => AccessDeniedException, nothing is cached;
///   step 2, the fields:   hidden fields become null in projections (see FieldMaskRewriter).
///
/// EF compiles a query once and reuses it, so this runs once per query shape per visibility.
/// It is safe only together with SecurityCompiledQueryCacheKeyGenerator, which puts the
/// current user's visibility into the cache key. Without it a cached query would be handed
/// to the next user unchanged.
///
/// Stateless on purpose: one instance serves every user, so EF keeps one service provider.
/// </summary>
public sealed class SecurityQueryInterceptor : IQueryExpressionInterceptor
{
    public static readonly SecurityQueryInterceptor Instance = new();

    private SecurityQueryInterceptor()
    {
    }

    public Expression QueryCompilationStarting(Expression queryExpression, QueryExpressionEventData eventData)
    {
        var security = eventData.Context?.GetSecurity();

        if (security is null || security.IsSystem)
            return queryExpression;

        var registry = security.Registry;

        DenyUnreadableResources(queryExpression, eventData.Context!.Model, registry, security);

        return FieldMaskRewriter.Rewrite(queryExpression, registry, security.Access);
    }

    /// <summary>Step 1: a resource whose Read is secured and not granted stops the whole request.</summary>
    private static void DenyUnreadableResources(
        Expression query, IModel model, SecurityRegistry registry, SecurityContext security)
    {
        foreach (var resourceType in new ReadResourceCollector(model, registry).Collect(query))
        {
            var result = security.Access.Authorize(resourceType, ResourceActions.Read);

            if (!result.IsAllowed)
                throw new AccessDeniedException(result.Reason ?? "Access denied.", []);
        }
    }
}
