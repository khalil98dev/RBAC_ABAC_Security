using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;

namespace SecurityBuilder.EntityFrameworkCore;

/// <summary>
/// The secured resources a query reads, wherever they come from:
///   - a query source:              db.Orders
///   - a navigation in the query:   Select(c => c.Orders.Count()), Include(c => c.Orders), ThenInclude(...)
///   - an Include by name:          Include("Orders.Lines")
///   - an auto-included navigation: Navigation(c => c.Orders).AutoInclude(), unless IgnoreAutoIncludes()
/// Without the last three a user could read a resource they may not read by starting from one they may.
/// </summary>
internal sealed class ReadResourceCollector(IModel model, SecurityRegistry registry) : ExpressionVisitor
{
    private readonly HashSet<IEntityType> _entities = [];
    private bool _ignoresAutoIncludes;

    public IEnumerable<Type> Collect(Expression query)
    {
        Visit(query);

        if (!_ignoresAutoIncludes)
            foreach (var entity in _entities.ToList())
                AddAutoIncluded(entity);

        return _entities
            .Select(entity => entity.ClrType)
            .Where(type => registry.TryGetResource(type, out _))
            .Distinct();
    }

    public override Expression? Visit(Expression? node)
    {
        if (node is not null)
        {
            AddEntity(node.Type);
            AddEntity(ElementType(node.Type));
        }

        return base.Visit(node);
    }

    protected override Expression VisitMethodCall(MethodCallExpression node)
    {
        if (node.Method.DeclaringType == typeof(EntityFrameworkQueryableExtensions))
        {
            if (node.Method.Name == nameof(EntityFrameworkQueryableExtensions.IgnoreAutoIncludes))
                _ignoresAutoIncludes = true;

            if (node.Method.Name == nameof(EntityFrameworkQueryableExtensions.Include) &&
                node.Arguments[1] is ConstantExpression { Value: string path })
                AddIncludePath(ElementType(node.Arguments[0].Type), path);
        }

        return base.VisitMethodCall(node);
    }

    /// <summary>Include("Orders.Lines"): follows each name through the model.</summary>
    private void AddIncludePath(Type? sourceType, string path)
    {
        var entity = sourceType is null ? null : model.FindEntityType(sourceType);

        foreach (var name in path.Split('.', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            entity = Navigations(entity).FirstOrDefault(navigation => navigation.Name == name)?.TargetEntityType;

            if (entity is null)
                return; // EF itself rejects an unknown navigation name.

            _entities.Add(entity);
        }
    }

    private void AddAutoIncluded(IEntityType entity)
    {
        foreach (var navigation in Navigations(entity).Where(navigation => navigation.IsEagerLoaded))
        {
            if (_entities.Add(navigation.TargetEntityType))
                AddAutoIncluded(navigation.TargetEntityType);
        }
    }

    private void AddEntity(Type? type)
    {
        if (type is not null && model.FindEntityType(type) is { } entity)
            _entities.Add(entity);
    }

    /// <summary>The navigations of an entity and of the types derived from it, as EF resolves them in an Include.</summary>
    private static IEnumerable<INavigationBase> Navigations(IEntityType? entity) =>
        entity is null
            ? []
            : entity.GetDerivedTypesInclusive().SelectMany(type =>
                type.GetNavigations().Cast<INavigationBase>().Concat(type.GetSkipNavigations()));

    /// <summary>
    /// The T of the IEnumerable&lt;T&gt; a type implements: a query (IQueryable&lt;T&gt;, and
    /// IIncludableQueryable&lt;TEntity, TProperty&gt;, which has two generic arguments) or a collection navigation.
    /// </summary>
    private static Type? ElementType(Type type)
    {
        if (type == typeof(string))
            return null;

        if (IsEnumerableOfT(type))
            return type.GetGenericArguments()[0];

        return type.GetInterfaces().FirstOrDefault(IsEnumerableOfT)?.GetGenericArguments()[0];
    }

    private static bool IsEnumerableOfT(Type type) =>
        type.IsGenericType && type.GetGenericTypeDefinition() == typeof(IEnumerable<>);
}
