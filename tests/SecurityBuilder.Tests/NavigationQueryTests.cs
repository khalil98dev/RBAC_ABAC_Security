using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using SecurityBuilder.Common;
using SecurityBuilder.EntityFrameworkCore;
using SecurityBuilder.Tests.Aggregates;
using SecurityBuilder.Tests.Infrastructure;

namespace SecurityBuilder.Tests;

/// <summary>
/// Scenarios Q26-Q33: a resource reached through a navigation needs Read like a query source (R10).
/// Supplier is open, Invoice secures Read, and only the Accountant may read invoices.
/// </summary>
public sealed class NavigationQueryTests : IDisposable
{
    private readonly SqliteConnection _connection = new("DataSource=:memory:");

    public NavigationQueryTests()
    {
        _connection.Open();

        var security = TestSecurity.Context();

        using var scope = security.RunAsSystem();
        using var db = Open<NavigationDbContext>(security);

        db.Database.EnsureCreated();

        var supplier = Supplier.Create("Acme");
        supplier.Invoices.Add(Invoice.Create("INV-1"));

        var region = Region.Create("North");
        region.Suppliers.Add(supplier);

        db.Add(region);
        db.SaveChanges();
    }

    [Fact] // Q26
    public void Including_a_resource_the_user_may_not_read_is_denied()
    {
        using var db = As<NavigationDbContext>(TestSecurity.Guest());

        var denied = Assert.Throws<AccessDeniedException>(
            () => db.Suppliers.Include(supplier => supplier.Invoices).ToList());

        Assert.Contains("Invoice", denied.Message, StringComparison.Ordinal);
    }

    [Fact] // Q27
    public void ThenIncluding_a_resource_the_user_may_not_read_is_denied()
    {
        using var db = As<NavigationDbContext>(TestSecurity.Guest());

        Assert.Throws<AccessDeniedException>(() => db.Regions
            .Include(region => region.Suppliers)
            .ThenInclude(supplier => supplier.Invoices)
            .ToList());
    }

    [Fact] // Q28
    public void Including_by_name_is_denied_too()
    {
        using var db = As<NavigationDbContext>(TestSecurity.Guest());

        Assert.Throws<AccessDeniedException>(() => db.Regions.Include("Suppliers.Invoices").ToList());
    }

    [Fact] // Q29
    public void A_navigation_in_a_projection_is_denied()
    {
        using var db = As<NavigationDbContext>(TestSecurity.Guest());

        Assert.Throws<AccessDeniedException>(() => db.Suppliers
            .Select(supplier => new { supplier.Name, Invoices = supplier.Invoices.Count })
            .ToList());
    }

    [Fact] // Q30
    public void An_auto_included_resource_is_denied()
    {
        using var db = As<AutoIncludeDbContext>(TestSecurity.Guest());

        Assert.Throws<AccessDeniedException>(() => db.Suppliers.ToList());
    }

    [Fact] // Q31
    public void IgnoreAutoIncludes_leaves_only_the_open_resource()
    {
        using var db = As<AutoIncludeDbContext>(TestSecurity.Guest());

        var supplier = db.Suppliers.IgnoreAutoIncludes().Single();

        Assert.Empty(supplier.Invoices);
    }

    [Fact] // Q32
    public void Not_navigating_to_the_resource_stays_allowed()
    {
        using var db = As<NavigationDbContext>(TestSecurity.Guest());

        Assert.Equal(["Acme"], db.Suppliers.Select(supplier => supplier.Name).ToList());
    }

    [Fact] // Q33
    public void A_user_who_may_read_the_resource_gets_it_through_every_path()
    {
        using var navigation = As<NavigationDbContext>(TestSecurity.Accountant());
        using var autoInclude = As<AutoIncludeDbContext>(TestSecurity.Accountant());

        Assert.Single(navigation.Suppliers.Include(supplier => supplier.Invoices).Single().Invoices);
        Assert.Single(navigation.Regions.Include("Suppliers.Invoices").Single().Suppliers.Single().Invoices);
        Assert.Equal([1], navigation.Suppliers.Select(supplier => supplier.Invoices.Count).ToList());
        Assert.Single(autoInclude.Suppliers.Single().Invoices);
    }

    public void Dispose() => _connection.Dispose();

    private TContext As<TContext>(params Role[] roles) where TContext : NavigationDbContext =>
        Open<TContext>(TestSecurity.Context(roles));

    private TContext Open<TContext>(SecurityContext security) where TContext : NavigationDbContext =>
        (TContext)Activator.CreateInstance(typeof(TContext), new DbContextOptionsBuilder<TContext>()
            .UseSqlite(_connection)
            .UseSecurity(security)
            .Options)!;
}
