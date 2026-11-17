using Microsoft.EntityFrameworkCore;
using SecurityBuilder.Tests.Aggregates;

namespace SecurityBuilder.Tests.Infrastructure;

/// <summary>
/// A model of its own for navigations between aggregates. The main test model keeps aggregates
/// apart by id, and its seed data relies on that (orders point at customers that do not exist).
/// </summary>
public class NavigationDbContext(DbContextOptions options) : DbContext(options)
{
    public DbSet<Region> Regions => Set<Region>();

    public DbSet<Supplier> Suppliers => Set<Supplier>();

    public DbSet<Invoice> Invoices => Set<Invoice>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Region>().Property(region => region.Id).ValueGeneratedNever();
        modelBuilder.Entity<Supplier>().Property(supplier => supplier.Id).ValueGeneratedNever();
        modelBuilder.Entity<Invoice>().Property(invoice => invoice.Id).ValueGeneratedNever();

        modelBuilder.Entity<Region>()
            .HasMany(region => region.Suppliers).WithOne().HasForeignKey(supplier => supplier.RegionId);

        modelBuilder.Entity<Supplier>()
            .HasMany(supplier => supplier.Invoices).WithOne().HasForeignKey(invoice => invoice.SupplierId);
    }
}

/// <summary>The same model with a supplier's invoices auto-included.</summary>
public sealed class AutoIncludeDbContext(DbContextOptions options) : NavigationDbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<Supplier>().Navigation(supplier => supplier.Invoices).AutoInclude();
    }
}
