namespace SecurityBuilder.Tests.Aggregates;

/// <summary>Not secured. Only here to reach invoices two navigations away (ThenInclude).</summary>
public class Region : AggregateRoot
{
    public string Name { get; private set; } = default!;

    public List<Supplier> Suppliers { get; private set; } = [];

    private Region()
    {
        // EF Core
    }

    public static Region Create(string name) => new() { Name = name };
}
