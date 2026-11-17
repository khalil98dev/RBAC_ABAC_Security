namespace SecurityBuilder.Tests.Aggregates;

/// <summary>
/// Not secured, but it navigates to Invoice, which is. Aggregates should refer to each other by id;
/// this one does not, on purpose, to prove a navigation cannot be used to read past the Read check.
/// </summary>
public class Supplier : AggregateRoot
{
    public string Name { get; private set; } = default!;

    public Guid? RegionId { get; private set; }

    public List<Invoice> Invoices { get; private set; } = [];

    private Supplier()
    {
        // EF Core
    }

    public static Supplier Create(string name) => new() { Name = name };
}
