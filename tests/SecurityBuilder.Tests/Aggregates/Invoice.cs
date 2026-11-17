namespace SecurityBuilder.Tests.Aggregates;

/// <summary>Read is secured: only reachable from a Supplier through a navigation.</summary>
public class Invoice : AggregateRoot
{
    public string Number { get; private set; } = default!;

    public Guid SupplierId { get; private set; }

    private Invoice()
    {
        // EF Core
    }

    public static Invoice Create(string number) => new() { Number = number };
}
