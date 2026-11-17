using SecurityBuilder.Abstractions;
using SecurityBuilder.Actions;
using SecurityBuilder.Tests.Aggregates;

namespace SecurityBuilder.Tests.Configuraions;

public sealed class InvoiceSecurityConfiguration : IResourceSecurityConfiguration<Invoice>
{
    public void Configure(ResourceSecurityBuilder<Invoice> builder) =>
        builder.SecureResource(ResourceActions.Read);
}
