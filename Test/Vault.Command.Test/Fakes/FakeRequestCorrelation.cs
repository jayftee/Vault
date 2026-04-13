// <copyright file="FakeRequestCorrelation.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Common.Correlation;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// In-memory test double for <see cref="IRequestCorrelation"/>.
/// </summary>
internal sealed class FakeRequestCorrelation : IRequestCorrelation
{
    /// <inheritdoc/>
    public string RequestId { get; } = Guid.NewGuid().ToString();

    /// <inheritdoc/>
    public string? UserName { get; } = "DOMAIN\\testuser";
}
