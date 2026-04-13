// <copyright file="FakeConnectionFactory.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System;
using System.Data;

using Vault.Data.Interfaces;

namespace Vault.Data.Test;

/// <summary>
/// Helper classes for testing, such as fake or real connection factories.
/// These are internal to avoid accidental use in production code.
/// </summary>
internal class FakeConnectionFactory : ISqlConnectionFactory
{
    /// <inheritdoc/>
    public IDbConnection CreateConnection() => throw new NotImplementedException();
}
