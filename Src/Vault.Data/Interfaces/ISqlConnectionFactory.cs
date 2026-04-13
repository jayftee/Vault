// <copyright file="ISqlConnectionFactory.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Data;

namespace Vault.Data.Interfaces;

/// <summary>
/// Defines the contract for a factory that creates SQL connections.
/// </summary>
public interface ISqlConnectionFactory
{
    /// <summary>
    /// Creates a new SQL connection.
    /// </summary>
    /// <returns>A new instance of <see cref="IDbConnection"/>.</returns>
    IDbConnection CreateConnection();
}
