// <copyright file="GlobalSuppressions.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Diagnostics.CodeAnalysis;

[assembly: SuppressMessage(
    "StyleCop.CSharp.NamingRules",
    "SA1309:Field names should not begin with underscore",
    Justification = "Adheres to .NET Runtime team's coding style",
    Scope = "module")]

[assembly: SuppressMessage(
    "StyleCop.CSharp.ReadabilityRules",
    "SA1101:Prefix local calls with this",
    Justification = "Adheres to .NET Runtime team's coding style",
    Scope = "module")]
