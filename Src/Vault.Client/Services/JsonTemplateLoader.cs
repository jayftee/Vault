// <copyright file="JsonTemplateLoader.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text.Json;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Vault.Client.Services;

/// <summary>
/// Loads JSON template files into immutable key/value maps.
/// </summary>
public sealed class JsonTemplateLoader
{
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<JsonTemplateLoader> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="JsonTemplateLoader"/> class.
    /// </summary>
    /// <param name="loggerFactory">Logger factory.</param>
    public JsonTemplateLoader(ILoggerFactory? loggerFactory)
    {
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<JsonTemplateLoader>();
    }

    /// <summary>
    /// Loads a JSON object from disk.
    /// </summary>
    /// <param name="filePath">Template path.</param>
    /// <returns>Dictionary of root properties and cloned JSON values.</returns>
    public IReadOnlyDictionary<string, JsonElement> Load(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new ArgumentException("filePath cannot be null or whitespace.", nameof(filePath));
        }

        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException("Template file not found.", filePath);
        }

        _logger.LogInformation("Loading template '{TemplatePath}'.", filePath);

        using var stream = File.OpenRead(filePath);
        using var document = JsonDocument.Parse(stream);

        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new FormatException("Template root must be a JSON object.");
        }

        var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var property in document.RootElement.EnumerateObject())
        {
            result[property.Name] = property.Value.Clone();
        }

        return result;
    }
}
