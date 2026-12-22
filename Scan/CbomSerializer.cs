// Soverance Certifactory
// Scott McCutchen
// Enterprise Applications Architect - Soverance Studios
// scott.mccutchen@soverance.com

namespace Soverance.Certifactory.Scan;

using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

/// <summary>
/// Serializes a <see cref="CbomDocument"/> to CycloneDX 1.6 JSON. Property names
/// come from explicit [JsonPropertyName] attributes on the model (so the
/// hyphenated "bom-ref" and mixed-case CycloneDX names are exact); nulls are
/// omitted so optional fields don't appear as JSON null.
/// </summary>
public static class CbomSerializer
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static string Serialize(CbomDocument doc) => JsonSerializer.Serialize(doc, Options);

    public static CbomDocument? Deserialize(string json) =>
        JsonSerializer.Deserialize<CbomDocument>(json, Options);

    /// <summary>
    /// Reads a CBOM that may come from any tool, or not be a CBOM at all. Throws
    /// <see cref="FormatException"/> with a message fit to show a user, and fills in the
    /// lists and names the input left null so callers never meet one.
    /// </summary>
    public static CbomDocument Parse(string json)
    {
        json = json.TrimStart((char)0xFEFF);   // piped input can start with a byte-order mark
        if (string.IsNullOrWhiteSpace(json))
            throw new FormatException("the CBOM input is empty.");

        try
        {
            using var raw = JsonDocument.Parse(json);
            if (raw.RootElement.ValueKind != JsonValueKind.Object ||
                !raw.RootElement.TryGetProperty("bomFormat", out var format) ||
                format.ValueKind != JsonValueKind.String || format.GetString() != "CycloneDX")
                throw new FormatException("the input is not a CycloneDX CBOM (no \"bomFormat\": \"CycloneDX\").");

            // Before 1.5 metadata.tools was an array, which later versions still allow. Nothing
            // here reads it, so drop it rather than model both shapes.
            if (raw.RootElement.TryGetProperty("metadata", out var metadata) &&
                metadata.ValueKind == JsonValueKind.Object &&
                metadata.TryGetProperty("tools", out var tools) && tools.ValueKind == JsonValueKind.Array)
            {
                var root = JsonNode.Parse(json)!;
                root["metadata"]!.AsObject().Remove("tools");
                json = root.ToJsonString();
            }
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException)   // ArgumentException: a repeated key
        {
            throw new FormatException("the CBOM input is not valid JSON.");
        }

        CbomDocument doc;
        try
        {
            doc = Deserialize(json)!;
        }
        catch (JsonException ex)
        {
            throw new FormatException($"the CBOM input does not follow the CycloneDX format at {ex.Path}.");
        }

        doc.Components = WithoutNulls(doc.Components);
        doc.Dependencies = WithoutNulls(doc.Dependencies);
        foreach (var c in doc.Components)
        {
            c.BomRef ??= "";
            c.Name ??= "";
            if (c.Properties is not null) c.Properties = WithoutNulls(c.Properties);
        }
        foreach (var d in doc.Dependencies)
        {
            d.Ref ??= "";
            d.DependsOn = WithoutNulls(d.DependsOn);
        }
        return doc;
    }

    private static List<T> WithoutNulls<T>(List<T>? items) where T : class =>
        items?.Where(i => i is not null).ToList() ?? new List<T>();
}
