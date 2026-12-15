using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace acryptohashnet.UnitTests;

internal static class BlakeOfficialTestCases
{
    public static IEnumerable<HashTestCase> Get(string hashFunction)
    {
        // Test vectors vendored from:
        // https://github.com/BLAKE2/BLAKE2/blob/master/testvectors/blake2-kat.json
        // Copyright (c) the BLAKE2 authors. Released under CC0 1.0 (also OpenSSL / Apache-2.0).
        // Only keyless blake2s/blake2b records are used by these tests.
        using var stream = File.OpenRead(Path.Combine(AppContext.BaseDirectory, "Blake", "blake2-kat.json"));
        var allTestVectors =
            JsonSerializer.Deserialize<OfficialTestVector[]>(stream, new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? [];

        var filteredTestVectors = allTestVectors.Where(record => record.Hash == hashFunction && record.Key == string.Empty).ToArray();

        if (filteredTestVectors.Length == 0)
        {
            throw new InvalidOperationException($"No official test vectors found for '{hashFunction}'.");
        }

        return filteredTestVectors.Select(vector => new HashTestCase(vector.In, vector.Out));
    }

    private record OfficialTestVector(string Hash, string Key, string In, string Out);

    public record HashTestCase(string HexMessage, string HexHash);
}
