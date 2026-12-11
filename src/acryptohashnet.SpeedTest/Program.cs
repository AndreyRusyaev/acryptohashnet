using System;
using System.Collections.Generic;
using System.CommandLine;
using System.Linq;
using acryptohashnet.SpeedTest;

const int MaxInputSize = 1_073_741_824; // 1 GiB

using var catalog = new HashAlgorithmCatalog();

var inputSizesOption = new Option<int[]>("--input-size")
{
    Description = "Comma-separated list of input buffer sizes in bytes (e.g., 100,1024,1048576).",
    DefaultValueFactory = _ => [100, 10 * 1024, 100 * 1024, 1024 * 1024],
    CustomParser = result =>
    {
        var values = new List<int>();

        foreach (var token in result.Tokens)
        {
            foreach (var part in token.Value.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                var size = part.Trim();
                if (size.Length == 0)
                {
                    continue;
                }

                if (!int.TryParse(size, out var value))
                {
                    result.AddError($"Invalid input size: '{part}'. Expected integers.");
                    return [];
                }

                if (value <= 0)
                {
                    result.AddError($"Input size must be positive. Got {value}.");
                    return [];
                }

                if (value > MaxInputSize)
                {
                    result.AddError($"Input size too large ({value} bytes). Maximum is 1 GiB ({MaxInputSize} bytes).");
                    return [];
                }

                values.Add(value);
            }
        }

        if (values.Count == 0)
        {
            result.AddError("At least one input size is required.");
            return [];
        }

        return [.. values];
    },
};

var hashOption = new Option<string[]>("--hash")
{
    Description = "Comma-separated list of hash algorithms to measure (e.g., MD2,MD5). If not specified, all algorithms are measured.",
    CustomParser = result =>
    {
        var values = new List<string>();

        foreach (var token in result.Tokens)
        {
            foreach (var part in token.Value.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                var name = part.Trim();
                if (name.Length > 0)
                {
                    values.Add(name);
                }
            }
        }

        return [.. values];
    },
};

// NOTE: safe to call GetValue here only because the --hash CustomParser above never calls
// AddError. If it ever did, GetValue would re-throw the conversion error as an
// InvalidOperationException (dotnet/command-line-api#2645, #2779).
hashOption.Validators.Add(result =>
{
    var names = result.GetValue(hashOption);
    if (names == null || names.Length == 0)
    {
        return;
    }

    var unknownNames = names.Where(name => !catalog.TryGet(name, out _)).ToArray();
    if (unknownNames.Length > 0)
    {
        result.AddError(
            $"Unknown hash algorithms: {string.Join(", ", unknownNames)}. Available algorithms: {string.Join(", ", catalog.Names)}");
    }
});

var rootCommand = new RootCommand("Measures the hashing throughput of all acryptohashnet algorithms.")
{
    inputSizesOption,
    hashOption,
};

rootCommand.SetAction(parseResult =>
{
    var inputSizes = parseResult.GetValue(inputSizesOption)!;
    var hashFilter = parseResult.GetValue(hashOption);
    return SpeedTestRunner.Run(inputSizes, hashFilter, catalog, parseResult.InvocationConfiguration);
});

return rootCommand.Parse(args).Invoke();
