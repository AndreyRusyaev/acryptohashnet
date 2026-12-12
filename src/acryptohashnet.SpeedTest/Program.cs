using System;
using System.CommandLine;
using System.Linq;
using acryptohashnet.SpeedTest;

using var catalog = new HashAlgorithmCatalog();

var inputSizesOption = new Option<long[]>("--input-sizes")
{
    Description = "Comma-separated list of input buffer sizes (e.g., 100, 10KiB, 1MiB). Plain numbers are bytes; supported suffixes: B, KiB, MiB, GiB.",
    DefaultValueFactory = _ => [100, 10 * 1024, 100 * 1024, 1024 * 1024],
    CustomParser = CliParser.ParseInputSizes,
};

var includeAlgorithmsOption = new Option<string[]>("--include-algorithms")
{
    Description = "Comma-separated list of hash algorithms to measure (e.g., MD2,MD5). If not specified, all algorithms are measured.",
    CustomParser = CliParser.ParseAlgorithmNames,
};

// NOTE: safe to call GetValue in the validators below because neither the --include-algorithms
// CustomParser nor the algorithms argument parser ever calls AddError. If either did, GetValue
// would re-throw the conversion error as an InvalidOperationException
// (dotnet/command-line-api#2645, #2779).
includeAlgorithmsOption.Validators.Add(result =>
{
    var includeAlgorithmNames = result.GetValue(includeAlgorithmsOption) ?? [];

    var unknownNames = includeAlgorithmNames.Except(catalog.Names, StringComparer.OrdinalIgnoreCase).ToArray();
    if (unknownNames.Length > 0)
    {
        result.AddError(
            CliErrorMessages.UnrecognizedAlgorithmsDetected(unknownNames, catalog.Names.ToArray()));
    }
});

var hashArgument = new Argument<string[]>("algorithms")
{
    Description = "Hash algorithms to measure (e.g., MD5 SHA1 Sha2_256). If not specified, all algorithms are measured.",
};

hashArgument.Validators.Add(result =>
{
    var includeAlgorithmNames = result.GetValue(hashArgument) ?? [];

    var unknownNames = includeAlgorithmNames.Except(catalog.Names, StringComparer.OrdinalIgnoreCase).ToArray();
    if (unknownNames.Length > 0)
    {
        result.AddError(
            CliErrorMessages.UnrecognizedAlgorithmsDetected(unknownNames, catalog.Names.ToArray()));
    }
});

var rootCommand = new RootCommand("Benchmark the hashing throughput of hashing algorithms.")
{
    inputSizesOption,
    includeAlgorithmsOption,
    hashArgument,
};

rootCommand.SetAction(parseResult =>
{
    var inputSizes = parseResult.GetValue(inputSizesOption) ?? [];
    var hashFilter = CliParser.CombineHashFilters(
        parseResult.GetValue(includeAlgorithmsOption) ?? [],
        parseResult.GetValue(hashArgument) ?? []);
    return SpeedTestRunner.Run(inputSizes, hashFilter, catalog, parseResult.InvocationConfiguration);
});

return rootCommand.Parse(args).Invoke();
