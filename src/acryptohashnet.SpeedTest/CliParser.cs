using System;
using System.Collections.Generic;
using System.CommandLine.Parsing;
using System.Linq;

namespace acryptohashnet.SpeedTest;

internal static class CliParser
{
    private const long MaxInputSize = 1 * 1024 * 1024 * 1024; // 1 GiB

    public static long[]? ParseInputSizes(ArgumentResult result)
    {
        var values = new List<long>();

        foreach (var token in result.Tokens)
        {
            foreach (var part in token.Value.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                var size = part.Trim();
                if (size.Length == 0)
                {
                    continue;
                }

                if (!TryParseInputSize(size, out var value))
                {
                    result.AddError(CliErrorMessages.InvalidInputSize(part));
                    return [];
                }

                if (value > MaxInputSize)
                {
                    result.AddError(CliErrorMessages.TooLargeInputSize(part, MaxInputSize));
                    return [];
                }

                values.Add(value);
            }
        }

        if (values.Count == 0)
        {
            result.AddError(CliErrorMessages.AtLeastOnInputSizeRequired);
            return [];
        }

        return [.. values];
    }

    public static string[]? ParseAlgorithmNames(ArgumentResult result)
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
    }

    public static string[] CombineHashFilters(string[] optionNames, string[] argumentNames)
    {
        return optionNames.Concat(argumentNames).ToArray();
    }

    private static bool TryParseInputSize(string input, out long size)
    {
        size = 0;

        var digitCount = 0;
        while (digitCount < input.Length && char.IsDigit(input[digitCount]))
        {
            digitCount++;
        }

        var numberPart = input[..digitCount];
        var unit = input[digitCount..].Trim();

        if (numberPart.Length == 0 || !long.TryParse(numberPart, out var number))
        {
            return false;
        }

        if (number <= 0)
        {
            return false;
        }

        int multiplier;
        switch (unit.ToUpperInvariant())
        {
            case "" or "B":
                multiplier = 1;
                break;
            case "KIB":
                multiplier = 1024;
                break;
            case "MIB":
                multiplier = 1024 * 1024;
                break;
            case "GIB":
                multiplier = 1024 * 1024 * 1024;
                break;
            default:
                return false;
        }

        if (number > long.MaxValue / multiplier)
        {
            return false;
        }

        size = number * multiplier;
        return true;
    }
}
