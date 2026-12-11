using System;
using System.Globalization;
using System.Linq;

namespace acryptohashnet.SpeedTest;

internal static class DataFormatter
{
    public static string FormatHashFilter(string[]? hashFilter)
    {
        return (hashFilter == null || hashFilter.Length == 0) ? "All" : string.Join(", ", hashFilter);
    }

    public static string FormatFileSizes(int[] fileSizes, string separator)
    {
        return string.Join(separator, fileSizes.Select(inputSize => FormatFileSize(inputSize)));
    }

    public static string FormatFileSize(long bytes)
    {
        const double kibibyte = 1024.0;
        const double mebibyte = kibibyte * 1024;
        const double gibibyte = mebibyte * 1024;

        if (bytes >= gibibyte)
        {
            return FormatValue(bytes / gibibyte, "GiB");
        }

        if (bytes >= mebibyte)
        {
            return FormatValue(bytes / mebibyte, "MiB");
        }

        if (bytes >= kibibyte)
        {
            return FormatValue(bytes / kibibyte, "KiB");
        }

        return FormatValue(bytes, "B");
    }

    public static string FormatThroughputSpeed(double bytesPerSecond)
    {
        const double kibibyte = 1024.0;
        const double mebibyte = kibibyte * 1024;
        const double gibibyte = mebibyte * 1024;

        if (bytesPerSecond >= gibibyte)
        {
            return FormatValue(bytesPerSecond / gibibyte, "GiB/s");
        }

        if (bytesPerSecond >= mebibyte)
        {
            return FormatValue(bytesPerSecond / mebibyte, "MiB/s");
        }

        if (bytesPerSecond >= kibibyte)
        {
            return FormatValue(bytesPerSecond / kibibyte, "KiB/s");
        }

        return FormatValue(bytesPerSecond, "B/s");
    }

    public static string FormatHashSpeed(double hashesPerSecond)
    {
        const double kilohash = 1000.0;
        const double megahash = kilohash * 1000;
        const double gigahash = megahash * 1000;

        if (hashesPerSecond >= gigahash)
        {
            return FormatValue(hashesPerSecond / gigahash, "GH/s");
        }

        if (hashesPerSecond >= megahash)
        {
            return FormatValue(hashesPerSecond / megahash, "MH/s");
        }

        if (hashesPerSecond >= kilohash)
        {
            return FormatValue(hashesPerSecond / kilohash, "KH/s");
        }

        return FormatValue(hashesPerSecond, "H/s");
    }

    private static string FormatValue(double value, string unit) =>
        string.Format(CultureInfo.InvariantCulture, "{0:0.00} {1}", value, unit);
}
