using System;
using System.Collections.Generic;
using System.CommandLine;
using System.Globalization;
using System.Linq;

namespace acryptohashnet.SpeedTest;

internal sealed class SpeedTestRenderer
{
    private const int MinDataColumnWidth = 26;

    private readonly string[] headers;
    private readonly int[] columnWidths;
    private readonly InvocationConfiguration invocationConfiguration;

    public SpeedTestRenderer(HashAlgorithmInfo[] algorithms, int[] inputSizes, InvocationConfiguration invocationConfiguration)
    {
        this.invocationConfiguration = invocationConfiguration;

        this.headers = BuildHeaders(inputSizes);
        this.columnWidths = ComputeColumnWidths(algorithms, headers);
    }

    public void RenderHeader()
    {
        TableFormatter.PrintRow(headers, columnWidths, invocationConfiguration);
        TableFormatter.PrintSeparator(columnWidths, invocationConfiguration);
    }

    public void RenderReport(AlgorithmSpeedReport algorithmSpeedReport)
    {
        var algorithmName = algorithmSpeedReport.AlgorithmName;

        if (algorithmSpeedReport.Error != null)
        {
            var exception = algorithmSpeedReport.Error;

            if (exception is OutOfMemoryException)
            {
                invocationConfiguration.Error.WriteLine($"Warning: Out of memory measuring {algorithmName}. Skipping.");
                WriteErrorRow(algorithmName, columnWidths, invocationConfiguration);
            }
            else
            {
                invocationConfiguration.Error.WriteLine($"Warning: Error measuring {algorithmName}: {exception.Message}. Skipping.");
                WriteErrorRow(algorithmName, columnWidths, invocationConfiguration);
            }

            return;
        }

        var cells = new List<string> { algorithmName };

        foreach (var record in algorithmSpeedReport.Records)
        {
            cells.Add(FormatMeasurementResult(record));
        }

        TableFormatter.PrintRow(cells, columnWidths, invocationConfiguration);
    }

    public void RenderFooter()
    {
    }

    private static string[] BuildHeaders(int[] inputSizes)
    {
        return [" ", .. inputSizes.Select(FormatInputSizeHeader)];
    }

    private static string FormatInputSizeHeader(int inputSize)
    {
        return $"Input Size = {DataFormatter.FormatFileSize(inputSize)}";
    }

    private static int[] ComputeColumnWidths(HashAlgorithmInfo[] algorithms, string[] headers)
    {
        var nameWidth = TableFormatter.CalculateColumnWidth(algorithms.Select(a => a.Name), 0);
        var inputSizeWidths = headers[1..]
            .Select(header => TableFormatter.CalculateColumnWidth([header], MinDataColumnWidth))
            .ToArray();

        return [nameWidth, .. inputSizeWidths];
    }

    private static void WriteErrorRow(string name, int[] columnWidths, InvocationConfiguration invocationConfiguration)
    {
        string[] cells = [name, .. Enumerable.Repeat("ERROR", columnWidths.Length - 1)];
        TableFormatter.PrintRow(cells, columnWidths, invocationConfiguration);
    }

    private static string FormatMeasurementResult(InputSizeSpeedReport inputSizeSpeedReport)
    {
        var bytesPerSecond = inputSizeSpeedReport.BytesPerSecond;
        var hashesPerSecond = inputSizeSpeedReport.HashesPerSecond;

        return string.Format(
            CultureInfo.InvariantCulture,
            "{0}, {1}",
            DataFormatter.FormatThroughputSpeed(bytesPerSecond),
            DataFormatter.FormatHashSpeed(hashesPerSecond));
    }
}
