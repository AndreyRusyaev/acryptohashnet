using System;
using System.Collections.Generic;
using System.CommandLine;

namespace acryptohashnet.SpeedTest;

internal static class TableFormatter
{
    private const int DataColumnPadding = 2;

    public static void PrintRow(IReadOnlyList<string> cells, IReadOnlyList<int> columnWidths, InvocationConfiguration invocationConfiguration)
    {
        invocationConfiguration.Output.Write("| ");
        invocationConfiguration.Output.Write(cells[0].PadRight(columnWidths[0]));
        invocationConfiguration.Output.Write(" |");
        for (int ii = 1; ii < cells.Count; ii += 1)
        {
            invocationConfiguration.Output.Write($" {cells[ii].PadLeft(columnWidths[ii] + DataColumnPadding)} |");
        }

        invocationConfiguration.Output.WriteLine();
    }

    public static void PrintSeparator(IReadOnlyList<int> columnWidths, InvocationConfiguration invocationConfiguration)
    {
        invocationConfiguration.Output.Write("| ");
        invocationConfiguration.Output.Write(new string('-', columnWidths[0]));
        invocationConfiguration.Output.Write(" |");
        for (int ii = 1; ii < columnWidths.Count; ii += 1)
        {
            invocationConfiguration.Output.Write($" {new string('-', columnWidths[ii] + DataColumnPadding)} |");
        }

        invocationConfiguration.Output.WriteLine();
    }

    public static int CalculateColumnWidth(IEnumerable<string> formattedValues, int minWidth)
    {
        var width = minWidth;
        foreach (var value in formattedValues)
        {
            width = Math.Max(width, value.Length);
        }

        return width;
    }
}
