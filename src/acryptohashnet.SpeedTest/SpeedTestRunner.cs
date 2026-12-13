using System;
using System.Collections.Generic;
using System.CommandLine;
using System.Linq;

namespace acryptohashnet.SpeedTest;

internal static class SpeedTestRunner
{
    public static int Run(long[] inputSizes, string[] hashFilter, HashAlgorithmCatalog catalog, InvocationConfiguration invocationConfiguration)
    {
        WriteEnvironmentHeader(hashFilter, inputSizes, invocationConfiguration);

        var algorithms = catalog.GetFilteredSet(hashFilter).ToArray();

        var speedTestRenderer = new SpeedTestRenderer(algorithms, inputSizes, invocationConfiguration);

        speedTestRenderer.RenderHeader();

        foreach (var algorithmInfo in algorithms)
        {
            var algorithmSpeedReport = SpeedTestReport.GenerateReport(algorithmInfo, inputSizes);
            speedTestRenderer.RenderReport(algorithmSpeedReport);
        }

        speedTestRenderer.RenderFooter();

        return 0;
    }

    private static void WriteEnvironmentHeader(string[] hashFilter, long[] inputSizes, InvocationConfiguration invocationConfiguration)
    {
        invocationConfiguration.Output.WriteLine("CPU: " + EnvironmentInfo.GetCpuInfo());
        invocationConfiguration.Output.WriteLine("Runtime: " + EnvironmentInfo.GetRuntimeInfo());
        invocationConfiguration.Output.WriteLine("Algorithms: " + DataFormatter.FormatHashFilter(hashFilter));
        invocationConfiguration.Output.WriteLine("Inputs: " + DataFormatter.FormatFileSizes(inputSizes, ", "));
        invocationConfiguration.Output.WriteLine();
    }
}
