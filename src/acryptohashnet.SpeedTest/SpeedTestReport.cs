using System;
using System.Collections.Generic;

namespace acryptohashnet.SpeedTest;

internal readonly record struct InputSizeSpeedReport(long InputSize, double BytesPerSecond, double HashesPerSecond);

internal readonly record struct AlgorithmSpeedReport(string AlgorithmName, Exception? Error, IReadOnlyList<InputSizeSpeedReport> Records);

internal static class SpeedTestReport
{
    public static AlgorithmSpeedReport GenerateReport(HashAlgorithmInfo algorithmInfo, long[] inputSizes)
    {
        var records = new List<InputSizeSpeedReport>();

        try
        {
            foreach (var inputSize in inputSizes)
            {
                var measurement = SpeedMeter.MeasureRandomInput(algorithmInfo.Algorithm, inputSize);

                if (measurement.Elapsed <= TimeSpan.Zero)
                {
                    throw new InvalidOperationException("Measurement invalid. Elapsed time less or equal Zero.");
                }

                records.Add(
                    new InputSizeSpeedReport(
                        inputSize,
                        measurement.TotalBytes / measurement.Elapsed.TotalSeconds,
                        measurement.Iterations / measurement.Elapsed.TotalSeconds));
            }

            return new AlgorithmSpeedReport(algorithmInfo.Name, null, records);
        }
        catch (Exception ex)
        {
            return new AlgorithmSpeedReport(algorithmInfo.Name, ex, records);
        }
    }
}
