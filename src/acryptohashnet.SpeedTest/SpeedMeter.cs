using System;
using System.Diagnostics;
using System.Security.Cryptography;

namespace acryptohashnet.SpeedTest;

internal static class SpeedMeter
{
    private const int WarmupIterations = 3;

    private static readonly TimeSpan MinimumDuration = TimeSpan.FromMilliseconds(500);

    private const int MinimumIterations = 10;

    public static Measurement MeasureRandomInput(HashAlgorithm algorithm, long inputSize)
    {
        var input = GenerateInput(inputSize);

        for (int iteration = 0; iteration < WarmupIterations; iteration++)
        {
            algorithm.ComputeHash(input);
        }

        var stopwatch = Stopwatch.StartNew();
        long totalBytes = 0;
        int iterations = 0;
        do
        {
            algorithm.ComputeHash(input);
            totalBytes += input.Length;
            iterations++;
        }
        while (stopwatch.Elapsed < MinimumDuration || iterations < MinimumIterations);
        stopwatch.Stop();

        return new Measurement(totalBytes, stopwatch.Elapsed, iterations);
    }

    private static byte[] GenerateInput(long sizeInBytes)
    {
        var input = new byte[sizeInBytes];
        Random.Shared.NextBytes(input);
        return input;
    }

    public record Measurement(long TotalBytes, TimeSpan Elapsed, int Iterations);
}
