namespace acryptohashnet.SpeedTest;

internal static class CliErrorMessages
{
    public static string AtLeastOnInputSizeRequired => "At least one input size is required.";

    public static string InvalidInputSize(string inputSizeToken) =>
        $"Invalid input size: '{inputSizeToken}'. Expected a number with an optional B, KiB, MiB, or GiB unit.";

    public static string TooLargeInputSize(string inputSizeToken, long maxInputSize) =>
        $"Input size '{inputSizeToken}' is too large. Max allowed input size: {DataFormatter.FormatFileSize(maxInputSize)}.";

    public static string UnrecognizedAlgorithmsDetected(string[] unrecognizedAlgorithmNames, string[] availableAlgorithmNames) =>
        $"Unknown hash algorithms: {string.Join(", ", unrecognizedAlgorithmNames)}. Available algorithms: {string.Join(", ", availableAlgorithmNames)}";
}
