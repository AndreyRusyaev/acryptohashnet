using System;
using System.Linq;
using System.Runtime.InteropServices;
using Hardware.Info;

namespace acryptohashnet.SpeedTest;

internal static class EnvironmentInfo
{
    public static string GetCpuInfo()
    {
        var hardwareInfo = new HardwareInfo();
        hardwareInfo.RefreshCPUList(includePercentProcessorTime: false, includePerformanceCounter: false);

        var cpuList = hardwareInfo.CpuList;
        var name = cpuList.Select(cpu => cpu.Name ?? cpu.Caption ?? cpu.Description)
            .FirstOrDefault(candidate => !string.IsNullOrEmpty(candidate))
            ?? "Unknown";

        // Multi-cluster CPUs (e.g. Apple Silicon) report one entry per cluster, so sum the cores.
        long cores = cpuList.Sum(cpu => cpu.NumberOfCores);
        if (cores == 0)
        {
            cores = Environment.ProcessorCount;
        }

        var clockSpeedInMegahertz = cpuList
            .Select(cpu => cpu.CurrentClockSpeed > 0 ? cpu.CurrentClockSpeed : cpu.MaxClockSpeed)
            .FirstOrDefault(speed => speed > 0);

        var details = $"{RuntimeInformation.OSArchitecture}, {cores} cores";
        if (clockSpeedInMegahertz > 0)
        {
            details += $", {clockSpeedInMegahertz} MHz";
        }

        return $"{name} ({details})";
    }

    public static string GetRuntimeInfo()
    {
        return $"{RuntimeInformation.OSDescription} {RuntimeInformation.OSArchitecture}, {RuntimeInformation.FrameworkDescription}";
    }
}
