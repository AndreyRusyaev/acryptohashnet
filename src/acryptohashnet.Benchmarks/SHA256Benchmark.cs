using System.Collections.Generic;

using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Engines;

namespace acryptohashnet.Benchmarks;

[MemoryDiagnoser]
public class SHA256Benchmark
{
    private System.Security.Cryptography.SHA256 cryptoProviderImpl = System.Security.Cryptography.SHA256.Create();

#pragma warning disable SYSLIB0021 // SHA256Managed here is intentional
    private System.Security.Cryptography.SHA256Managed systemManagedImpl = new System.Security.Cryptography.SHA256Managed();
#pragma warning restore SYSLIB0021
    private global::acryptohashnet.Sha2_256 acryptohashnetImpl = new global::acryptohashnet.Sha2_256();

    [ParamsSource(nameof(InputSource))]
    public byte[] Input { get; set; }

    public IEnumerable<byte[]> InputSource { get; } = TestSuite.BinaryMessages;

    [Benchmark]
    public byte[] CryptoProviderImpl() => cryptoProviderImpl.ComputeHash(Input);

    [Benchmark]
    public byte[] SystemManagedImpl() => systemManagedImpl.ComputeHash(Input);

    [Benchmark]
    public byte[] AcryptoHashNetImpl() => acryptohashnetImpl.ComputeHash(Input);
}
