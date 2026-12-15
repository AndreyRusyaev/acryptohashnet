using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Security.Cryptography;

namespace acryptohashnet.SpeedTest;

internal record HashAlgorithmInfo(string Name, HashAlgorithm Algorithm);

internal sealed class HashAlgorithmCatalog : IDisposable
{
    private readonly Dictionary<string, HashAlgorithmInfo> data;

    public HashAlgorithmCatalog()
    {
        data = All().ToDictionary(x => x.Name, StringComparer.OrdinalIgnoreCase);
    }

    public IEnumerable<string> Names => data.Keys;

    public bool TryGet(string name, [NotNullWhen(returnValue: true)] out HashAlgorithm? hashAlgorithm)
    {
        if (!data.TryGetValue(name, out var hashAlgorithmInfo))
        {
            hashAlgorithm = null;
            return false;
        }

        hashAlgorithm = hashAlgorithmInfo.Algorithm;
        return true;
    }

    public IEnumerable<HashAlgorithmInfo> GetFilteredSet(string[] hashFilter)
    {
        if (hashFilter.Length == 0)
        {
            foreach (var hashAlgorithmInfo in data.Values)
            {
                yield return hashAlgorithmInfo;
            }

            yield break;
        }

        foreach (var algorithm in hashFilter)
        {
            if (data.TryGetValue(algorithm, out var hashAlgorithmInfo))
            {
                yield return hashAlgorithmInfo;
            }
        }
    }

    public void Dispose()
    {
        foreach (var hashAlgorithmInfo in data.Values)
        {
            hashAlgorithmInfo.Algorithm.Dispose();
        }
    }

    private static IEnumerable<HashAlgorithmInfo> All()
    {
        // MD family
        yield return new HashAlgorithmInfo("MD2", new MD2());
        yield return new HashAlgorithmInfo("MD4", new MD4());
        yield return new HashAlgorithmInfo("MD5", new MD5());

        // SHA family
        yield return new HashAlgorithmInfo("SHA0", new SHA0());
        yield return new HashAlgorithmInfo("SHA1", new SHA1());

        // SHA2 family
        yield return new HashAlgorithmInfo("Sha2_224", new Sha2_224());
        yield return new HashAlgorithmInfo("Sha2_256", new Sha2_256());
        yield return new HashAlgorithmInfo("Sha2_384", new Sha2_384());
        yield return new HashAlgorithmInfo("Sha2_512", new Sha2_512());

        // SHA3 family
        yield return new HashAlgorithmInfo("Sha3_224", new Sha3_224());
        yield return new HashAlgorithmInfo("Sha3_256", new Sha3_256());
        yield return new HashAlgorithmInfo("Sha3_384", new Sha3_384());
        yield return new HashAlgorithmInfo("Sha3_512", new Sha3_512());

        // Keccak family
        yield return new HashAlgorithmInfo("Keccak224", new Keccak224());
        yield return new HashAlgorithmInfo("Keccak256", new Keccak256());
        yield return new HashAlgorithmInfo("Keccak384", new Keccak384());
        yield return new HashAlgorithmInfo("Keccak512", new Keccak512());

        // RIPEMD family
        yield return new HashAlgorithmInfo("RIPEMD128", new RIPEMD128());
        yield return new HashAlgorithmInfo("RIPEMD160", new RIPEMD160());

        // Haval family (default pass count)
        yield return new HashAlgorithmInfo("Haval128", new Haval128());
        yield return new HashAlgorithmInfo("Haval160", new Haval160());
        yield return new HashAlgorithmInfo("Haval192", new Haval192());
        yield return new HashAlgorithmInfo("Haval224", new Haval224());
        yield return new HashAlgorithmInfo("Haval256", new Haval256());

        // Snefru family
        yield return new HashAlgorithmInfo("Snefru", new Snefru());
        yield return new HashAlgorithmInfo("Snefru256", new Snefru256());

        // Tiger family
        yield return new HashAlgorithmInfo("Tiger", new Tiger());
        yield return new HashAlgorithmInfo("Tiger2", new Tiger2());

        // Blake family
        yield return new HashAlgorithmInfo("Blake2s", new Blake2s());
        yield return new HashAlgorithmInfo("Blake2b", new Blake2b());

        // BCL implementations
        yield return new HashAlgorithmInfo("bcl.MD5", System.Security.Cryptography.MD5.Create());
        yield return new HashAlgorithmInfo("bcl.SHA1", System.Security.Cryptography.SHA1.Create());
        yield return new HashAlgorithmInfo("bcl.SHA256", System.Security.Cryptography.SHA256.Create());
        yield return new HashAlgorithmInfo("bcl.SHA384", System.Security.Cryptography.SHA384.Create());
        yield return new HashAlgorithmInfo("bcl.SHA512", System.Security.Cryptography.SHA512.Create());

        if (SHA3_256.IsSupported)
        {
            yield return new HashAlgorithmInfo("bcl.SHA3_256", SHA3_256.Create());
        }

        if (SHA3_384.IsSupported)
        {
            yield return new HashAlgorithmInfo("bcl.SHA3_384", SHA3_384.Create());
        }

        if (SHA3_512.IsSupported)
        {
            yield return new HashAlgorithmInfo("bcl.SHA3_512", SHA3_512.Create());
        }
    }
}
