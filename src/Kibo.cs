using System.Collections.Generic;

using uniffi.kibo_kms_rest_ffi;

namespace K9o.Kibo;

/// <summary>
/// Zero-Knowledge BYOK/HYOK vault crypto for .NET — <c>Kibo.Encrypt</c> /
/// <c>Kibo.Decrypt</c> run entirely client-side against your own KMS. The
/// platform never sees plaintext or unwrapped keys.
/// </summary>
/// <remarks>
/// ZERO crypto here: every wrap/unwrap, envelope framing, posture-floor
/// enforcement, and KMS round-trip lives in the audited Rust core
/// (<c>kibo-kms-rest-ffi</c>). .NET's P/Invoke calling convention is
/// synchronous, so this calls the core's <c>ZkEncryptBlocking</c> /
/// <c>ZkDecryptBlocking</c> exports (crypto-identical to the async exports the
/// mobile SDKs use). The three <c>ZkFfiUniffiException</c> variants map to the
/// shared <see cref="K9o.KError"/> (consistent with the Python/Ruby/Java server
/// SDKs); codes are passed through from the core, never hardcoded.
/// </remarks>
public static class Kibo
{
    /// <summary>
    /// Encrypt <c>input.plaintext</c> via your own KMS, client-side.
    /// Returns the opaque ZKFE envelope. Throws <see cref="K9o.KError"/> on failure.
    /// </summary>
    /// <remarks>
    /// <c>input.projectId</c> must be the id of the project your client uses. It is bound into the envelope. The core refuses
    /// an <c>encryptionContext</c> key that starts with <c>kibo:</c>. For application data,
    /// <see cref="ClientCore.KiboClientCore"/> is the normal route.
    /// </remarks>
    public static EncryptOutput Encrypt(EncryptInput input)
    {
        try
        {
            return ZkCore.Bound.Encrypt(input);
        }
        catch (ZkFfiUniffiException e)
        {
            throw ToKError(e);
        }
    }

    /// <summary>
    /// Decrypt a ZKFE <c>input.envelope</c>. <c>strategy</c>,
    /// <c>attestationTier</c>, and <c>encryptionContext</c> MUST match the
    /// encrypt-time values (AAD-bound). Throws <see cref="K9o.KError"/> on failure.
    /// </summary>
    /// <remarks>
    /// <c>input.projectId</c> must be the id of the project your client uses, from your own configuration and not from beside
    /// a stored envelope: an envelope sealed for another project does not open.
    /// </remarks>
    public static DecryptOutput Decrypt(DecryptInput input)
    {
        try
        {
            return ZkCore.Bound.Decrypt(input);
        }
        catch (ZkFfiUniffiException e)
        {
            throw ToKError(e);
        }
    }

    private static KError ToKError(ZkFfiUniffiException e) => e switch
    {
        ZkFfiUniffiException.PostureViolation pv => new KError(
            pv.code,
            pv.detail,
            new Dictionary<string, object?>
            {
                ["dimension"] = pv.dimension,
                ["requested"] = pv.requested,
                ["declared"] = pv.declared,
            },
            null, null, null),
        ZkFfiUniffiException.Platform pl => new KError(pl.code, pl.detail),
        // Customer's own KMS failed — no K9O_* code (upstream failures carry no K9O_* code).
        ZkFfiUniffiException.UpstreamKms uk => new KError("UPSTREAM_KMS_ERROR", uk.detail),
        _ => new KError("KIBO_FFI_ERROR", e.Message),
    };
}
