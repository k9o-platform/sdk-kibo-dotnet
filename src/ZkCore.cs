using System.Collections.Generic;

using uniffi.kibo_kms_rest_ffi;

namespace K9o.Kibo;

/// <summary>The part of the bound core that <see cref="Kibo"/> uses. It refuses a call before the core is reached when the
/// input names no project, or when the core does not declare that it binds the project.</summary>
internal sealed class ZkCore
{
    /// <summary>What a core lists in <c>core_capabilities</c> when it binds the project id. The one place this name is written.</summary>
    internal const string ProjectIdCapability = "zk_project_id";

    /// <summary>The refusal of a core that does not list it.</summary>
    internal const string ProjectBindingUnsupportedCode = "K9O_CRYPTO_PROJECT_BINDING_UNSUPPORTED";

    private readonly Func<IReadOnlyList<string>> _capabilities;
    private readonly Func<EncryptInput, EncryptOutput> _encrypt;
    private readonly Func<DecryptInput, DecryptOutput> _decrypt;
    private volatile bool _bindsProject; // set once this core was seen to list the capability; a refusal is not kept

    internal ZkCore(Func<IReadOnlyList<string>> capabilities, Func<EncryptInput, EncryptOutput> encrypt, Func<DecryptInput, DecryptOutput> decrypt)
    {
        _capabilities = capabilities;
        _encrypt = encrypt;
        _decrypt = decrypt;
    }

    internal static readonly ZkCore Bound = new(
        () => KiboKmsRestFfiMethods.CoreCapabilities(), i => KiboKmsRestFfiMethods.ZkEncryptBlocking(i), i => KiboKmsRestFfiMethods.ZkDecryptBlocking(i));

    internal EncryptOutput Encrypt(EncryptInput input)
    {
        RequireProjectId(input.projectId);
        RequireProjectBinding();
        return _encrypt(input);
    }

    internal DecryptOutput Decrypt(DecryptInput input)
    {
        RequireProjectId(input.projectId);
        RequireProjectBinding();
        return _decrypt(input);
    }

    // Only an empty id is refused here; the format of the id is the core's rule.
    private static void RequireProjectId(string? id)
    {
        if (string.IsNullOrEmpty(id))
            throw new KError("K9O_INVALID_FIELD_VALUE", "projectId is required: a non-empty string, the id of the project this client uses",
                new Dictionary<string, object?> { ["field"] = "projectId" }, null, null, null);
    }

    private void RequireProjectBinding()
    {
        if (_bindsProject) return;
        IReadOnlyList<string> listed;
        try { listed = _capabilities(); }
        // The binding compares itself with the library when it loads. A library of another bundle ends here.
        catch (TypeInitializationException e) when (e.InnerException is UniffiContractChecksumException or UniffiContractVersionException)
        {
            throw Unbound("the Kibo core is of another version than this package and cannot be asked whether it binds projectId");
        }
        if (!listed.Contains(ProjectIdCapability))
            throw Unbound("the Kibo core does not declare that it binds projectId");
        _bindsProject = true;
    }

    private static KError Unbound(string message) => new(ProjectBindingUnsupportedCode, message + "; nothing was sent",
        new Dictionary<string, object?>(), "Use a build of K9o.Kibo that ships zk-bundle-v2.18.0 or later.", null, null);
}
