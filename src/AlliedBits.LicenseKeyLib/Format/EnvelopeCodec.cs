// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>The parsed envelope of a key: everything before the body.</summary>
/// <param name="Mode">How the key names its signer.</param>
/// <param name="SuiteId">The suite byte, 1 to 6.</param>
/// <param name="Certificates">The embedded certificates (signer first), slices of the input; empty in referenced mode.</param>
/// <param name="ReferencedId">The 8-byte signer ID in referenced mode; empty otherwise.</param>
/// <param name="BodyStart">The offset of the first body byte.</param>
internal readonly record struct EnvelopeHeader(
    SignerMode Mode,
    byte SuiteId,
    IReadOnlyList<ReadOnlyMemory<byte>> Certificates,
    ReadOnlyMemory<byte> ReferencedId,
    int BodyStart);

/// <summary>Reader of the key envelope (design §5.2 and §5.3) and builder of the signed data.</summary>
internal static class EnvelopeCodec
{
    private const int FixedHeaderLength = 7;

    /// <summary>Reads the header and the signer section; it does not parse certificates and does not know the signature length.</summary>
    public static bool TryReadHeader(ReadOnlyMemory<byte> key, out EnvelopeHeader header, out CodecError error)
    {
        header = default;
        var s = key.Span;
        if (s.Length > FormatConstants.MaxKeyBytes)
        {
            error = new CodecError(LicenseValidationStatus.Malformed, "too-long");
            return false;
        }

        if (s.Length < FixedHeaderLength)
        {
            error = new CodecError(LicenseValidationStatus.Malformed, "truncated");
            return false;
        }

        if (!s[..4].SequenceEqual(FormatConstants.Magic))
        {
            error = new CodecError(LicenseValidationStatus.Malformed, "bad-magic");
            return false;
        }

        if (s[4] != FormatConstants.Version1)
        {
            error = new CodecError(LicenseValidationStatus.UnsupportedFormatVersion, "version-" + s[4]);
            return false;
        }

        var flags = s[5];
        if (flags > 1)
        {
            error = new CodecError(LicenseValidationStatus.Malformed, "envelope-flags");
            return false;
        }

        var mode = (SignerMode)flags;
        var suite = s[6];
        if (suite is 0 or > 6)
        {
            error = new CodecError(LicenseValidationStatus.UnsupportedAlgorithm, "unknown-suite-" + suite);
            return false;
        }

        var pos = FixedHeaderLength;
        if (mode == SignerMode.Referenced)
        {
            if (s.Length - pos < FormatConstants.ReferencedIdLength)
            {
                error = new CodecError(LicenseValidationStatus.Malformed, "truncated");
                return false;
            }

            header = new EnvelopeHeader(mode, suite, [], key.Slice(pos, FormatConstants.ReferencedIdLength), pos + FormatConstants.ReferencedIdLength);
            error = default;
            return true;
        }

        return ReadEmbedded(key, mode, suite, pos, out header, out error);
    }

    /// <summary>Returns the bytes that are signed: the label followed by <paramref name="keyWithoutSignature"/>.</summary>
    public static byte[] SignedData(ReadOnlySpan<byte> keyWithoutSignature)
    {
        var label = FormatConstants.SignatureLabel;
        var result = new byte[label.Length + keyWithoutSignature.Length];
        label.CopyTo(result);
        keyWithoutSignature.CopyTo(result.AsSpan(label.Length));
        return result;
    }

    private static bool ReadEmbedded(ReadOnlyMemory<byte> key, SignerMode mode, byte suite, int pos, out EnvelopeHeader header, out CodecError error)
    {
        header = default;
        var s = key.Span;
        if (pos >= s.Length)
        {
            error = new CodecError(LicenseValidationStatus.Malformed, "truncated");
            return false;
        }

        int count = s[pos++];
        if (count is 0 or > FormatConstants.MaxCertificates)
        {
            error = new CodecError(LicenseValidationStatus.Malformed, "certificate-count");
            return false;
        }

        var certificates = new List<ReadOnlyMemory<byte>>(count);
        for (var i = 0; i < count; i++)
        {
            if (!VarInt.TryRead(s, ref pos, out var length, out var truncated))
            {
                error = new CodecError(LicenseValidationStatus.Malformed, truncated ? "truncated" : "non-canonical-varint");
                return false;
            }

            if (length is 0 or > FormatConstants.MaxCertificateBytes)
            {
                error = new CodecError(LicenseValidationStatus.Malformed, "certificate-length");
                return false;
            }

            if ((ulong)(s.Length - pos) < length)
            {
                error = new CodecError(LicenseValidationStatus.Malformed, "truncated");
                return false;
            }

            certificates.Add(key.Slice(pos, (int)length));
            pos += (int)length;
        }

        header = new EnvelopeHeader(mode, suite, certificates, default, pos);
        error = default;
        return true;
    }
}
