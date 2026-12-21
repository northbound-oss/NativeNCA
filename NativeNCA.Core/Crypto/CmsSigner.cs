using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Ess;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using ContentInfo = Org.BouncyCastle.Asn1.Cms.ContentInfo;
using SignedData = Org.BouncyCastle.Asn1.Cms.SignedData;
using SignerInfo = Org.BouncyCastle.Asn1.Cms.SignerInfo;
using IssuerAndSerialNumber = Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber;
using Time = Org.BouncyCastle.Asn1.Cms.Time;

namespace NativeNCA.Core.Crypto;

/// <summary>
/// Builds CMS SignedData in the same shape as Kalkan/NCALayer: one signer identified by
/// issuer+serial, signed attributes contentType, signingTime, signingCertificateV2, messageDigest,
/// and the signer certificate embedded.
/// </summary>
public static class CmsSigner
{
    public static byte[] Sign(SigningKey key, byte[] data, bool attached)
    {
        if (attached && TryParseAttachedSignedData(data, out var existing, out var contentBytes))
            return CoSign(key, existing, contentBytes);

        byte[] digest = key.Digest(data);
        return Build(key, digest, attached ? data : null);
    }

    /// <summary>Detached signature over an already computed digest (createCAdESFromBase64Hash, basics digested=true).</summary>
    public static byte[] SignDigest(SigningKey key, byte[] digest) => Build(key, digest, null);

    /// <summary>
    /// Turns a CAdES-BES signature into CAdES-T: requests a time-stamp over the signature value and
    /// stores it as the unsigned attribute id-aa-signatureTimeStampToken.
    /// When <paramref name="targetSigner"/> is given, stamps that signer's SignerInfo and preserves all other signers.
    /// </summary>
    public static async Task<byte[]> AddTimestampAsync(byte[] cms, ITimestampProvider tsa, CancellationToken ct = default,
        X509Certificate? targetSigner = null)
    {
        var contentInfo = ContentInfo.GetInstance(Asn1Object.FromByteArray(cms));
        var signedData = SignedData.GetInstance(contentInfo.Content);

        int targetIndex = FindSignerIndex(signedData.SignerInfos, targetSigner);
        var signerInfo = SignerInfo.GetInstance(signedData.SignerInfos[targetIndex]);

        byte[] token = await tsa.GetTokenAsync(signerInfo.Signature.GetOctets(), ct);

        var unsignedVec = new Asn1EncodableVector();
        if (signerInfo.UnsignedAttrs != null)
        {
            foreach (var existingAttr in signerInfo.UnsignedAttrs)
                unsignedVec.Add(existingAttr);
        }
        unsignedVec.Add(new Attribute(
            PkcsObjectIdentifiers.IdAASignatureTimeStampToken,
            new DerSet(Asn1Object.FromByteArray(token))));

        var stamped = new SignerInfo(signerInfo.SignerID, signerInfo.DigestAlgorithm, signerInfo.SignedAttrs,
            signerInfo.SignatureAlgorithm, signerInfo.Signature, new DerSet(unsignedVec));

        var signerInfosVec = new Asn1EncodableVector();
        for (int i = 0; i < signedData.SignerInfos.Count; i++)
            signerInfosVec.Add(i == targetIndex ? stamped : signedData.SignerInfos[i]);

        var newSignedData = new SignedData(signedData.DigestAlgorithms, signedData.EncapContentInfo,
            signedData.Certificates, signedData.CRLs, new DerSet(signerInfosVec));

        return new ContentInfo(PkcsObjectIdentifiers.SignedData, newSignedData).GetEncoded(Asn1Encodable.Der);
    }

    private static bool TryParseAttachedSignedData(byte[] data, out SignedData signedData, out byte[] contentBytes)
    {
        signedData = null!;
        contentBytes = null!;

        if (data.Length == 0 || data[0] != 0x30)
            return false;

        try
        {
            using var asn1 = new Asn1InputStream(data);
            var obj = asn1.ReadObject();
            if (obj == null)
                return false;

            var contentInfo = ContentInfo.GetInstance(obj);
            if (!PkcsObjectIdentifiers.SignedData.Equals(contentInfo.ContentType))
                return false;

            if (asn1.ReadObject() != null)
                return false;

            var sd = SignedData.GetInstance(contentInfo.Content);
            if (sd.SignerInfos.Count == 0 || sd.EncapContentInfo.Content is not Asn1OctetString octets)
                return false;

            signedData = sd;
            contentBytes = octets.GetOctets();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static byte[] CoSign(SigningKey key, SignedData existing, byte[] contentBytes)
    {
        var cert = key.Certificate;
        var contentType = existing.EncapContentInfo.ContentType ?? PkcsObjectIdentifiers.Data;
        byte[] digest = key.Digest(contentBytes);
        var signerInfo = CreateSignerInfo(key, contentType, digest);

        // Merge digest algorithms without duplicates.
        var digestAlgsVec = new Asn1EncodableVector();
        var seenAlgs = new HashSet<string>(StringComparer.Ordinal);
        foreach (var alg in existing.DigestAlgorithms)
        {
            string encoded = Convert.ToBase64String(alg.GetEncoded(Asn1Encodable.Der));
            if (seenAlgs.Add(encoded))
                digestAlgsVec.Add(alg);
        }
        string newAlgEncoded = Convert.ToBase64String(key.DigestAlgorithm.GetEncoded(Asn1Encodable.Der));
        if (seenAlgs.Add(newAlgEncoded))
            digestAlgsVec.Add(key.DigestAlgorithm);

        // Merge certificates without duplicates.
        var certsVec = new Asn1EncodableVector();
        var seenCerts = new HashSet<string>(StringComparer.Ordinal);
        if (existing.Certificates != null)
        {
            foreach (var existingCert in existing.Certificates)
            {
                string encoded = Convert.ToBase64String(existingCert.GetEncoded(Asn1Encodable.Der));
                if (seenCerts.Add(encoded))
                    certsVec.Add(existingCert);
            }
        }
        string newCertEncoded = Convert.ToBase64String(cert.CertificateStructure.GetEncoded(Asn1Encodable.Der));
        if (seenCerts.Add(newCertEncoded))
            certsVec.Add(cert.CertificateStructure);

        // Preserve all existing SignerInfos and append the new signer.
        var signerInfosVec = new Asn1EncodableVector();
        foreach (var existingSigner in existing.SignerInfos)
            signerInfosVec.Add(existingSigner);
        signerInfosVec.Add(signerInfo);

        var newSignedData = new SignedData(
            new DerSet(digestAlgsVec),
            existing.EncapContentInfo,
            new DerSet(certsVec),
            existing.CRLs,
            new DerSet(signerInfosVec));

        return new ContentInfo(PkcsObjectIdentifiers.SignedData, newSignedData).GetEncoded(Asn1Encodable.Der);
    }

    private static int FindSignerIndex(Asn1Set signerInfos, X509Certificate? targetSigner)
    {
        if (targetSigner == null)
            return 0;

        int found = -1;
        for (int i = 0; i < signerInfos.Count; i++)
        {
            var si = SignerInfo.GetInstance(signerInfos[i]);
            if (si.SignerID.ID is IssuerAndSerialNumber isn &&
                isn.SerialNumber.Value.Equals(targetSigner.SerialNumber) &&
                isn.Issuer.Equivalent(targetSigner.IssuerDN))
            {
                if (!HasTimestampAttribute(si))
                    return i;

                found = i;
            }
        }

        return found >= 0 ? found : throw new InvalidOperationException("Target signer not found in CMS SignedData.");
    }

    private static bool HasTimestampAttribute(SignerInfo signerInfo)
    {
        if (signerInfo.UnsignedAttrs == null)
            return false;

        foreach (var attrObj in signerInfo.UnsignedAttrs)
        {
            if (Org.BouncyCastle.Asn1.Cms.Attribute.GetInstance(attrObj).AttrType.Equals(PkcsObjectIdentifiers.IdAASignatureTimeStampToken))
                return true;
        }

        return false;
    }

    private static SignerInfo CreateSignerInfo(SigningKey key, DerObjectIdentifier contentType, byte[] messageDigest)
    {
        var cert = key.Certificate;

        var signedAttrs = new DerSet(new Asn1EncodableVector
        {
            new Attribute(CmsAttributes.ContentType, new DerSet(contentType)),
            new Attribute(CmsAttributes.SigningTime, new DerSet(new Time(DateTime.UtcNow))),
            new Attribute(PkcsObjectIdentifiers.IdAASigningCertificateV2,
                new DerSet(new SigningCertificateV2(new[] { new EssCertIDv2(SHA256.HashData(cert.GetEncoded())) }))),
            new Attribute(CmsAttributes.MessageDigest, new DerSet(new DerOctetString(messageDigest)))
        });

        byte[] signature = key.Sign(signedAttrs.GetEncoded(Asn1Encodable.Der));

        return new SignerInfo(
            new SignerIdentifier(new IssuerAndSerialNumber(cert.IssuerDN, new DerInteger(cert.SerialNumber))),
            key.DigestAlgorithm,
            signedAttrs,
            key.SignatureAlgorithm,
            new DerOctetString(signature),
            null);
    }

    private static byte[] Build(SigningKey key, byte[] messageDigest, byte[]? encapsulatedContent)
    {
        var cert = key.Certificate;
        var signerInfo = CreateSignerInfo(key, PkcsObjectIdentifiers.Data, messageDigest);

        var signedData = new SignedData(
            new DerSet(key.DigestAlgorithm),
            new ContentInfo(PkcsObjectIdentifiers.Data, encapsulatedContent != null ? new DerOctetString(encapsulatedContent) : null),
            new DerSet(cert.CertificateStructure),
            null,
            new DerSet(signerInfo));

        return new ContentInfo(PkcsObjectIdentifiers.SignedData, signedData).GetEncoded(Asn1Encodable.Der);
    }
}

/// <summary>Result of verifying a CMS signature.</summary>
public sealed record CmsVerificationResult(bool IsValid, X509Certificate? Signer, string? Error, DateTime? TimestampTime = null);

/// <summary>
/// CMS verification for GOST 2015 and RSA. Used for self-checks after signing and for tests.
/// Does not validate the certificate chain or revocation.
/// </summary>
public static class CmsVerifier
{
    public static CmsVerificationResult Verify(byte[] cms, byte[]? detachedContent = null) =>
        VerifySigner(cms, 0, detachedContent);

    public static IReadOnlyList<CmsVerificationResult> VerifyAll(byte[] cms, byte[]? detachedContent = null)
    {
        try
        {
            var contentInfo = ContentInfo.GetInstance(Asn1Object.FromByteArray(cms));
            var signedData = SignedData.GetInstance(contentInfo.Content);
            var results = new List<CmsVerificationResult>(signedData.SignerInfos.Count);
            for (int i = 0; i < signedData.SignerInfos.Count; i++)
                results.Add(VerifySigner(cms, i, detachedContent));
            return results;
        }
        catch (Exception ex)
        {
            return new[] { new CmsVerificationResult(false, null, ex.Message) };
        }
    }

    private static CmsVerificationResult VerifySigner(byte[] cms, int signerIndex, byte[]? detachedContent = null)
    {
        try
        {
            var contentInfo = ContentInfo.GetInstance(Asn1Object.FromByteArray(cms));
            var signedData = SignedData.GetInstance(contentInfo.Content);

            byte[]? content = (signedData.EncapContentInfo.Content as Asn1OctetString)?.GetOctets() ?? detachedContent;

            var parser = new X509CertificateParser();
            var certs = signedData.Certificates?.Cast<Asn1Encodable>()
                .Select(c => parser.ReadCertificate(c.GetEncoded())).ToList() ?? new List<X509Certificate>();

            var signerInfo = SignerInfo.GetInstance(signedData.SignerInfos[signerIndex]);
            if (signerInfo.SignerID.ID is not IssuerAndSerialNumber isn)
                return new(false, null, "Unsupported signer identifier");

            var signer = certs.FirstOrDefault(c => c.SerialNumber.Equals(isn.SerialNumber.Value) && c.IssuerDN.Equivalent(isn.Issuer));
            if (signer == null) return new(false, null, "Signer certificate not found");

            string sigAlg = signerInfo.SignatureAlgorithm.Algorithm.Id;
            Func<byte[], byte[]> hash = sigAlg == KzOids.Gost2015Signature512 ? Gost2015.Hash : SHA256.HashData;
            byte[] signature = signerInfo.Signature.GetOctets();

            byte[] signedBytes;
            if (signerInfo.SignedAttrs != null)
            {
                byte[]? md = null;
                foreach (var a in signerInfo.SignedAttrs)
                {
                    var attr = Attribute.GetInstance(a);
                    if (attr.AttrType.Equals(CmsAttributes.MessageDigest))
                        md = Asn1OctetString.GetInstance(attr.AttrValues[0]).GetOctets();
                }

                if (md == null) return new(false, signer, "No messageDigest attribute");
                if (content != null && !md.AsSpan().SequenceEqual(hash(content)))
                    return new(false, signer, "Content hash does not match");

                signedBytes = signerInfo.SignedAttrs.GetEncoded(Asn1Encodable.Der);
            }
            else
            {
                if (content == null) return new(false, signer, "No signed content");
                signedBytes = content;
            }

            bool ok = sigAlg switch
            {
                KzOids.Gost2015Signature512 => Gost2015.VerifyDigest(Gost2015.GetPublicKey(signer), Gost2015.Hash(signedBytes), signature),
                _ => VerifyRsa(signer, signedBytes, signature)
            };

            if (!ok) return new(false, signer, "Signature is not valid");

            DateTime? timestamp = null;
            if (signerInfo.UnsignedAttrs != null)
            {
                foreach (var a in signerInfo.UnsignedAttrs)
                {
                    var attr = Attribute.GetInstance(a);
                    if (!attr.AttrType.Equals(PkcsObjectIdentifiers.IdAASignatureTimeStampToken)) continue;

                    if (VerifyTimestamp(attr.AttrValues[0], signature) is not { } time)
                        return new(false, signer, "Time stamp is not valid");
                    timestamp = time;
                }
            }

            return new(true, signer, null, timestamp);
        }
        catch (Exception ex)
        {
            return new(false, null, ex.Message);
        }
    }

    /// <summary>Checks the token's signature and that it covers this signature value.</summary>
    private static DateTime? VerifyTimestamp(Asn1Encodable tokenContentInfo, byte[] signatureValue)
    {
        try
        {
            var token = new Org.BouncyCastle.Tsp.TimeStampToken(
                new Org.BouncyCastle.Cms.CmsSignedData(tokenContentInfo.GetEncoded(Asn1Encodable.Der)));

            var info = token.TimeStampInfo;
            byte[] expected = info.MessageImprintAlgOid == KzOids.Sha256
                ? SHA256.HashData(signatureValue)
                : Gost2015.Hash(signatureValue);
            if (!info.GetMessageImprintDigest().AsSpan().SequenceEqual(expected)) return null;

            var tsaCert = token.GetCertificates().EnumerateMatches(token.SignerID).FirstOrDefault();
            if (tsaCert == null) return null;
            token.Validate(tsaCert);
            return info.GenTime.ToUniversalTime();
        }
        catch
        {
            return null;
        }
    }

    private static bool VerifyRsa(X509Certificate signer, byte[] signedBytes, byte[] signature)
    {
        var verifier = Org.BouncyCastle.Security.SignerUtilities.GetSigner("SHA256WITHRSA");
        verifier.Init(false, signer.GetPublicKey());
        verifier.BlockUpdate(signedBytes, 0, signedBytes.Length);
        return verifier.VerifySignature(signature);
    }
}
