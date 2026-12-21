using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using NativeNCA.Core.Crypto;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;

namespace NativeNCA.Tests;

public class GostOracleTests
{
    // CMS signed by НУЦ РК with Kalkan (NCALayer update manifest). This is the ground truth
    // that pins down curve, hash and byte-order conventions of СТ РК ГОСТ Р 34.10-2015.
    private static byte[] Manifest => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "TestData", "ncalayer_manifest.p7s"));

    [Fact]
    public void Real_NCA_Gost2015_signature_verifies()
    {
        var result = CmsVerifier.Verify(Manifest);
        Assert.True(result.IsValid, result.Error);
        Assert.Contains("NCALayer", result.Signer!.SubjectDN.ToString());
    }

    [Fact]
    public void Tampered_NCA_signature_is_rejected()
    {
        var cms = Manifest;
        // Flip one byte of the embedded content (JSON text near the start)
        int idx = Encoding.ASCII.GetString(cms).IndexOf("ncalayer", StringComparison.Ordinal);
        cms[idx] ^= 0x20;
        Assert.False(CmsVerifier.Verify(cms).IsValid);
    }

    [Fact]
    public void Certificate_info_reads_NCA_certificate()
    {
        var sd = SignedData.GetInstance(Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(Asn1Object.FromByteArray(Manifest)).Content);
        var cert = new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(sd.Certificates[0].GetEncoded());
        var info = CertificateInfo.From(cert);

        Assert.Equal(CertificateInfo.GostAlgorithm, info.Algorithm);
        Assert.Equal("000740000728", info.Bin);
        Assert.Equal("NCALayer", info.CommonName);
    }

    [Fact]
    public void CoSigning_real_NCA_manifest_preserves_original_signature_and_timestamp()
    {
        var key = SigningKey.Load(TestKeys.CreateGostPfx(), TestKeys.Password);
        byte[] coSigned = CmsSigner.Sign(key, Manifest, attached: true);

        var sd = SignedData.GetInstance(Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(Asn1Object.FromByteArray(coSigned)).Content);
        Assert.Equal(2, sd.SignerInfos.Count);
        Assert.Equal(2, sd.Certificates.Count);

        var origSd = SignedData.GetInstance(Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(Asn1Object.FromByteArray(Manifest)).Content);
        Assert.Equal(
            ((Asn1OctetString)origSd.EncapContentInfo.Content).GetOctets(),
            ((Asn1OctetString)sd.EncapContentInfo.Content).GetOctets());

        var results = CmsVerifier.VerifyAll(coSigned);
        Assert.Equal(2, results.Count);
        Assert.All(results, r => Assert.True(r.IsValid, r.Error));
        Assert.Contains(results, r => r.Signer!.SubjectDN.ToString().Contains("NCALayer", StringComparison.Ordinal) && r.TimestampTime != null);
        Assert.Contains(results, r => CertificateInfo.From(r.Signer!).Bin == "180340012345");
    }

    [Fact]
    public void CoSigning_detached_does_not_unwrap_existing_cms()
    {
        var key = SigningKey.Load(TestKeys.CreateGostPfx(), TestKeys.Password);
        byte[] signed = CmsSigner.Sign(key, Manifest, attached: false);

        var sd = SignedData.GetInstance(Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(Asn1Object.FromByteArray(signed)).Content);
        Assert.Single(sd.SignerInfos);
        Assert.Null(sd.EncapContentInfo.Content);
        Assert.True(CmsVerifier.Verify(signed, Manifest).IsValid);
    }

    [Fact]
    public async Task CoSigning_with_timestamp_stamps_only_target_signer_and_preserves_existing()
    {
        var key = SigningKey.Load(TestKeys.CreateGostPfx(), TestKeys.Password);
        byte[] coSigned = CmsSigner.Sign(key, Manifest, attached: true);
        byte[] stamped = await CmsSigner.AddTimestampAsync(coSigned, new TestTimestampAuthority(), targetSigner: key.Certificate);

        var origSd = SignedData.GetInstance(Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(Asn1Object.FromByteArray(Manifest)).Content);
        var origSigner = Org.BouncyCastle.Asn1.Cms.SignerInfo.GetInstance(origSd.SignerInfos[0]);

        var sd = SignedData.GetInstance(Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(Asn1Object.FromByteArray(stamped)).Content);
        Assert.Equal(2, sd.SignerInfos.Count);

        var ncaSigner = sd.SignerInfos.Cast<Asn1Encodable>()
            .Select(Org.BouncyCastle.Asn1.Cms.SignerInfo.GetInstance)
            .Single(si => si.Signature.GetOctets().AsSpan().SequenceEqual(origSigner.Signature.GetOctets()));
        Assert.Equal(origSigner.UnsignedAttrs.GetEncoded(Asn1Encodable.Der), ncaSigner.UnsignedAttrs.GetEncoded(Asn1Encodable.Der));

        var results = CmsVerifier.VerifyAll(stamped);
        Assert.Equal(2, results.Count);
        Assert.All(results, r =>
        {
            Assert.True(r.IsValid, r.Error);
            Assert.NotNull(r.TimestampTime);
        });
    }

    [Fact]
    public async Task AddTimestampAsync_throws_when_target_signer_not_found()
    {
        var otherKey = SigningKey.Load(TestKeys.CreateRsaPfx(), TestKeys.Password);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            CmsSigner.AddTimestampAsync(Manifest, new TestTimestampAuthority(), targetSigner: otherKey.Certificate));
    }

    [Fact]
    public async Task CoSigning_same_certificate_with_timestamp_stamps_new_signer_without_duplicating_old()
    {
        var key = SigningKey.Load(TestKeys.CreateGostPfx(), TestKeys.Password);
        var tsa = new TestTimestampAuthority();

        byte[] first = CmsSigner.Sign(key, Encoding.UTF8.GetBytes("document"), attached: true);
        byte[] firstStamped = await CmsSigner.AddTimestampAsync(first, tsa, targetSigner: key.Certificate);

        byte[] second = CmsSigner.Sign(key, firstStamped, attached: true);
        byte[] secondStamped = await CmsSigner.AddTimestampAsync(second, tsa, targetSigner: key.Certificate);

        var sd = SignedData.GetInstance(Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(Asn1Object.FromByteArray(secondStamped)).Content);
        Assert.Equal(2, sd.SignerInfos.Count);
        Assert.Single(sd.Certificates);

        foreach (var siObj in sd.SignerInfos)
        {
            var si = Org.BouncyCastle.Asn1.Cms.SignerInfo.GetInstance(siObj);
            int tsCount = si.UnsignedAttrs.Cast<Asn1Encodable>()
                .Select(Org.BouncyCastle.Asn1.Cms.Attribute.GetInstance)
                .Count(a => a.AttrType.Equals(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.IdAASignatureTimeStampToken));
            Assert.Equal(1, tsCount);
        }

        var results = CmsVerifier.VerifyAll(secondStamped);
        Assert.Equal(2, results.Count);
        Assert.All(results, r =>
        {
            Assert.True(r.IsValid, r.Error);
            Assert.NotNull(r.TimestampTime);
        });
    }

    [Fact]
    public void CoSigning_mixed_gost_and_rsa_verifies_all_and_detects_tampered_signer()
    {
        var gostKey = SigningKey.Load(TestKeys.CreateGostPfx(), TestKeys.Password);
        var rsaKey = SigningKey.Load(TestKeys.CreateRsaPfx(), TestKeys.Password);

        byte[] gostCms = CmsSigner.Sign(gostKey, Encoding.UTF8.GetBytes("mixed signers"), attached: true);
        byte[] coSigned = CmsSigner.Sign(rsaKey, gostCms, attached: true);

        var sd = SignedData.GetInstance(Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(Asn1Object.FromByteArray(coSigned)).Content);
        Assert.Equal(2, sd.DigestAlgorithms.Count);
        Assert.Equal(2, sd.Certificates.Count);
        Assert.Equal(2, sd.SignerInfos.Count);

        var results = CmsVerifier.VerifyAll(coSigned);
        Assert.Equal(2, results.Count);
        Assert.All(results, r => Assert.True(r.IsValid, r.Error));

        // Tamper with the first SignerInfo's signature bytes and ensure VerifyAll catches it.
        var origFirst = Org.BouncyCastle.Asn1.Cms.SignerInfo.GetInstance(sd.SignerInfos[0]);
        byte[] badSig = origFirst.Signature.GetOctets();
        badSig[0] ^= 0xFF;
        var tamperedFirst = new Org.BouncyCastle.Asn1.Cms.SignerInfo(
            origFirst.SignerID, origFirst.DigestAlgorithm, origFirst.SignedAttrs,
            origFirst.SignatureAlgorithm, new DerOctetString(badSig), origFirst.UnsignedAttrs);
        var tamperedSd = new SignedData(
            sd.DigestAlgorithms, sd.EncapContentInfo, sd.Certificates, sd.CRLs,
            new DerSet(new Asn1EncodableVector { tamperedFirst, sd.SignerInfos[1] }));
        byte[] tamperedCms = new Org.BouncyCastle.Asn1.Cms.ContentInfo(
            Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.SignedData, tamperedSd).GetEncoded(Asn1Encodable.Der);

        var tamperedResults = CmsVerifier.VerifyAll(tamperedCms);
        Assert.Equal(2, tamperedResults.Count);
        Assert.Equal(1, tamperedResults.Count(r => r.IsValid));
        Assert.Equal(1, tamperedResults.Count(r => !r.IsValid));
    }
}

public class GostKeyTests
{
    [Fact]
    public void Loads_nca_style_gost_pfx_and_parses_subject()
    {
        var key = SigningKey.Load(TestKeys.CreateGostPfx(), TestKeys.Password);
        Assert.Equal(KeyAlgorithmKind.Gost2015, key.Kind);

        var info = CertificateInfo.From(key.Certificate);
        Assert.Equal("900101300123", info.Iin);
        Assert.Equal("180340012345", info.Bin);
        Assert.Equal("ТЕСТОВ ТЕСТ ТЕСТОВИЧ", info.FullName);
        Assert.Equal("BOTH", info.Usage);
    }

    [Fact]
    public void Wrong_password_is_reported()
    {
        Assert.Throws<WrongPasswordException>(() => SigningKey.Load(TestKeys.CreateGostPfx(), "wrong"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Cms_roundtrip(bool attached)
    {
        var key = SigningKey.Load(TestKeys.CreateGostPfx(), TestKeys.Password);
        byte[] data = Encoding.UTF8.GetBytes("Документ для подписи");

        byte[] cms = CmsSigner.Sign(key, data, attached);

        var result = CmsVerifier.Verify(cms, attached ? null : data);
        Assert.True(result.IsValid, result.Error);
        Assert.False(CmsVerifier.Verify(cms, Encoding.UTF8.GetBytes("другой документ")).IsValid && !attached);
    }

    [Fact]
    public void Cms_over_precomputed_digest()
    {
        var key = SigningKey.Load(TestKeys.CreateGostPfx(), TestKeys.Password);
        byte[] data = Encoding.UTF8.GetBytes("data");

        byte[] cms = CmsSigner.SignDigest(key, Gost2015.Hash(data));

        Assert.True(CmsVerifier.Verify(cms, data).IsValid);
    }

    [Fact]
    public void XmlDsig_roundtrip_and_tamper_detection()
    {
        var key = SigningKey.Load(TestKeys.CreateGostPfx(), TestKeys.Password);
        const string xml = "<root xmlns:a=\"urn:a\"><a:item id=\"1\">Сумма 100</a:item><!-- comment --></root>";

        string signed = XmlDsigSigner.Sign(key, xml);

        Assert.Contains(KzOids.XmlGost2015Signature, signed);
        Assert.True(XmlDsigSigner.Verify(signed, out _));
        Assert.False(XmlDsigSigner.Verify(signed.Replace("Сумма 100", "Сумма 900"), out _));
    }

    [Fact]
    public void XmlDsig_into_nested_parent()
    {
        var key = SigningKey.Load(TestKeys.CreateGostPfx(), TestKeys.Password);
        const string xml = "<root xmlns=\"urn:default\"><body xmlns:x=\"urn:x\"><x:data>1</x:data></body><sig/></root>";

        string signed = XmlDsigSigner.Sign(key, xml, signatureParentXPath: "/*[local-name()='root']/*[local-name()='sig']");

        Assert.True(XmlDsigSigner.Verify(signed, out _));
    }

    [Fact]
    public void XmlDsig_emits_ds_prefix_for_ncalayer_compatibility()
    {
        var key = SigningKey.Load(TestKeys.CreateGostPfx(), TestKeys.Password);
        string signed = XmlDsigSigner.Sign(key, "<root><data>test</data></root>");

        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(signed);

        // Non-namespace-aware search as performed by legacy Java backends (e.g. nca.pki.gov.kz)
        var sigList = doc.GetElementsByTagName("ds:Signature");
        Assert.Equal(1, sigList.Count);

        var certList = doc.GetElementsByTagName("ds:X509Certificate");
        Assert.Equal(1, certList.Count);

        var sig = (XmlElement)sigList[0]!;
        Assert.Equal(SignedXml.XmlDsigNamespaceUrl, sig.GetAttribute("xmlns:ds"));

        // All XMLDSig elements must carry the ds: prefix
        string[] requiredPrefixElements =
        [
            "ds:Signature",
            "ds:SignedInfo",
            "ds:CanonicalizationMethod",
            "ds:SignatureMethod",
            "ds:Reference",
            "ds:Transforms",
            "ds:Transform",
            "ds:DigestMethod",
            "ds:DigestValue",
            "ds:SignatureValue",
            "ds:KeyInfo",
            "ds:X509Data",
            "ds:X509Certificate"
        ];
        foreach (string tagName in requiredPrefixElements)
        {
            Assert.True(doc.GetElementsByTagName(tagName).Count >= 1, $"Missing element with ds: prefix: {tagName}");
        }

        Assert.True(XmlDsigSigner.Verify(signed, out _));
    }
}

public class RsaKeyTests
{
    [Fact]
    public void Cms_roundtrip()
    {
        var key = SigningKey.Load(TestKeys.CreateRsaPfx(), TestKeys.Password);
        Assert.Equal(KeyAlgorithmKind.Rsa, key.Kind);

        byte[] data = Encoding.UTF8.GetBytes("hello");
        Assert.True(CmsVerifier.Verify(CmsSigner.Sign(key, data, attached: true)).IsValid);

        // Independent check with .NET's own CMS implementation
        var cms = new System.Security.Cryptography.Pkcs.SignedCms();
        cms.Decode(CmsSigner.Sign(key, data, attached: true));
        cms.CheckSignature(verifySignatureOnly: true);
    }

    [Fact]
    public void XmlDsig_verifies_with_dotnet_SignedXml()
    {
        var key = SigningKey.Load(TestKeys.CreateRsaPfx(), TestKeys.Password);
        string signed = XmlDsigSigner.Sign(key, "<doc><v>42</v></doc>");

        // Independent verifier: stock .NET SignedXml with the embedded certificate
        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(signed);
        var sx = new SignedXml(doc);
        sx.LoadXml((XmlElement)doc.GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl)[0]!);
        var cert = X509CertificateLoader.LoadCertificate(key.Certificate.GetEncoded());
        Assert.True(sx.CheckSignature(cert, verifySignatureOnly: true));

        // Non-namespace-aware search should also succeed for RSA signatures
        Assert.Equal(1, doc.GetElementsByTagName("ds:Signature").Count);
        Assert.Equal(1, doc.GetElementsByTagName("ds:X509Certificate").Count);
    }
}
