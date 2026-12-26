//! The X.509 fields the gateway reads from certificates, replacing
//! x509-parser: a client certificate's subject (mTLS, as text), and an
//! issued certificate's DNS names (subjectAltName), validity and
//! extensions (ACME). The certificates have been verified by rustls, or
//! come from the CA; this reads DER strictly all the same: definite
//! lengths only, every element within its parent, no trailing bytes.
//!
//! The subject is written as x509-parser wrote it, as policies and logs
//! saw it: RDNs joined by ", ", multi-valued ones by " + ", each `type=value`
//! with the type's abbreviation (CN, C, L, ST, O, OU, DC, Email), else its
//! short name in x509-parser's OID registry, else `OID(1.2.3)`; string
//! values as they are, BMPString decoded, other values as upper-case hex.

use std::fmt;

/// Why a certificate could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(&'static str);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid certificate: {}", self.0)
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OID: u8 = 0x06;
const OCTET_STRING: u8 = 0x04;
const BOOLEAN: u8 = 0x01;

/// One DER element: its tag and contents.
#[derive(Clone, Copy)]
struct Element<'a> {
    tag: u8,
    contents: &'a [u8],
}

/// Reads elements one after another.
struct Reader<'a> {
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    fn is_empty(&self) -> bool {
        self.input.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.input.first().copied()
    }

    fn next(&mut self) -> Result<Element<'a>> {
        let (&tag, rest) = self.input.split_first().ok_or(Error("truncated"))?;
        if tag & 0x1F == 0x1F {
            return Err(Error("a high tag number"));
        }
        let (&first, mut rest) = rest.split_first().ok_or(Error("truncated"))?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7F);
            if n == 0 || n > 4 || rest.len() < n {
                return Err(Error("a length that is indefinite or too long"));
            }
            if rest[0] == 0 {
                return Err(Error("a non-minimal DER length"));
            }
            let len = rest[..n]
                .iter()
                .fold(0usize, |l, &b| l << 8 | usize::from(b));
            if len < 0x80 {
                return Err(Error("a non-minimal DER length"));
            }
            rest = &rest[n..];
            len
        };
        if rest.len() < len {
            return Err(Error("an element longer than its parent"));
        }
        let (contents, rest) = rest.split_at(len);
        self.input = rest;
        Ok(Element { tag, contents })
    }

    fn expect(&mut self, tag: u8) -> Result<&'a [u8]> {
        let e = self.next()?;
        if e.tag != tag {
            return Err(Error("an unexpected element"));
        }
        Ok(e.contents)
    }

    /// The next element if it has `tag`.
    fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>> {
        if self.peek_tag() == Some(tag) {
            return self.expect(tag).map(Some);
        }
        Ok(None)
    }

    fn end(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error("trailing data"))
        }
    }
}

/// A certificate's fields the gateway uses.
#[derive(Debug, Clone)]
pub struct Certificate<'a> {
    subject: String,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    /// Each extension's OID (DER contents) and value.
    extensions: Vec<(&'a [u8], &'a [u8])>,
}

/// Read a DER certificate.
pub fn parse(der: &[u8]) -> Result<Certificate<'_>> {
    let mut outer = Reader::new(der);
    let certificate = outer.expect(SEQUENCE)?;
    outer.end()?;
    let mut cert = Reader::new(certificate);
    let tbs = cert.expect(SEQUENCE)?;
    cert.expect(SEQUENCE)?; // signatureAlgorithm
    cert.expect(0x03)?; // signatureValue
    cert.end()?;

    let mut tbs = Reader::new(tbs);
    tbs.optional(0xA0)?; // version
    tbs.expect(0x02)?; // serialNumber
    tbs.expect(SEQUENCE)?; // signature
    tbs.expect(SEQUENCE)?; // issuer
    let mut validity = Reader::new(tbs.expect(SEQUENCE)?);
    let not_before = time(validity.next()?)?;
    let not_after = time(validity.next()?)?;
    validity.end()?;
    let subject = tbs.expect(SEQUENCE)?;
    tbs.expect(SEQUENCE)?; // subjectPublicKeyInfo
    tbs.optional(0x81)?; // issuerUniqueID
    tbs.optional(0x82)?; // subjectUniqueID
    let mut extensions = Vec::new();
    if let Some(explicit) = tbs.optional(0xA3)? {
        let mut wrapper = Reader::new(explicit);
        let mut list = Reader::new(wrapper.expect(SEQUENCE)?);
        wrapper.end()?;
        while !list.is_empty() {
            let mut ext = Reader::new(list.expect(SEQUENCE)?);
            let oid = ext.expect(OID)?;
            oid_text(oid)?;
            if extensions.iter().any(|(existing, _)| *existing == oid) {
                return Err(Error("a duplicate extension"));
            }
            ext.optional(BOOLEAN)?; // critical
            let value = ext.expect(OCTET_STRING)?;
            ext.end()?;
            extensions.push((oid, value));
        }
    }
    tbs.end()?;
    Ok(Certificate {
        subject: name_text(subject)?,
        not_before,
        not_after,
        extensions,
    })
}

impl Certificate<'_> {
    /// The subject, as x509-parser wrote it.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The extensions' OIDs, dotted.
    pub fn extension_oids(&self) -> impl Iterator<Item = String> + '_ {
        self.extensions
            .iter()
            .map(|(oid, _)| oid_text(oid).expect("checked in parse"))
    }

    /// The subjectAltName's DNS names (`None` without the extension, or
    /// when it is malformed, as x509-parser had it).
    pub fn dns_names(&self) -> Option<Vec<&str>> {
        // 2.5.29.17
        let (_, value) = self
            .extensions
            .iter()
            .find(|(oid, _)| *oid == [0x55, 0x1D, 0x11])?;
        let mut outer = Reader::new(value);
        let mut names = Reader::new(outer.expect(SEQUENCE).ok()?);
        outer.end().ok()?;
        let mut out = Vec::new();
        while !names.is_empty() {
            let name = names.next().ok()?;
            if name.tag == 0x82 {
                if !name.contents.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
                    return None;
                }
                out.push(std::str::from_utf8(name.contents).ok()?);
            }
        }
        Some(out)
    }
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`, with
/// fractions), as Unix seconds.
fn time(e: Element<'_>) -> Result<i64> {
    if !e.contents.is_ascii() {
        return Err(Error("a time that is not ASCII"));
    }
    let text = std::str::from_utf8(e.contents).map_err(|_| Error("a time that is not text"))?;
    let text = text.strip_suffix('Z').ok_or(Error("a time not in UTC"))?;
    let (year, rest) = match e.tag {
        0x17 => {
            if !matches!(text.len(), 10 | 12) {
                return Err(Error("not a time"));
            }
            let yy: i64 = digits(&text[..2])?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &text[2..])
        }
        0x18 => {
            let (whole, frac) = match text.split_once('.') {
                Some((w, f)) => (w, Some(f)),
                None => (text, None),
            };
            if let Some(f) = frac {
                if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error("not a time"));
                }
                if whole.len() != 14 {
                    return Err(Error("not a time"));
                }
            } else if !matches!(whole.len(), 12 | 14) {
                return Err(Error("not a time"));
            }
            (digits(&whole[..4])?, &whole[4..])
        }
        _ => return Err(Error("not a time")),
    };
    let field = |i: usize| -> Result<i64> {
        rest.get(i..i + 2)
            .ok_or(Error("a short time"))
            .and_then(digits)
    };
    let (month, day, hour, minute) = (field(0)?, field(2)?, field(4)?, field(6)?);
    let second = if rest.len() == 10 { field(8)? } else { 0 };
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => return Err(Error("a time out of range")),
    };
    if !(1..=max_day).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return Err(Error("a time out of range"));
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn digits(s: &str) -> Result<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error("not digits"));
    }
    s.parse().map_err(|_| Error("not digits"))
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// An OID's dotted text.
fn oid_text(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() {
        return Err(Error("an empty OID"));
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    let mut subid_start = true;
    for (i, &b) in bytes.iter().enumerate() {
        if subid_start && b == 0x80 {
            return Err(Error("a non-canonical OID"));
        }
        if value > u64::MAX >> 7 {
            return Err(Error("an OID arc too large"));
        }
        value = value << 7 | u64::from(b & 0x7F);
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (value / 40).min(2);
                arcs.push(first);
                arcs.push(value - first * 40);
            } else {
                arcs.push(value);
            }
            value = 0;
            subid_start = true;
        } else {
            if i + 1 == bytes.len() {
                return Err(Error("a truncated OID"));
            }
            subid_start = false;
        }
    }
    Ok(arcs
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join("."))
}

/// A Name (RDNSequence) as x509-parser wrote it.
fn name_text(name: &[u8]) -> Result<String> {
    let mut rdns = Reader::new(name);
    let mut out = String::new();
    while !rdns.is_empty() {
        let mut set = Reader::new(rdns.expect(SET)?);
        let mut rdn = String::new();
        while !set.is_empty() {
            let mut attr = Reader::new(set.expect(SEQUENCE)?);
            let oid = oid_text(attr.expect(OID)?)?;
            let value = attr.next()?;
            attr.end()?;
            if !rdn.is_empty() {
                rdn.push_str(" + ");
            }
            rdn.push_str(&type_name(&oid));
            rdn.push('=');
            rdn.push_str(&value_text(value)?);
        }
        if !out.is_empty() {
            out.push_str(", ");
        }
        out.push_str(&rdn);
    }
    Ok(out)
}

fn type_name(oid: &str) -> String {
    let abbreviation = match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "0.9.2342.19200300.100.1.25" => "DC",
        "1.2.840.113549.1.9.1" => "Email",
        _ => match SHORT_NAMES.binary_search_by(|(o, _)| (*o).cmp(oid)) {
            Ok(i) => SHORT_NAMES[i].1,
            Err(_) => return format!("OID({oid})"),
        },
    };
    abbreviation.to_string()
}

fn value_text(value: Element<'_>) -> Result<String> {
    match value.tag {
        // Numeric, Printable, T61, Videotex, IA5, Graphic, Visible,
        // General, UTF8 strings and ObjectDescriptor: as text.
        0x12 | 0x13 | 0x14 | 0x15 | 0x16 | 0x19 | 0x1A | 0x1B | 0x0C | 0x07 => {
            std::str::from_utf8(value.contents)
                .map(str::to_string)
                .map_err(|_| Error("an attribute value that is not UTF-8"))
        }
        // BMPString: UTF-16, big-endian.
        0x1E => {
            if value.contents.len() % 2 != 0 {
                return Err(Error("a BMPString of odd length"));
            }
            let units = value
                .contents
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c));
            char::decode_utf16(units)
                .collect::<std::result::Result<String, _>>()
                .map_err(|_| Error("a BMPString that is not UTF-16"))
        }
        _ => Ok(value.contents.iter().map(|b| format!("{b:02X}")).collect()),
    }
}

/// OID short names, as x509-parser's registry has them (oid-registry 0.8:
/// pkcs1, x962, kdf, nist-algs, pkcs7, pkcs9, pkcs12 and x509, later sets
/// overriding earlier; plus id-mgf1), sorted by OID text.
static SHORT_NAMES: [(&str, &str); 149] = [
    ("0.9.2342.19200300.100.1.1", "uid"),
    ("0.9.2342.19200300.100.1.25", "domainComponent"),
    ("1.2.643.2.2.19", "gostR3410-2001"),
    ("1.2.643.2.2.3", "id-GostR3411-94-with-GostR3410-2001"),
    ("1.2.643.7.1.1.1.1", "gost3410-2012-256"),
    ("1.2.643.7.1.1.1.2", "gost3410-2012-512"),
    (
        "1.2.643.7.1.1.3.2",
        "id-tc26-signwithdigest-gost3410-12-256",
    ),
    (
        "1.2.643.7.1.1.3.3",
        "id-tc26-signwithdigest-gost3410-12-512",
    ),
    ("1.2.840.10040.4.1", "id-dsa"),
    ("1.2.840.10040.4.3", "dsa-with-sha1"),
    ("1.2.840.10045.2.1", "id-ecPublicKey"),
    ("1.2.840.10045.3.1.7", "prime256v1"),
    ("1.2.840.10045.4.3.1", "ecdsa-with-SHA224"),
    ("1.2.840.10045.4.3.2", "ecdsa-with-SHA256"),
    ("1.2.840.10045.4.3.3", "ecdsa-with-SHA384"),
    ("1.2.840.10045.4.3.4", "ecdsa-with-SHA512"),
    ("1.2.840.113549.1.1.1", "rsaEncryption"),
    ("1.2.840.113549.1.1.10", "rsassa-pss"),
    ("1.2.840.113549.1.1.11", "sha256WithRSAEncryption"),
    ("1.2.840.113549.1.1.12", "sha384WithRSAEncryption"),
    ("1.2.840.113549.1.1.13", "sha512WithRSAEncryption"),
    ("1.2.840.113549.1.1.14", "sha224WithRSAEncryption"),
    ("1.2.840.113549.1.1.2", "md2WithRSAEncryption"),
    ("1.2.840.113549.1.1.3", "md4WithRSAEncryption"),
    ("1.2.840.113549.1.1.4", "md5WithRSAEncryption"),
    ("1.2.840.113549.1.1.5", "sha1WithRSAEncryption"),
    ("1.2.840.113549.1.1.8", "id-mgf1"),
    ("1.2.840.113549.1.12", "pkcs-12"),
    ("1.2.840.113549.1.12.1", "pkcs-12PbeIds"),
    ("1.2.840.113549.1.12.1.1", "pbeWithSHAAnd128BitRC4"),
    ("1.2.840.113549.1.12.1.2", "pbeWithSHAAnd40BitRC4"),
    ("1.2.840.113549.1.12.1.3", "pbeWithSHAAnd3-KeyTripleDES-CBC"),
    ("1.2.840.113549.1.12.1.4", "pbeWithSHAAnd2-KeyTripleDES-CBC"),
    ("1.2.840.113549.1.12.1.5", "pbeWithSHAAnd128BitRC2-CBC"),
    ("1.2.840.113549.1.12.1.6", "pbeWithSHAAnd40BitRC2-CBC"),
    ("1.2.840.113549.1.7.1", "pkcs7-data"),
    ("1.2.840.113549.1.7.2", "pkcs7-signedData"),
    ("1.2.840.113549.1.7.3", "pkcs7-envelopedData"),
    ("1.2.840.113549.1.7.4", "pkcs7-signedAndEnvelopedData"),
    ("1.2.840.113549.1.7.5", "pkcs7-digestedData"),
    ("1.2.840.113549.1.7.6", "pkcs7-encryptedData"),
    ("1.2.840.113549.1.9.1", "emailAddress"),
    ("1.2.840.113549.1.9.14", "extensionRequest"),
    ("1.2.840.113549.1.9.15", "smimeCapabilities"),
    ("1.2.840.113549.1.9.2", "unstructuredName"),
    ("1.2.840.113549.1.9.20", "friendlyName"),
    ("1.2.840.113549.1.9.3", "contentType"),
    ("1.2.840.113549.1.9.4", "id-messageDigest"),
    ("1.2.840.113549.1.9.5", "signing-time"),
    ("1.2.840.113549.1.9.7", "challengePassword"),
    ("1.3.101.112", "ed25519"),
    ("1.3.101.113", "ed448"),
    ("1.3.132.0.34", "secp384r1"),
    ("1.3.132.0.35", "secp521r1"),
    ("1.3.133.16.840.63.0.2", "dhSinglePass-stdDH-sha1kdf-scheme"),
    ("1.3.14.3.2.25", "md5WithRSASignature"),
    ("1.3.14.3.2.26", "id-SHA1"),
    ("1.3.14.3.2.29", "sha1WithRSAEncryption"),
    ("1.3.36.3.3.1.2", "rsaSignatureWithripemd160"),
    ("1.3.6.1.4.1.11129.2.4.2", "ctSCTList"),
    ("1.3.6.1.4.1.311.60.2.1.1", "msJurisdictionLocality"),
    ("1.3.6.1.4.1.311.60.2.1.2", "msJurisdictionStateOrProvince"),
    ("1.3.6.1.4.1.311.60.2.1.3", "msJurisdictionCountry"),
    ("1.3.6.1.5.5.7.1.1", "authorityInfoAccess"),
    ("1.3.6.1.5.5.7.1.11", "subjectInfoAccess"),
    ("1.3.6.1.5.5.7.48.1", "id-ad-ocsp"),
    ("1.3.6.1.5.5.7.48.10", "id-ad-rpki-manifest"),
    ("1.3.6.1.5.5.7.48.11", "id-ad-signed-object"),
    ("1.3.6.1.5.5.7.48.12", "id-ad-cmc"),
    ("1.3.6.1.5.5.7.48.13", "id-ad-rpki-notify"),
    ("1.3.6.1.5.5.7.48.14", "id-ad-stirTNList"),
    ("1.3.6.1.5.5.7.48.2", "id-ad-caIssuers"),
    ("1.3.6.1.5.5.7.48.3", "id-ad-timestamping"),
    ("1.3.6.1.5.5.7.48.4", "id-ad-dvcs"),
    ("1.3.6.1.5.5.7.48.5", "id-ad-caRepository"),
    ("1.3.6.1.5.5.7.48.6", "id-ad-http-certs"),
    ("1.3.6.1.5.5.7.48.7", "id-ad-http-crls"),
    ("2.16.840.1.101.3.4.1.42", "aes-256-cbc"),
    ("2.16.840.1.101.3.4.2.1", "sha256"),
    ("2.16.840.1.101.3.4.2.2", "sha384"),
    ("2.16.840.1.101.3.4.2.3", "sha512"),
    ("2.16.840.1.113730.1.1", "nsCertType"),
    ("2.16.840.1.113730.1.10", "nsEntityLogo"),
    ("2.16.840.1.113730.1.11", "nsUserPicture"),
    ("2.16.840.1.113730.1.12", "nsSSLServerName"),
    ("2.16.840.1.113730.1.13", "nsComment"),
    ("2.16.840.1.113730.1.2", "nsBaseURL"),
    ("2.16.840.1.113730.1.3", "nsRevocationURL"),
    ("2.16.840.1.113730.1.4", "nsCARevocationURL"),
    ("2.16.840.1.113730.1.5", "nsCACRLURL"),
    ("2.16.840.1.113730.1.6", "nsCACertURL"),
    ("2.16.840.1.113730.1.7", "nsRenewalURL"),
    ("2.16.840.1.113730.1.8", "nsCAPolicyURL"),
    ("2.16.840.1.113730.1.9", "nsHomepageURL"),
    ("2.5.29.1", "oldAuthorityKeyIdentifier"),
    ("2.5.29.14", "subjectKeyIdentifier"),
    ("2.5.29.15", "keyUsage"),
    ("2.5.29.16", "privateKeyUsagePeriod"),
    ("2.5.29.17", "subjectAltName"),
    ("2.5.29.18", "issuerAltName"),
    ("2.5.29.19", "basicConstraints"),
    ("2.5.29.2", "oldKeyAttributes"),
    ("2.5.29.20", "crlNumber"),
    ("2.5.29.21", "reasonCode"),
    ("2.5.29.23", "holdInstructionCode"),
    ("2.5.29.24", "invalidityDate"),
    ("2.5.29.27", "deltaCRLIndicator"),
    ("2.5.29.28", "issuerDistributionPoint"),
    ("2.5.29.29", "issuer"),
    ("2.5.29.3", "oldCertificatePolicies"),
    ("2.5.29.30", "nameConstraints"),
    ("2.5.29.31", "crlDistributionPoints"),
    ("2.5.29.32", "certificatePolicies"),
    ("2.5.29.33", "policyMappings"),
    ("2.5.29.35", "authorityKeyIdentifier"),
    ("2.5.29.36", "policyConstraints"),
    ("2.5.29.37", "extendedKeyUsage"),
    ("2.5.29.4", "oldKeyUsage"),
    ("2.5.29.46", "freshestCRL"),
    ("2.5.29.5", "oldPolicyMapping"),
    ("2.5.29.54", "inhibitAnyPolicy"),
    ("2.5.29.6", "oldSubtreesConstraint"),
    ("2.5.29.7", "oldSubjectAltNAme"),
    ("2.5.29.8", "oldIssuerAltNAme"),
    ("2.5.4", "x509"),
    ("2.5.4.0", "objectClass"),
    ("2.5.4.1", "aliasedEntryName"),
    ("2.5.4.10", "organizationName"),
    ("2.5.4.11", "organizationalUnit"),
    ("2.5.4.12", "title"),
    ("2.5.4.13", "description"),
    ("2.5.4.14", "searchGuide"),
    ("2.5.4.15", "businessCategory"),
    ("2.5.4.16", "postalAddress"),
    ("2.5.4.17", "postalCode"),
    ("2.5.4.2", "knowledgeInformation"),
    ("2.5.4.3", "commonName"),
    ("2.5.4.4", "surname"),
    ("2.5.4.41", "name"),
    ("2.5.4.42", "givenName"),
    ("2.5.4.43", "initials"),
    ("2.5.4.44", "generationQualifier"),
    ("2.5.4.45", "uniqueIdentifier"),
    ("2.5.4.46", "dnQualifier"),
    ("2.5.4.5", "serialNumber"),
    ("2.5.4.6", "countryName"),
    ("2.5.4.7", "localityName"),
    ("2.5.4.8", "stateOrProvinceName"),
    ("2.5.4.9", "streetAddress"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_rcgen_writes() {
        let mut params = rcgen::CertificateParams::new(vec![
            "a.example.com".to_string(),
            "*.b.example".to_string(),
        ])
        .unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CountryName, "CN");
        dn.push(rcgen::DnType::OrganizationName, "WaFi, Inc.");
        dn.push(rcgen::DnType::CommonName, "client-1");
        params.distinguished_name = dn;
        params.not_before = rcgen::date_time_ymd(2026, 12, 25);
        params.not_after = rcgen::date_time_ymd(2051, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let der = params.self_signed(&key).unwrap().der().to_vec();
        let cert = parse(&der).unwrap();
        assert_eq!(cert.subject(), "C=CN, O=WaFi, Inc., CN=client-1");
        assert_eq!(cert.dns_names().unwrap(), ["a.example.com", "*.b.example"]);
        assert_eq!(cert.not_before, 1_798_156_800);
        assert_eq!(cert.not_after, 2_556_144_000);
        assert!(cert.extension_oids().any(|o| o == "2.5.29.17"));
    }

    #[test]
    fn refuses_malformed_der() {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["x.test".to_string()]).unwrap();
        let der = params.self_signed(&key).unwrap().der().to_vec();
        assert!(parse(&der[..der.len() - 1]).is_err());
        let mut trailing = der.clone();
        trailing.push(0);
        assert!(parse(&trailing).is_err());
        // Every truncation and every single-byte change: no panic.
        for cut in 0..der.len() {
            let _ = parse(&der[..cut]);
        }
        for i in 0..der.len() {
            let mut bad = der.clone();
            bad[i] ^= 0xFF;
            let _ = parse(&bad).map(|c| (c.subject().len(), c.dns_names().map(|d| d.len())));
        }
    }

    #[test]
    fn oids_and_times() {
        assert_eq!(oid_text(&[0x55, 0x04, 0x03]).unwrap(), "2.5.4.3");
        assert_eq!(
            oid_text(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01]).unwrap(),
            "1.2.840.113549.1.9.1"
        );
        assert_eq!(oid_text(&[0x88, 0x37]).unwrap(), "2.999");
        assert!(oid_text(&[0x86]).is_err());
        let t = |tag, s: &str| {
            time(Element {
                tag,
                contents: s.as_bytes(),
            })
        };
        assert_eq!(t(0x17, "700101000000Z"), Ok(0));
        assert_eq!(t(0x17, "491231235959Z"), Ok(2_524_607_999));
        assert_eq!(t(0x18, "20261225000000Z"), Ok(1_798_156_800));
        assert_eq!(t(0x18, "20261225000000.123Z"), Ok(1_798_156_800));
        assert!(t(0x17, "261225000000+0800").is_err());
        assert!(t(0x18, "20261325000000Z").is_err());
        assert_eq!(type_name("2.5.4.5"), "serialNumber");
        assert_eq!(type_name("1.2.3.4"), "OID(1.2.3.4)");
    }

    #[test]
    fn der_oid_time_and_san_strictness() {
        // Non-minimal DER length forms must be rejected.
        assert!(Reader::new(&[0x04, 0x81, 0x01, b'a']).next().is_err());
        assert!(Reader::new(&[0x04, 0x82, 0x00, 0x01, b'a']).next().is_err());
        assert!(Reader::new(&[0x04, 0x80, 0x00, 0x00]).next().is_err());
        assert!(Reader::new(&[0x04, 0x01, b'a']).next().is_ok());

        // Non-canonical VLQ OIDs with leading 0x80 padding must be rejected.
        assert!(oid_text(&[0x55, 0x80, 0x04]).is_err());
        assert!(oid_text(&[0x80, 0x55, 0x04]).is_err());

        // Multi-byte UTF-8 bytes in UTCTime / GeneralizedTime must not panic.
        for bad in [
            "\u{00E9}00101000000Z".as_bytes(),
            "\u{4E2D}0261225000000Z".as_bytes(),
            b"260230000000Z",    // Feb 30 rollover
            b"260229000000Z",    // non-leap Feb 29
            b"20260229000000Z",  // non-leap Feb 29
            b"20260431000000Z",  // April 31
            b"260101000000.1Z",  // fractional seconds forbidden in UTCTime
            b"20260101000000.Z", // empty fractional seconds
        ] {
            assert!(
                time(Element {
                    tag: 0x17,
                    contents: bad,
                })
                .is_err()
            );
            assert!(
                time(Element {
                    tag: 0x18,
                    contents: bad,
                })
                .is_err()
            );
        }
        // Leap day Feb 29 2024 is valid.
        assert!(
            time(Element {
                tag: 0x17,
                contents: b"240229000000Z",
            })
            .is_ok()
        );
        assert!(
            time(Element {
                tag: 0x18,
                contents: b"20240229000000Z",
            })
            .is_ok()
        );

        // Non-ASCII / NUL / control bytes in SAN dNSName must be rejected.
        let mut bad_san = Vec::new();
        bad_san.extend_from_slice(&[0x30, 0x08, 0x82, 0x06]);
        bad_san.extend_from_slice(b"a\x00.com");
        let cert = Certificate {
            subject: String::new(),
            not_before: 0,
            not_after: 0,
            extensions: vec![(&[0x55, 0x1D, 0x11], &bad_san)],
        };
        assert!(cert.dns_names().is_none());
    }
}
