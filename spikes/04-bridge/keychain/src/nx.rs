//! THROWAWAY spike (gentle-remote EPIC-0B, M2 gate "non-extractable key experiment").
//!
//! Design A (cert A signing key created by the host binary itself, non-extractable, ACL = this binary):
//!   nx a-gen  <keychain> <cn> <out.crt>   P-256 key (kSecAttrIsExtractable=false, SecAccess naming only this
//!                                         binary) in the scratch keychain + self-signed code-signing cert whose
//!                                         TBS is signed by SecKeyCreateSignature, added to the same keychain
//!   nx a-sign <keychain> <cn> <file>      find the private key by label, sign <file> (ECDSA-SHA256) with user
//!                                         interaction DISABLED (a needed prompt fails instead); NX_INTERACTIVE=1
//!                                         allows the prompt
//! Design B (Secure Enclave key, SecAccessControl privateKeyUsage|userPresence), mode in {pku-up, pku, none} (never keychain-persistent: a
//! `perm` mode was removed because SecKeyCreateRandomKey without kSecUseKeychain would target the DEFAULT keychain):
//!   nx b-gen  <mode>                      create the key (not saved), print result or error
//!   nx b-sign <mode>                      create then sign a digest and verify with the public key (NX_INTERACTIVE=1
//!                                         lets the system show its prompt)
//! No custom crypto: all key operations are Security.framework; the only hand-written part is ASN.1/DER framing.
//! Never touches the login keychain or search list: the keychain is always passed by absolute path.

use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::error::CFError;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::base::{CFAllocatorRef, CFRelease, CFTypeRef};
use core_foundation_sys::data::CFDataRef;
use core_foundation_sys::dictionary::CFDictionaryRef;
use core_foundation_sys::error::CFErrorRef;
use core_foundation_sys::string::CFStringRef;
use std::ffi::{c_char, c_void, CString};
use std::io::Read;
use std::ptr;

type OSStatus = i32;
type Ref = *mut c_void;

#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecClass: CFStringRef;
    static kSecClassKey: CFStringRef;
    static kSecClassCertificate: CFStringRef;
    static kSecAttrKeyType: CFStringRef;
    static kSecAttrKeyTypeECSECPrimeRandom: CFStringRef;
    static kSecAttrKeySizeInBits: CFStringRef;
    static kSecAttrIsPermanent: CFStringRef;
    static kSecAttrIsExtractable: CFStringRef;
    static kSecAttrLabel: CFStringRef;
    static kSecAttrAccess: CFStringRef;
    static kSecAttrKeyClass: CFStringRef;
    static kSecAttrKeyClassPrivate: CFStringRef;
    static kSecAttrTokenID: CFStringRef;
    static kSecAttrTokenIDSecureEnclave: CFStringRef;
    static kSecAttrAccessControl: CFStringRef;
    static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: CFStringRef;
    static kSecPrivateKeyAttrs: CFStringRef;
    static kSecUseKeychain: CFStringRef;
    static kSecMatchSearchList: CFStringRef;
    static kSecReturnRef: CFStringRef;
    static kSecValueRef: CFStringRef;
    static kSecACLAuthorizationSign: CFStringRef;
    fn SecACLCreateWithSimpleContents(access: Ref, apps: *const c_void, desc: CFStringRef, selector: u16, acl: *mut Ref) -> OSStatus;
    fn SecACLUpdateAuthorizations(acl: Ref, auths: *const c_void) -> OSStatus;
    static kSecKeyAlgorithmECDSASignatureMessageX962SHA256: CFStringRef;
    static kSecKeyAlgorithmECDSASignatureDigestX962SHA256: CFStringRef;

    fn SecKeychainOpen(path: *const c_char, keychain: *mut Ref) -> OSStatus;
    fn SecKeychainUnlock(keychain: Ref, len: u32, password: *const c_void, use_password: u8) -> OSStatus;
    fn SecKeychainSetUserInteractionAllowed(allowed: u8) -> OSStatus;
    fn SecTrustedApplicationCreateFromPath(path: *const c_char, app: *mut Ref) -> OSStatus;
    fn SecAccessCreate(descriptor: CFStringRef, trusted: *const c_void, access: *mut Ref) -> OSStatus;
    fn SecKeyCreateRandomKey(params: CFDictionaryRef, error: *mut CFErrorRef) -> Ref;
    fn SecKeyCopyPublicKey(key: Ref) -> Ref;
    fn SecKeyCopyExternalRepresentation(key: Ref, error: *mut CFErrorRef) -> CFDataRef;
    fn SecKeyCreateSignature(key: Ref, alg: CFStringRef, data: CFDataRef, error: *mut CFErrorRef) -> CFDataRef;
    fn SecKeyVerifySignature(key: Ref, alg: CFStringRef, data: CFDataRef, sig: CFDataRef, error: *mut CFErrorRef) -> u8;
    fn SecCertificateCreateWithData(alloc: CFAllocatorRef, der: CFDataRef) -> Ref;
    fn SecItemAdd(attrs: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecAccessControlCreateWithFlags(alloc: CFAllocatorRef, protection: CFTypeRef, flags: usize, error: *mut CFErrorRef) -> Ref;
}

// ---------- helpers ----------
fn ks(p: CFStringRef) -> CFType { unsafe { CFType::wrap_under_get_rule(p as CFTypeRef) } }
fn kr(p: Ref) -> CFType { unsafe { CFType::wrap_under_get_rule(p as CFTypeRef) } }
fn dict(pairs: Vec<(CFType, CFType)>) -> CFDictionary<CFType, CFType> { CFDictionary::from_CFType_pairs(&pairs) }
fn b(v: bool) -> CFType { if v { CFBoolean::true_value() } else { CFBoolean::false_value() }.as_CFType() }

fn status(what: &str, s: OSStatus) -> Result<(), String> {
    if s == 0 { Ok(()) } else { Err(format!("{what}: OSStatus {s}{}", describe(s as i64))) }
}
fn describe(s: i64) -> &'static str {
    match s {
        -25308 => " (errSecInteractionNotAllowed)",
        -25293 => " (errSecAuthFailed)",
        -25300 => " (errSecItemNotFound)",
        -34018 => " (errSecMissingEntitlement)",
        -67671 => " (errSecInternalComponent)",
        -2070 => " (errSecInternalComponent legacy / -2070)",
        -128 => " (user canceled)",
        -25291 => " (errSecNotAvailable)",
        -50 => " (errSecParam)",
        -4 => " (errSecUnimplemented)",
        -25295 => " (errSecDuplicateItem / KeyNotFound?)",
        -25299 => " (errSecDuplicateItem)",
        _ => "",
    }
}
fn cferr(what: &str, e: CFErrorRef) -> String {
    if e.is_null() { return format!("{what}: failed with no CFError"); }
    let err = unsafe { CFError::wrap_under_create_rule(e) };
    format!("{what}: CFError domain={} code={}{} desc={}", err.domain(), err.code(), describe(err.code() as i64), err.description())
}
fn hex(d: &[u8]) -> String { d.iter().map(|x| format!("{x:02x}")).collect() }

fn interactive() -> bool { std::env::var("NX_INTERACTIVE").map(|v| v == "1").unwrap_or(false) }

fn open_kc(path: &str) -> Result<Ref, String> {
    unsafe { SecKeychainSetUserInteractionAllowed(if interactive() { 1 } else { 0 }) };
    let c = CString::new(path).map_err(|e| e.to_string())?;
    let mut kc: Ref = ptr::null_mut();
    status("SecKeychainOpen", unsafe { SecKeychainOpen(c.as_ptr(), &mut kc) })?;
    let pw = std::env::var("KC_PASSWORD").unwrap_or_else(|_| "dummy".into());
    status("SecKeychainUnlock", unsafe { SecKeychainUnlock(kc, pw.len() as u32, pw.as_ptr().cast(), 1) })?;
    Ok(kc)
}

// ---------- minimal DER ----------
fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    let n = c.len();
    if n < 128 { o.push(n as u8) } else if n < 256 { o.extend([0x81, n as u8]) } else { o.extend([0x82, (n >> 8) as u8, n as u8]) }
    o.extend(c);
    o
}
fn cat(parts: &[Vec<u8>]) -> Vec<u8> { parts.concat() }
fn seq(parts: &[Vec<u8>]) -> Vec<u8> { tlv(0x30, &cat(parts)) }

fn build_cert(cn: &str, point: &[u8], sign: &dyn Fn(&[u8]) -> Result<Vec<u8>, String>) -> Result<Vec<u8>, String> {
    let ecdsa_sha256 = seq(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let mut serial = [0u8; 8];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut serial)).map_err(|e| e.to_string())?;
    serial[0] &= 0x7f;
    serial[0] |= 0x01; // positive, non-zero leading byte
    let name = seq(&[tlv(0x31, &seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())]))]);
    let validity = seq(&[tlv(0x17, b"261101000000Z"), tlv(0x17, b"361101000000Z")]);
    let mut bits = vec![0u8];
    bits.extend(point);
    let spki = seq(&[
        seq(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]), tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])]),
        tlv(0x03, &bits),
    ]);
    let ku = seq(&[tlv(0x06, &[0x55, 0x1d, 0x0f]), tlv(0x01, &[0xff]), tlv(0x04, &tlv(0x03, &[0x07, 0x80]))]);
    let eku = seq(&[
        tlv(0x06, &[0x55, 0x1d, 0x25]), tlv(0x01, &[0xff]),
        tlv(0x04, &seq(&[tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03])])),
    ]);
    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[0x02])), tlv(0x02, &serial), ecdsa_sha256.clone(), name.clone(), validity, name, spki,
        tlv(0xa3, &seq(&[ku, eku])),
    ]);
    let sig = sign(&tbs)?;
    let mut sb = vec![0u8];
    sb.extend(sig);
    Ok(seq(&[tbs, ecdsa_sha256, tlv(0x03, &sb)]))
}

fn sign_with(key: Ref, alg: CFStringRef, data: &[u8]) -> Result<Vec<u8>, String> {
    let d = CFData::from_buffer(data);
    let mut e: CFErrorRef = ptr::null_mut();
    let s = unsafe { SecKeyCreateSignature(key, alg, d.as_concrete_TypeRef(), &mut e) };
    if s.is_null() { return Err(cferr("SecKeyCreateSignature", e)); }
    Ok(unsafe { CFData::wrap_under_create_rule(s) }.bytes().to_vec())
}

fn pub_point(key: Ref) -> Result<Vec<u8>, String> {
    let p = unsafe { SecKeyCopyPublicKey(key) };
    if p.is_null() { return Err("SecKeyCopyPublicKey returned null".into()); }
    let mut e: CFErrorRef = ptr::null_mut();
    let r = unsafe { SecKeyCopyExternalRepresentation(p, &mut e) };
    if r.is_null() { return Err(cferr("SecKeyCopyExternalRepresentation(public)", e)); }
    Ok(unsafe { CFData::wrap_under_create_rule(r) }.bytes().to_vec())
}

// ---------- Design A ----------
fn a_gen(kc_path: &str, cn: &str, out: &str) -> Result<(), String> {
    let kc = open_kc(kc_path)?;
    // ACL: this binary only (SecAccess with exactly one trusted application).
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let me_c = CString::new(me.to_str().unwrap()).unwrap();
    let mut app: Ref = ptr::null_mut();
    status("SecTrustedApplicationCreateFromPath", unsafe { SecTrustedApplicationCreateFromPath(me_c.as_ptr(), &mut app) })?;
    let mut apps = vec![kr(app)];
    let mut trusted_paths = vec![me.display().to_string()];
    // NX_TRUST=/usr/bin/codesign[:...] adds extra trusted applications (variant A', to test the codesign tension).
    if let Ok(extra) = std::env::var("NX_TRUST") {
        for p in extra.split(':').filter(|s| !s.is_empty()) {
            let pc = CString::new(p).unwrap();
            let mut a2: Ref = ptr::null_mut();
            status("SecTrustedApplicationCreateFromPath(extra)", unsafe { SecTrustedApplicationCreateFromPath(pc.as_ptr(), &mut a2) })?;
            apps.push(unsafe { CFType::wrap_under_create_rule(a2 as CFTypeRef) });
            trusted_paths.push(p.to_string());
        }
    }
    let trusted = core_foundation::array::CFArray::from_CFTypes(&apps);
    let desc = CFString::new(&format!("gentle-remote cert A signing key ({cn})"));
    let mut access: Ref = ptr::null_mut();
    status("SecAccessCreate", unsafe { SecAccessCreate(desc.as_concrete_TypeRef(), trusted.as_concrete_TypeRef() as *const c_void, &mut access) })?;
    let mut extra_entries: Vec<String> = Vec::new();
    // NX_CODESIGN_PW=1: an extra ACL entry that lets /usr/bin/codesign use the key for `sign` ONLY after the keychain
    // passphrase is entered (kSecKeychainPromptRequirePassphase = 1), while this binary keeps no-prompt access.
    if std::env::var("NX_CODESIGN_PW").map(|v| v == "1").unwrap_or(false) {
        let cs = CString::new("/usr/bin/codesign").unwrap();
        let mut csapp: Ref = ptr::null_mut();
        status("SecTrustedApplicationCreateFromPath(codesign)", unsafe { SecTrustedApplicationCreateFromPath(cs.as_ptr(), &mut csapp) })?;
        let csl = core_foundation::array::CFArray::from_CFTypes(&[unsafe { CFType::wrap_under_create_rule(csapp as CFTypeRef) }]);
        let mut acl: Ref = ptr::null_mut();
        let d2 = CFString::new("codesign sign with passphrase");
        // NX_ANYAPP=1: application list NULL ("any application, but ask for the keychain password")
        let apps_ptr = if std::env::var("NX_ANYAPP").map(|v| v == "1").unwrap_or(false) { ptr::null() } else { csl.as_concrete_TypeRef() as *const c_void };
        status("SecACLCreateWithSimpleContents", unsafe { SecACLCreateWithSimpleContents(access, apps_ptr, d2.as_concrete_TypeRef(), 1, &mut acl) })?;
        let auths = core_foundation::array::CFArray::from_CFTypes(&[ks(unsafe { kSecACLAuthorizationSign })]);
        status("SecACLUpdateAuthorizations", unsafe { SecACLUpdateAuthorizations(acl, auths.as_concrete_TypeRef() as *const c_void) })?;
        extra_entries.push(format!("extra ACL entry: sign, applications={}, selector=RequirePassphrase", if apps_ptr.is_null() { "<any>" } else { "/usr/bin/codesign" }));
    }
    let params = dict(vec![
        (ks(unsafe { kSecAttrKeyType }), ks(unsafe { kSecAttrKeyTypeECSECPrimeRandom })),
        (ks(unsafe { kSecAttrKeySizeInBits }), CFNumber::from(256i32).as_CFType()),
        (ks(unsafe { kSecAttrIsPermanent }), b(true)),
        (ks(unsafe { kSecAttrIsExtractable }), b(false)),
        (ks(unsafe { kSecAttrLabel }), CFString::new(cn).as_CFType()),
        (ks(unsafe { kSecAttrAccess }), kr(access)),
        (ks(unsafe { kSecUseKeychain }), kr(kc)),
    ]);
    let mut e: CFErrorRef = ptr::null_mut();
    let key = unsafe { SecKeyCreateRandomKey(params.as_concrete_TypeRef(), &mut e) };
    if key.is_null() { return Err(cferr("SecKeyCreateRandomKey", e)); }
    println!("A1a key created (extractable=false); trusted application list passed to SecAccessCreate: [{}]", trusted_paths.join(", "));
    for e in &extra_entries { println!("A1a {e}"); }
    let point = pub_point(key)?;
    let alg = unsafe { kSecKeyAlgorithmECDSASignatureMessageX962SHA256 };
    let cert = build_cert(cn, &point, &|tbs| sign_with(key, alg, tbs))?;
    std::fs::write(out, &cert).map_err(|e| e.to_string())?;
    let der = CFData::from_buffer(&cert);
    let c = unsafe { SecCertificateCreateWithData(ptr::null(), der.as_concrete_TypeRef()) };
    if c.is_null() { return Err("SecCertificateCreateWithData rejected our DER".into()); }
    let add = dict(vec![
        (ks(unsafe { kSecClass }), ks(unsafe { kSecClassCertificate })),
        (ks(unsafe { kSecValueRef }), kr(c)),
        (ks(unsafe { kSecUseKeychain }), kr(kc)),
    ]);
    status("SecItemAdd(certificate)", unsafe { SecItemAdd(add.as_concrete_TypeRef(), ptr::null_mut()) })?;
    println!("A1b self-signed cert (TBS signed through SecKeyCreateSignature) added: {out} ({} bytes DER)", cert.len());
    println!("pubpoint={}", hex(&point));
    Ok(())
}

fn find_private_key(kc: Ref, cn: &str) -> Result<Ref, String> {
    let list = core_foundation::array::CFArray::from_CFTypes(&[kr(kc)]);
    let q = dict(vec![
        (ks(unsafe { kSecClass }), ks(unsafe { kSecClassKey })),
        (ks(unsafe { kSecAttrKeyClass }), ks(unsafe { kSecAttrKeyClassPrivate })),
        (ks(unsafe { kSecAttrLabel }), CFString::new(cn).as_CFType()),
        (ks(unsafe { kSecMatchSearchList }), list.as_CFType()),
        (ks(unsafe { kSecReturnRef }), b(true)),
    ]);
    let mut r: CFTypeRef = ptr::null();
    status("SecItemCopyMatching(private key)", unsafe { SecItemCopyMatching(q.as_concrete_TypeRef(), &mut r) })?;
    Ok(r as Ref)
}

fn a_sign(kc_path: &str, cn: &str, file: &str) -> Result<(), String> {
    let kc = open_kc(kc_path)?;
    let key = find_private_key(kc, cn)?;
    let data = std::fs::read(file).map_err(|e| e.to_string())?;
    let sig = sign_with(key, unsafe { kSecKeyAlgorithmECDSASignatureMessageX962SHA256 }, &data)?;
    println!("signed ok sig_len={} sig_prefix={}", sig.len(), hex(&sig[..6]));
    Ok(())
}

// ---------- Design B ----------
fn b_key(mode: &str) -> Result<Ref, String> {
    let mut flags: usize = 0;
    let permanent = false;
    let mut with_ac = true;
    match mode {
        "pku-up" => flags = (1 << 30) | 1,
        "pku" => flags = 1 << 30,
        "none" => with_ac = false,
        _ => return Err("mode must be pku-up|pku|none".into()),
    }
    #[allow(unused_mut)]
    let mut priv_attrs = vec![(ks(unsafe { kSecAttrIsPermanent }), b(permanent))];
    if with_ac {
        let mut e: CFErrorRef = ptr::null_mut();
        let ac = unsafe { SecAccessControlCreateWithFlags(ptr::null(), kr_s(unsafe { kSecAttrAccessibleWhenUnlockedThisDeviceOnly }), flags, &mut e) };
        if ac.is_null() { return Err(cferr("SecAccessControlCreateWithFlags", e)); }
        priv_attrs.push((ks(unsafe { kSecAttrAccessControl }), kr(ac)));
    }
    let params = dict(vec![
        (ks(unsafe { kSecAttrKeyType }), ks(unsafe { kSecAttrKeyTypeECSECPrimeRandom })),
        (ks(unsafe { kSecAttrKeySizeInBits }), CFNumber::from(256i32).as_CFType()),
        (ks(unsafe { kSecAttrTokenID }), ks(unsafe { kSecAttrTokenIDSecureEnclave })),
        (ks(unsafe { kSecPrivateKeyAttrs }), dict(priv_attrs).as_CFType()),
    ]);
    let mut e: CFErrorRef = ptr::null_mut();
    let key = unsafe { SecKeyCreateRandomKey(params.as_concrete_TypeRef(), &mut e) };
    if key.is_null() { return Err(cferr("SecKeyCreateRandomKey(SecureEnclave)", e)); }
    Ok(key)
}
fn kr_s(p: CFStringRef) -> CFTypeRef { p as CFTypeRef }

fn b_gen(mode: &str) -> Result<(), String> {
    let key = b_key(mode)?;
    let point = pub_point(key)?;
    println!("B create ok mode={mode} pubpoint_len={} pub={}", point.len(), hex(&point));
    // Is the private key exportable? (expected: no)
    let mut e: CFErrorRef = ptr::null_mut();
    let r = unsafe { SecKeyCopyExternalRepresentation(key, &mut e) };
    if r.is_null() { println!("B export private key: refused: {}", cferr("SecKeyCopyExternalRepresentation(private)", e)); }
    else {
        unsafe { CFRelease(r as CFTypeRef) };
        println!("B export private key: UNEXPECTEDLY returned data");
        return Err("private key unexpectedly exportable".into());
    }
    Ok(())
}

fn b_sign(mode: &str) -> Result<(), String> {
    let key = b_key(mode)?;
    let point = pub_point(key)?;
    println!("B create ok mode={mode}; now signing a 32-byte digest (interactive={})", interactive());
    let digest = [0x42u8; 32];
    let t = std::time::Instant::now();
    let sig = sign_with(key, unsafe { kSecKeyAlgorithmECDSASignatureDigestX962SHA256 }, &digest)?;
    println!("B sign ok after {:?}, sig_len={}", t.elapsed(), sig.len());
    // Verification uses only the public key (re-import from the exported point via the public key ref).
    let p = unsafe { SecKeyCopyPublicKey(key) };
    let mut e: CFErrorRef = ptr::null_mut();
    let ok = unsafe { SecKeyVerifySignature(p, kSecKeyAlgorithmECDSASignatureDigestX962SHA256, CFData::from_buffer(&digest).as_concrete_TypeRef(), CFData::from_buffer(&sig).as_concrete_TypeRef(), &mut e) };
    println!("B verify with public key only: {} (pub={})", if ok != 0 { "valid" } else { "INVALID" }, hex(&point[..8]));
    if ok == 0 { return Err(cferr("verification INVALID", e)); }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["a-gen", kc, cn, out] => a_gen(kc, cn, out),
        ["a-sign", kc, cn, f] => a_sign(kc, cn, f),
        ["b-gen", m] => b_gen(m),
        ["b-sign", m] => b_sign(m),
        _ => Err("usage: nx a-gen|a-sign|b-gen|b-sign ...".into()),
    };
    if let Err(e) = r { eprintln!("ERROR {e}"); std::process::exit(1); }
}
