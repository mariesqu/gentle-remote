//! THROWAWAY spike (gentle-remote EPIC-0B spike 4, T6b): a generic-password item (the
//! registry HMAC key) in a *scratch* keychain whose ACL trusts only this binary.
//!
//!   kc create <keychain> <service> <account>   add a random 32-byte item, ACL = this binary only
//!   kc read   <keychain> <service> <account>   read it with user interaction DISABLED:
//!                                              a read that would show a prompt fails instead
//!   kc id                                      prints the build id compiled in
//!
//! Always pass the scratch keychain explicitly by path; this never touches the default or
//! login keychain. Uses the legacy file-based keychain API (SecKeychain*, deprecated but the
//! only API that supports a per-binary trusted-application ACL).
//! Only a 4-byte fingerprint of the (dummy) key is printed.

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::string::CFString;
use core_foundation_sys::array::CFArrayRef;
use core_foundation_sys::base::CFTypeRef;
use core_foundation_sys::string::CFStringRef;
use std::ffi::{c_char, c_void, CString};
use std::io::Read;
use std::ptr;

type OSStatus = i32;
type Ref = *mut c_void;

#[repr(C)]
struct Attr { tag: u32, length: u32, data: *mut c_void }
#[repr(C)]
struct AttrList { count: u32, attr: *mut Attr }

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecKeychainOpen(path: *const c_char, keychain: *mut Ref) -> OSStatus;
    fn SecKeychainUnlock(keychain: Ref, len: u32, password: *const c_void, use_password: u8) -> OSStatus;
    fn SecKeychainSetUserInteractionAllowed(allowed: u8) -> OSStatus;
    fn SecTrustedApplicationCreateFromPath(path: *const c_char, app: *mut Ref) -> OSStatus;
    fn SecAccessCreate(descriptor: CFStringRef, trusted: CFArrayRef, access: *mut Ref) -> OSStatus;
    fn SecKeychainItemCreateFromContent(class: u32, attrs: *const AttrList, len: u32, data: *const c_void, keychain: Ref, access: Ref, item: *mut Ref) -> OSStatus;
    fn SecKeychainFindGenericPassword(
        keychain_or_array: CFTypeRef, service_len: u32, service: *const c_char, account_len: u32, account: *const c_char,
        password_len: *mut u32, password: *mut *mut c_void, item: *mut Ref,
    ) -> OSStatus;
    fn SecKeychainItemFreeContent(attr_list: *mut c_void, data: *mut c_void) -> OSStatus;
}

fn check(what: &str, status: OSStatus) -> Result<(), String> {
    if status == 0 { Ok(()) } else { Err(format!("{what}: OSStatus {status}{}", describe(status))) }
}

fn describe(status: OSStatus) -> &'static str {
    match status {
        -25308 => " (errSecInteractionNotAllowed: access would require a user prompt)",
        -25293 => " (errSecAuthFailed)",
        -128 => " (errAuthorizationCanceled / user canceled)",
        -25300 => " (errSecItemNotFound)",
        -25292 => " (errSecReadOnly)",
        -61 => " (write permission)",
        -25307 => " (errSecNoDefaultKeychain)",
        _ => "",
    }
}

fn open(path: &str) -> Result<Ref, String> {
    let c = CString::new(path).map_err(|e| e.to_string())?;
    let mut kc: Ref = ptr::null_mut();
    check("SecKeychainOpen", unsafe { SecKeychainOpen(c.as_ptr(), &mut kc) })?;
    // The scratch keychain's password is a dummy; unlock it so a locked keychain is never the
    // reason for a prompt. (Production: the login keychain is unlocked by the user session.)
    // KC_PASSWORD (set by run-interactive.sh) overrides the default dummy password.
    let pw = std::env::var("KC_PASSWORD").unwrap_or_else(|_| "dummy".into());
    check("SecKeychainUnlock", unsafe { SecKeychainUnlock(kc, pw.len() as u32, pw.as_ptr().cast(), 1) })?;
    Ok(kc)
}

fn create(kc_path: &str, service: &str, account: &str) -> Result<(), String> {
    unsafe { SecKeychainSetUserInteractionAllowed(0) };
    let kc = open(kc_path)?;
    let mut key = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut key)).map_err(|e| e.to_string())?;
    // Trusted application list = this very binary (its code requirement, taken from its signature).
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let me_c = CString::new(me.to_str().unwrap()).unwrap();
    let mut app: Ref = ptr::null_mut();
    check("SecTrustedApplicationCreateFromPath", unsafe { SecTrustedApplicationCreateFromPath(me_c.as_ptr(), &mut app) })?;
    let app_cf = unsafe { CFType::wrap_under_create_rule(app as CFTypeRef) };
    let trusted = CFArray::from_CFTypes(&[app_cf]);
    let descriptor = CFString::new("gentle-remote registry key (spike)");
    let mut access: Ref = ptr::null_mut();
    check("SecAccessCreate", unsafe { SecAccessCreate(descriptor.as_concrete_TypeRef(), trusted.as_concrete_TypeRef(), &mut access) })?;
    // The ACL is given at creation (SecKeychainItemSetAccess afterwards blocks in securityd).
    let mut attrs = [
        Attr { tag: 0x7376_6365, length: service.len() as u32, data: service.as_ptr() as *mut c_void }, // 'svce'
        Attr { tag: 0x6163_6374, length: account.len() as u32, data: account.as_ptr() as *mut c_void }, // 'acct'
    ];
    let list = AttrList { count: 2, attr: attrs.as_mut_ptr() };
    let mut item: Ref = ptr::null_mut();
    check("SecKeychainItemCreateFromContent", unsafe {
        SecKeychainItemCreateFromContent(0x6765_6E70 /* 'genp' */, &list, key.len() as u32, key.as_ptr().cast(), kc, access, &mut item)
    })?;
    println!("created item service={service} account={account} fingerprint={:02x}{:02x}{:02x}{:02x} trusted={}", key[0], key[1], key[2], key[3], me.display());
    Ok(())
}

fn read(kc_path: &str, service: &str, account: &str) -> Result<(), String> {
    // Never show a prompt: a read that needs one fails with -25308 instead.
    unsafe { SecKeychainSetUserInteractionAllowed(0) };
    let kc = open(kc_path)?;
    let (s, a) = (CString::new(service).unwrap(), CString::new(account).unwrap());
    let (mut len, mut data): (u32, *mut c_void) = (0, ptr::null_mut());
    check("SecKeychainFindGenericPassword", unsafe {
        SecKeychainFindGenericPassword(kc as CFTypeRef, service.len() as u32, s.as_ptr(), account.len() as u32, a.as_ptr(), &mut len, &mut data, ptr::null_mut())
    })?;
    let bytes = unsafe { std::slice::from_raw_parts(data as *const u8, len as usize) }.to_vec();
    unsafe { SecKeychainItemFreeContent(ptr::null_mut(), data) };
    println!("read ok len={} fingerprint={:02x}{:02x}{:02x}{:02x}", bytes.len(), bytes[0], bytes[1], bytes[2], bytes[3]);
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["create", kc, svc, acct] => create(kc, svc, acct),
        ["read", kc, svc, acct] => read(kc, svc, acct),
        ["id"] => { println!("build-id={}", option_env!("KC_BUILD_ID").unwrap_or("0")); Ok(()) }
        _ => Err("usage: kc create|read <keychain> <service> <account> | kc id".into()),
    };
    if let Err(e) = result {
        eprintln!("ERROR {e}");
        std::process::exit(1);
    }
}
