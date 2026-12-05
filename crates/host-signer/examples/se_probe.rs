//! ADR-0016 Q2 hardware probe (not shipped code): can `security-framework` 3.x, safe APIs only,
//! (a) create a non-permanent Secure Enclave P-256 key, sign and verify, and (b) hand back
//! something that persists the key the way design B needs (a blob in a 0600 file, reloaded
//! later in a fresh `SecKey`)?
//!
//! The key is created with `privateKeyUsage` only, NO `userPresence`, so nothing can prompt.
//! It prints each step as `PASS` or `FAIL` with the OSStatus / CFError code. It prints key
//! lengths and public key bytes only; the private key never leaves the Enclave.
//!
//! Run: `cargo run -p gentle-remote-host-signer --example se_probe` (macOS with a Secure Enclave).

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("se_probe: macOS only");
}

#[cfg(target_os = "macos")]
fn main() {
    probe::run();
}

#[cfg(target_os = "macos")]
mod probe {
    use core_foundation::base::TCFType;
    use core_foundation::error::CFError;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use security_framework::access_control::{ProtectionMode, SecAccessControl};
    use security_framework::item::{
        AddRef, ItemAddOptions, ItemAddValue, ItemClass, ItemSearchOptions, KeyClass, Location,
    };
    use security_framework::key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token};
    #[allow(deprecated)]
    use security_framework::os::macos::key::SecKeyExt;
    use security_framework::passwords_options::AccessControlOptions;

    fn cf(e: &CFError) -> String {
        format!(
            "CFError code={} domain={} desc={}",
            e.code(),
            e.domain(),
            e.description()
        )
    }

    fn report(step: &str, r: Result<String, String>) -> bool {
        match r {
            Ok(m) => {
                println!("PASS {step}: {m}");
                true
            }
            Err(m) => {
                println!("FAIL {step}: {m}");
                false
            }
        }
    }

    fn options(access: SecAccessControl, location: Option<Location>) -> GenerateKeyOptions {
        let mut o = GenerateKeyOptions::default();
        o.set_key_type(KeyType::ec())
            .set_size_in_bits(256)
            .set_token(Token::SecureEnclave)
            .set_access_control(access);
        if let Some(l) = location {
            o.set_location(l);
        }
        o
    }

    pub fn run() {
        // (a) key creation, access control privateKeyUsage only.
        let access = match SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            AccessControlOptions::PRIVATE_KEY_USAGE.bits(),
        ) {
            Ok(a) => {
                report("a1 access control privateKeyUsage", Ok("created".into()));
                a
            }
            Err(e) => {
                report(
                    "a1 access control privateKeyUsage",
                    Err(format!("OSStatus {}", e.code())),
                );
                return;
            }
        };
        let key = match SecKey::new(&options(access, None)) {
            Ok(k) => k,
            Err(e) => {
                report(
                    "a2 SecKey::new Secure Enclave P-256, non-permanent",
                    Err(cf(&e)),
                );
                return;
            }
        };
        report(
            "a2 SecKey::new Secure Enclave P-256, non-permanent",
            Ok("created".into()),
        );

        let public = key.public_key();
        let public_bytes = public
            .as_ref()
            .and_then(|p| p.external_representation())
            .map(|d| d.bytes().to_vec());
        report(
            "a3 public key external representation",
            match &public_bytes {
                Some(b) if b.len() == 65 && b[0] == 4 => {
                    Ok(format!("{} bytes, uncompressed SEC1", b.len()))
                }
                Some(b) => Err(format!("unexpected {} bytes", b.len())),
                None => Err(
                    "no public key / external representation (API returns Option, no status)"
                        .into(),
                ),
            },
        );

        let msg = b"gentle-remote host-signer probe";
        let sig = key.create_signature(Algorithm::ECDSASignatureMessageX962SHA256, msg);
        let der = match &sig {
            Ok(d) => {
                report(
                    "a4 sign (no userPresence)",
                    Ok(format!("DER signature, {} bytes", d.len())),
                );
                Some(d.clone())
            }
            Err(e) => {
                report("a4 sign (no userPresence)", Err(cf(e)));
                None
            }
        };
        if let (Some(der), Some(pb)) = (&der, &public_bytes) {
            let v = VerifyingKey::from_sec1_bytes(pb)
                .map_err(|_| "bad point".to_string())
                .and_then(|vk| {
                    let s = Signature::from_der(der).map_err(|_| "bad DER".to_string())?;
                    vk.verify(msg, &s)
                        .map_err(|_| "verification failed".to_string())
                });
            report(
                "a5 verify with p256 and the public key alone",
                v.map(|_| "valid".into()),
            );
            if let Some(p) = &public {
                let v = p.verify_signature(Algorithm::ECDSASignatureMessageX962SHA256, msg, der);
                report(
                    "a6 verify with SecKey public key",
                    v.map(|ok| format!("{ok}")).map_err(|e| cf(&e)),
                );
            }
        }

        // (b) persistence, every safe route the crate offers.
        report(
            "b1 private key external_representation (SecKeyCopyExternalRepresentation)",
            match key.external_representation() {
                Some(d) => Ok(format!("returned {} bytes (would be a blob)", d.len())),
                None => Err("None (the API drops the CFError; the spike saw OSStatus -4 errSecUnimplemented)".into()),
            },
        );

        let attrs = format!("{:?}", key.attributes().as_CFType());
        println!(
            "INFO b2 attributes of the Enclave key (descriptions of the key's attribute dictionary):\n{attrs}"
        );
        let label = key.application_label();
        report(
            "b3 application_label",
            label
                .as_ref()
                .map(|l| format!("{} bytes (hash of the public key)", l.len()))
                .ok_or_else(|| "None".to_string()),
        );

        if let Some(pb) = &public_bytes {
            let data = core_foundation::data::CFData::from_buffer(pb);
            #[allow(deprecated)]
            let r = SecKey::from_data(KeyType::ec(), &data);
            report(
                "b4 SecKey::from_data(ec, public key bytes) (SecKeyCreateFromData, the only create-from-data API)",
                r.map(|k| {
                    format!(
                        "public SecKey rebuilt; private? {}",
                        k.external_representation().is_some()
                    )
                })
                .map_err(|e| cf(&e)),
            );
        }

        if let Some(l) = &label {
            let r = ItemSearchOptions::new()
                .class(ItemClass::key())
                .key_class(KeyClass::private())
                .application_label(l)
                .load_refs(true)
                .search();
            report(
                "b5 keychain search by application label (is a non-permanent key findable?)",
                match r {
                    Ok(v) if v.is_empty() => Err("empty result".into()),
                    Ok(v) => Ok(format!("{} item(s) found", v.len())),
                    Err(e) => Err(format!("OSStatus {}", e.code())),
                },
            );
        }

        // Keychain-persistent routes: design B forbids them; probed only to record the outcome.
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            AccessControlOptions::PRIVATE_KEY_USAGE.bits(),
        )
        .expect("access control");
        match SecKey::new(&options(access, Some(Location::DataProtectionKeychain))) {
            Ok(k) => {
                report(
                    "b6 permanent key (DataProtectionKeychain)",
                    Ok("created; deleting it".into()),
                );
                report(
                    "b6 cleanup delete",
                    k.delete()
                        .map(|_| "deleted".into())
                        .map_err(|e| format!("OSStatus {}", e.code())),
                );
            }
            Err(e) => {
                report("b6 permanent key (DataProtectionKeychain)", Err(cf(&e)));
            }
        }

        let mut add = ItemAddOptions::new(ItemAddValue::Ref(AddRef::Key(key.clone())));
        add.set_location(Location::DataProtectionKeychain);
        match add.add() {
            Ok(()) => {
                report(
                    "b7 SecItemAdd of the Enclave key (DataProtectionKeychain)",
                    Ok("added; deleting it".into()),
                );
                report(
                    "b7 cleanup delete",
                    key.delete()
                        .map(|_| "deleted".into())
                        .map_err(|e| format!("OSStatus {}", e.code())),
                );
            }
            Err(e) => {
                report(
                    "b7 SecItemAdd of the Enclave key (DataProtectionKeychain)",
                    Err(format!("OSStatus {}", e.code())),
                );
            }
        }
    }
}
