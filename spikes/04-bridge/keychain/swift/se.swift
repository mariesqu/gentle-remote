// THROWAWAY spike (EPIC-0B M2 gate, Design B probe). CryptoKit Secure Enclave key with a wrapped-blob
// (dataRepresentation) that the app stores itself, so no keychain item and no keychain-access-groups
// entitlement are needed. No custom crypto: everything is CryptoKit / Secure Enclave.
//   se gen    <blobfile> <pubfile>            create SE key (privateKeyUsage|userPresence), write blob (0600) + public x963 hex
//   se sign   <blobfile> <sigfile> [ui]       re-load from blob and sign a fixed message; by default interaction is
//                                             DISABLED (LAContext.interactionNotAllowed) so a needed presence check
//                                             fails with a code instead of showing UI; "ui" lets the system prompt
//   se verify <pubfile> <sigfile>             verification with the public key ONLY (no SE, no prompt)
import CryptoKit
import Foundation
import LocalAuthentication

let msg = Data("gentle-remote registry digest (spike)".utf8)
func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
func unhex(_ s: String) -> Data {
    var out = Data(); var it = s.trimmingCharacters(in: .whitespacesAndNewlines).makeIterator()
    while let a = it.next(), let b = it.next() { out.append(UInt8(String([a, b]), radix: 16)!) }
    return out
}
func fail(_ what: String, _ e: Error) -> Never {
    let ns = e as NSError
    print("ERROR \(what): domain=\(ns.domain) code=\(ns.code) desc=\(ns.localizedDescription)")
    exit(1)
}

let a = CommandLine.arguments
guard a.count >= 3 else { print("usage: se gen|sign|verify ..."); exit(2) }
switch a[1] {
case "gen":
    var cfErr: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &cfErr) else {
        print("ERROR SecAccessControlCreateWithFlags: \(cfErr!.takeRetainedValue())"); exit(1)
    }
    do {
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac)
        FileManager.default.createFile(atPath: a[2], contents: key.dataRepresentation, attributes: [.posixPermissions: 0o600])
        try hex(key.publicKey.x963Representation).write(toFile: a[3], atomically: true, encoding: .utf8)
        print("OK gen: SE key created with userPresence; blob \(key.dataRepresentation.count) bytes written 0600; pub=\(hex(key.publicKey.x963Representation).prefix(16))...")
    } catch { fail("SecureEnclave.P256.Signing.PrivateKey(accessControl:)", error) }
case "sign":
    let ctx = LAContext()
    let ui = a.count > 4 && a[4] == "ui"
    if !ui { ctx.interactionNotAllowed = true }
    do {
        let blob = try Data(contentsOf: URL(fileURLWithPath: a[2]))
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: ctx)
        print("OK reload: key re-created from blob (no prompt yet); signing (ui=\(ui))")
        let t = Date()
        let sig = try key.signature(for: msg)
        try hex(sig.rawRepresentation).write(toFile: a[3], atomically: true, encoding: .utf8)
        print("OK sign after \(String(format: "%.2f", Date().timeIntervalSince(t)))s")
    } catch { fail("reload/sign", error) }
case "verify":
    do {
        let pub = try P256.Signing.PublicKey(x963Representation: unhex(try String(contentsOfFile: a[2], encoding: .utf8)))
        let sig = try P256.Signing.ECDSASignature(rawRepresentation: unhex(try String(contentsOfFile: a[3], encoding: .utf8)))
        print("verify with public key only: \(pub.isValidSignature(sig, for: msg) ? "valid" : "INVALID")")
    } catch { fail("verify", error) }
default: print("unknown command"); exit(2)
}
