// THROWAWAY spike (EPIC-0B M2 gate, "registry anchor"). Swift, no custom crypto: CryptoKit (SHA-256, P-256 ECDSA,
// Secure Enclave) and the legacy SecKeychain* API (the only one with a per-binary trusted-application ACL).
// Scratch file keychains only, always passed by absolute path; nothing here touches the login/default keychain.
//
// C1 keychain anchor primitives (generic-password item, ACL = this binary [+ ANCHOR_TRUST=path:path]):
//   anchor kc-put <kc> <svc> <acct> <text>   create; ANCHOR_REPLACE=1 deletes an existing item first;
//                                            ANCHOR_TRUST_SELF=0 leaves this binary off the ACL
//   anchor kc-get <kc> <svc> <acct>          read with user interaction DISABLED. exit 0 found, 10 NOT FOUND,
//                                            11 DENIED / would need a prompt, 12 other error
//   anchor kc-del <kc> <svc> <acct>          find the item WITHOUT reading its data, then SecKeychainItemDelete
// C2/C3 registry chain + anchor (state dir holds registry.txt and se.blob; anchor item lives in <kc>):
//   anchor setup  <state> <kc> <devices>     new SE key, genesis record, terminal confirmation, anchor
//   anchor change <state> <kc> <devices>     new record signed by the CURRENT key (needs presence), anchor update
//   anchor rotate <state> <kc>               new SE key; the record carrying it is signed by the OLD key
//   anchor verify <state> <kc> [expect-fp]   what the host does at every start; exit codes below
//   anchor forge-rotate <state> [pubhex]     TEST ONLY (attacker simulation): append a record signed by whatever
//                                            key is in <state>/se.blob, with that key (or [pubhex]) as new_pubkey
// Anchor = (counter, head recordDigest = SHA-256 of the full canonical record incl. prev + sig), NOT a key fingerprint:
//   a chain is identified by its head digest, so a spliced chain that merely ends in the victim's key cannot match.
// verify exit codes: 0 ok | 3 no registry (fail closed, all devices unpaired) | 4 registry but no anchor |
//   5 anchor unreadable (denied / prompt) | 6 fingerprint mismatch (anchor or operator pin) | 7 chain/devices invalid |
//   8 rollback (registry counter below anchor counter)
// Env: ANCHOR_PRESENCE=0 makes test keys WITHOUT userPresence (logic tests only); ANCHOR_UI=1 lets the system show
//   the presence prompt (default: interaction disabled, a needed presence check fails with -1004);
//   ANCHOR_TEST_CONFIRM=1 skips the /dev/tty confirmation; KC_PASSWORD = scratch keychain password.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

let env = ProcessInfo.processInfo.environment
let SVC = "gentle-remote-registry-anchor", ACCT = "se-pubkey"
let ZERO = String(repeating: "0", count: 64)

func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
func unhex(_ s: String) -> Data? {
    var out = Data(); var it = s.makeIterator()
    while let a = it.next() { guard let b = it.next(), let v = UInt8(String([a, b]), radix: 16) else { return nil }; out.append(v) }
    return out
}
func sha(_ s: String) -> String { hex(Data(SHA256.hash(data: Data(s.utf8)))) }
func err(_ s: String) { FileHandle.standardError.write(Data((s + "\n").utf8)) }
func die(_ code: Int32, _ s: String) -> Never { err(s); exit(code) }
func loud(_ title: String, _ lines: [String]) {
    let bar = String(repeating: "!", count: 72)
    err(bar); err("!! " + title); lines.forEach { err("!!   " + $0) }; err(bar)
}
func group(_ h: String) -> String { stride(from: 0, to: h.count, by: 8).map { String(h.dropFirst($0).prefix(8)) }.joined(separator: " ") }
func selfPath() -> String { Bundle.main.executablePath ?? CommandLine.arguments[0] }

// ---------------------------------------------------------------- keychain (C1)
func openKC(_ path: String) -> SecKeychain {
    SecKeychainSetUserInteractionAllowed(false)
    var kc: SecKeychain?
    var st = SecKeychainOpen(path, &kc)
    guard st == 0, let k = kc else { die(12, "ERROR SecKeychainOpen \(st)") }
    let pw = Array((env["KC_PASSWORD"] ?? "dummy").utf8)
    st = pw.withUnsafeBytes { SecKeychainUnlock(k, UInt32(pw.count), $0.baseAddress, true) }
    guard st == 0 else { die(12, "ERROR SecKeychainUnlock \(st)") }
    return k
}
enum KR { case found(Data), notFound, denied(Int32), other(Int32) }
func classify(_ st: OSStatus) -> KR {
    switch st {
    case -25300: return .notFound
    case -25293, -25308, -128, -60008, -25291: return .denied(st)  // authFailed, interactionNotAllowed, canceled, ...
    default: return .other(st)
    }
}
func kcRead(_ k: SecKeychain, _ svc: String, _ acct: String) -> KR {
    var len: UInt32 = 0; var data: UnsafeMutableRawPointer?
    let st = SecKeychainFindGenericPassword(k, UInt32(svc.utf8.count), svc, UInt32(acct.utf8.count), acct, &len, &data, nil)
    guard st == 0, let d = data else { return classify(st) }
    let out = Data(bytes: d, count: Int(len))
    SecKeychainItemFreeContent(nil, d)
    return .found(out)
}
func kcDelete(_ k: SecKeychain, _ svc: String, _ acct: String) -> OSStatus {
    var item: SecKeychainItem?   // data pointers nil: the secret is not read, so no ACL decrypt check is involved
    let st = SecKeychainFindGenericPassword(k, UInt32(svc.utf8.count), svc, UInt32(acct.utf8.count), acct, nil, nil, &item)
    guard st == 0, let i = item else { return st }
    return SecKeychainItemDelete(i)
}
func kcPut(_ k: SecKeychain, _ svc: String, _ acct: String, _ value: Data, replace: Bool) -> OSStatus {
    if replace { let d = kcDelete(k, svc, acct); if d != 0 && d != -25300 { return d } }
    var paths: [String] = []
    if env["ANCHOR_TRUST_SELF"] != "0" { paths.append(selfPath()) }
    paths += (env["ANCHOR_TRUST"] ?? "").split(separator: ":").map(String.init)
    var apps: [SecTrustedApplication] = []
    for p in paths {
        var app: SecTrustedApplication?
        let st = SecTrustedApplicationCreateFromPath(p, &app)
        guard st == 0, let a = app else { return st }
        apps.append(a)
    }
    var access: SecAccess?
    var st = SecAccessCreate("gentle-remote registry anchor (spike)" as CFString, apps as CFArray, &access)
    guard st == 0 else { return st }
    var sb = Array(svc.utf8), ab = Array(acct.utf8)
    var item: SecKeychainItem?
    st = sb.withUnsafeMutableBytes { sp in
        ab.withUnsafeMutableBytes { ap in
            var attrs = [SecKeychainAttribute(tag: 0x73766365, length: UInt32(sp.count), data: sp.baseAddress),
                         SecKeychainAttribute(tag: 0x61636374, length: UInt32(ap.count), data: ap.baseAddress)]
            return attrs.withUnsafeMutableBufferPointer { bp -> OSStatus in
                var list = SecKeychainAttributeList(count: 2, attr: bp.baseAddress)
                return value.withUnsafeBytes { vp in
                    SecKeychainItemCreateFromContent(.genericPasswordItemClass, &list, UInt32(value.count), vp.baseAddress, k, access, &item)
                }
            }
        }
    }
    return st
}

// ---------------------------------------------------------------- anchor value
enum Anchor { case ok(head: String, counter: Int), missing, denied(Int32), bad(String) }
func anchorRead(_ k: SecKeychain) -> Anchor {
    switch kcRead(k, SVC, ACCT) {
    case .notFound: return .missing
    case .denied(let s): return .denied(s)
    case .other(let s): return .bad("keychain error \(s)")
    case .found(let d):
        let t = String(decoding: d, as: UTF8.self)
        let parts = t.split(separator: " ")
        guard parts.count == 3, parts[0] == "v2", parts[1].hasPrefix("head="), parts[2].hasPrefix("counter="), let c = Int(parts[2].dropFirst(8)) else { return .bad("malformed anchor") }
        return .ok(head: String(parts[1].dropFirst(5)), counter: c)
    }
}
func anchorWrite(_ k: SecKeychain, head: String, counter: Int) {
    let st = kcPut(k, SVC, ACCT, Data("v2 head=\(head) counter=\(counter)".utf8), replace: true)
    if st != 0 { die(12, "ERROR anchor write failed: OSStatus \(st)") }
}

// ---------------------------------------------------------------- registry chain (C2)
struct Rec {
    var counter: Int, prev: String, dd: String, pub: String, sig: String
    var body: String { "gr-registry-record-v1\ncounter=\(counter)\nprev=\(prev)\ndevices_digest=\(dd)\nnew_pubkey=\(pub)\n" }
    var full: String { body + "sig=\(sig)\n" }
}
struct Reg {
    var devices: String; var recs: [Rec]
    var text: String { "gr-registry-file-v1\ndevices=\(devices)\n" + recs.map { "record\n" + $0.full.split(separator: "\n").dropFirst().joined(separator: "\n") + "\n" }.joined() }
}
func parseReg(_ t: String) -> Reg? {
    var lines = t.components(separatedBy: "\n"); if lines.last == "" { lines.removeLast() }
    guard lines.count >= 2, lines[0] == "gr-registry-file-v1", lines[1].hasPrefix("devices=") else { return nil }
    var reg = Reg(devices: String(lines[1].dropFirst(8)), recs: [])
    var i = 2
    while i < lines.count {
        guard lines[i] == "record", i + 5 <= lines.count - 1 else { return nil }
        let f = Array(lines[(i + 1)...(i + 5)])
        guard f[0].hasPrefix("counter="), f[1].hasPrefix("prev="), f[2].hasPrefix("devices_digest="), f[3].hasPrefix("new_pubkey="), f[4].hasPrefix("sig="), let c = Int(f[0].dropFirst(8)) else { return nil }
        reg.recs.append(Rec(counter: c, prev: String(f[1].dropFirst(5)), dd: String(f[2].dropFirst(15)), pub: String(f[3].dropFirst(11)), sig: String(f[4].dropFirst(4))))
        i += 6
    }
    return reg
}
func chainCheck(_ reg: Reg) -> String? {   // nil = valid, else the reason
    guard !reg.recs.isEmpty else { return "no records" }
    var signer = reg.recs[0].pub, prev = ZERO, n = 1
    for r in reg.recs {
        if r.counter != n { return "record \(n): counter is \(r.counter)" }
        if r.prev != prev { return "record \(n): prev digest does not match the previous record" }
        guard let pk = unhex(signer).flatMap({ try? P256.Signing.PublicKey(x963Representation: $0) }),
              let sg = unhex(r.sig).flatMap({ try? P256.Signing.ECDSASignature(rawRepresentation: $0) }),
              pk.isValidSignature(sg, for: Data(r.body.utf8)) else {
            return "record \(n): signature does not verify under the \(n == 1 ? "genesis" : "previous") key (a key change needs the OLD key's signature)"
        }
        signer = r.pub; prev = sha(r.full); n += 1
    }
    if reg.recs.last!.dd != sha("devices=\(reg.devices)") { return "device list does not match the last signed record" }
    return nil
}
func regPath(_ s: String) -> String { s + "/registry.txt" }
func blobPath(_ s: String) -> String { s + "/se.blob" }
func writeFile(_ p: String, _ t: String) {
    do { try t.write(toFile: p, atomically: true, encoding: .utf8); try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: p) }
    catch { die(12, "ERROR write \(p): \(error)") }
}

// ---------------------------------------------------------------- Secure Enclave
func makeKey() -> SecureEnclave.P256.Signing.PrivateKey {
    let flags: SecAccessControlCreateFlags = env["ANCHOR_PRESENCE"] == "0" ? [.privateKeyUsage] : [.privateKeyUsage, .userPresence]
    var e: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &e) else { die(12, "ERROR access control: \(e!.takeRetainedValue())") }
    do { return try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac) } catch { die(12, "ERROR SE key create: \(error)") }
}
func keyFrom(_ blob: Data) -> SecureEnclave.P256.Signing.PrivateKey {   // always through an LAContext: no UI unless ANCHOR_UI=1
    let ctx = LAContext(); if env["ANCHOR_UI"] != "1" { ctx.interactionNotAllowed = true }
    do { return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: ctx) }
    catch { die(12, "ERROR load key blob: \(error)") }
}
func loadKey(_ blob: String) -> SecureEnclave.P256.Signing.PrivateKey {
    keyFrom((try? Data(contentsOf: URL(fileURLWithPath: blob))) ?? Data())
}
func sign(_ key: SecureEnclave.P256.Signing.PrivateKey, _ body: String) -> String {
    do { return hex(try key.signature(for: Data(body.utf8)).rawRepresentation) }
    catch { let n = error as NSError; die(20, "REFUSED: no signature without user presence (domain=\(n.domain) code=\(n.code) \(n.localizedDescription))") }
}
func pubHex(_ k: SecureEnclave.P256.Signing.PrivateKey) -> String { hex(k.publicKey.x963Representation) }

func confirm(_ fp: String) {
    if env["ANCHOR_TEST_CONFIRM"] == "1" { print("[test mode: terminal confirmation auto-given]"); return }
    guard let t = fopen("/dev/tty", "r+") else { die(9, "REFUSED: no controlling terminal (confirmation must be typed at the terminal; piped stdin is ignored)") }
    fputs("New registry key fingerprint: \(group(fp))\nType the first 8 hex characters to confirm: ", t); fflush(t)
    var buf = [CChar](repeating: 0, count: 128)
    guard fgets(&buf, 128, t) != nil, String(cString: buf).trimmingCharacters(in: .whitespacesAndNewlines) == String(fp.prefix(8)) else { die(9, "REFUSED: confirmation did not match") }
}

// ---------------------------------------------------------------- host start-up check (C2 + C3)
func runVerify(_ state: String, _ kcPath: String, _ expect: String?) -> (Int32, Reg?) {
    let kc = openKC(kcPath)
    let regText = try? String(contentsOfFile: regPath(state), encoding: .utf8)
    let anchor = anchorRead(kc)
    guard let rt = regText else {
        if case .ok = anchor { loud("REGISTRY MISSING BUT ANCHOR PRESENT", ["registry.txt was removed or never written.", "FAIL CLOSED: no devices trusted. Re-pairing needs terminal confirmation + presence."]) }
        else { loud("NO REGISTRY", ["Never set up, or registry + anchor + key were wiped.", "FAIL CLOSED: all devices are unpaired. Re-pairing needs terminal confirmation + presence."]) }
        print("REFUSE no-registry (anchor: \(anchor))"); return (3, nil)
    }
    switch anchor {
    case .missing: loud("ANCHOR MISSING", ["A registry exists but its anchor item is gone (deleted?).", "FAIL CLOSED. Not trusting the registry key; operator must verify the fingerprint and re-anchor."]); print("REFUSE anchor-missing"); return (4, nil)
    case .denied(let s): loud("ANCHOR UNREADABLE", ["Keychain refused a silent read (OSStatus \(s)): the item was replaced by something whose ACL does not name this binary.", "FAIL CLOSED."]); print("REFUSE anchor-denied \(s)"); return (5, nil)
    case .bad(let w): loud("ANCHOR INVALID", [w]); print("REFUSE anchor-bad \(w)"); return (5, nil)
    case .ok: break
    }
    guard case .ok(let afp, let ac) = anchor else { return (5, nil) }
    guard let reg = parseReg(rt) else { loud("REGISTRY MALFORMED", ["FAIL CLOSED"]); print("REFUSE malformed"); return (7, nil) }
    if let why = chainCheck(reg) { loud("REGISTRY CHAIN INVALID", [why, "FAIL CLOSED"]); print("REFUSE chain: \(why)"); return (7, nil) }
    let last = reg.recs.last!
    if last.counter < ac { loud("REGISTRY ROLLBACK", ["registry counter \(last.counter) < anchored counter \(ac)", "FAIL CLOSED"]); print("REFUSE rollback"); return (8, nil) }
    // the anchored record must be exactly the anchored digest; prev links + chainCheck then prove genesis..anchor is that chain
    guard let anchored = reg.recs.first(where: { $0.counter == ac }), sha(anchored.full) == afp else {
        loud("REGISTRY RECORD DOES NOT MATCH THE ANCHOR", ["anchored record digest: \(group(afp))", "registry record at counter \(ac): \(reg.recs.first(where: { $0.counter == ac }).map { group(sha($0.full)) } ?? "(no such record)")", "FAIL CLOSED. Someone replaced the registry chain; do not re-anchor unless YOU did a rotation."])
        print("REFUSE anchor-mismatch"); return (6, nil)
    }
    let cur = sha(last.full)   // head record digest: what the operator/phone pins (with the counter)
    print("FINGERPRINT \(group(cur)) counter=\(last.counter) pubkey-fp=\(group(sha(last.pub)))")
    if let e = expect, e.lowercased().replacingOccurrences(of: " ", with: "") != cur {
        loud("FINGERPRINT DIFFERS FROM THE ONE YOU PINNED", ["pinned:  \(group(e.lowercased().replacingOccurrences(of: " ", with: "")))", "current: \(group(cur))", "FAIL CLOSED."]); print("REFUSE pin-mismatch"); return (6, nil)
    }
    if last.counter > ac { anchorWrite(kc, head: cur, counter: last.counter); print("anchor advanced \(ac) -> \(last.counter) (chain verified from the anchored key)") }
    print("OK devices=\(reg.devices) counter=\(last.counter)")
    return (0, reg)
}

// ---------------------------------------------------------------- commands
let a = CommandLine.arguments
guard a.count >= 3 else { die(2, "usage: anchor kc-put|kc-get|kc-del|setup|change|rotate|verify|forge-rotate ...") }
switch a[1] {
case "kc-put":
    guard a.count == 6 else { die(2, "usage: kc-put <kc> <svc> <acct> <text>") }
    let st = kcPut(openKC(a[2]), a[3], a[4], Data(a[5].utf8), replace: env["ANCHOR_REPLACE"] == "1")
    print(st == 0 ? "OK put" : "FAIL put OSStatus \(st)"); exit(st == 0 ? 0 : 1)
case "kc-get":
    switch kcRead(openKC(a[2]), a[3], a[4]) {
    case .found(let d): print("FOUND len=\(d.count) sha256-prefix=\(hex(Data(SHA256.hash(data: d))).prefix(8))"); exit(0)
    case .notFound: print("NOT_FOUND (-25300)"); exit(10)
    case .denied(let s): print("DENIED OSStatus \(s) (silent read refused; would need a prompt)"); exit(11)
    case .other(let s): print("OTHER OSStatus \(s)"); exit(12)
    }
case "kc-del":
    let st = kcDelete(openKC(a[2]), a[3], a[4]); print(st == 0 ? "OK deleted" : "FAIL delete OSStatus \(st)"); exit(st == 0 ? 0 : 1)
case "setup":
    guard a.count == 5 else { die(2, "usage: setup <state> <kc> <devices>") }
    try? FileManager.default.createDirectory(atPath: a[2], withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let kc = openKC(a[3])
    if FileManager.default.fileExists(atPath: regPath(a[2])) || FileManager.default.fileExists(atPath: blobPath(a[2])) { die(2, "REFUSED: state already initialised (wipe it explicitly first)") }
    if case .missing = anchorRead(kc) {} else { die(2, "REFUSED: an anchor item already exists in this keychain") }
    let key = keyFrom(makeKey().dataRepresentation); let pub = pubHex(key); let fp = sha(pub)
    print("FINGERPRINT \(group(fp))")
    confirm(fp)
    var r = Rec(counter: 1, prev: ZERO, dd: sha("devices=\(a[4])"), pub: pub, sig: "")
    r.sig = sign(key, r.body)   // genesis is signed by the new key: needs presence when the key has userPresence
    FileManager.default.createFile(atPath: blobPath(a[2]), contents: key.dataRepresentation, attributes: [.posixPermissions: 0o600])
    writeFile(regPath(a[2]), Reg(devices: a[4], recs: [r]).text)
    anchorWrite(kc, head: sha(r.full), counter: 1)
    print("OK setup counter=1 anchored")
case "verify":
    guard a.count >= 4 else { die(2, "usage: verify <state> <kc> [expect-fp]") }
    exit(runVerify(a[2], a[3], a.count > 4 ? a[4] : nil).0)
case "change", "rotate":
    guard a.count >= 4 else { die(2, "usage: change <state> <kc> <devices> | rotate <state> <kc>") }
    let (code, regOpt) = runVerify(a[2], a[3], nil)
    guard code == 0, var reg = regOpt else { die(code, "REFUSED: registry does not verify, nothing signed") }
    let kc = openKC(a[3]); let last = reg.recs.last!
    let old = loadKey(blobPath(a[2]))
    guard pubHex(old) == last.pub else { die(7, "REFUSED: key blob does not match the registry key") }
    var newKey: SecureEnclave.P256.Signing.PrivateKey? = nil
    var devices = reg.devices
    if a[1] == "change" { guard a.count == 5 else { die(2, "usage: change <state> <kc> <devices>") }; devices = a[4] } else { newKey = makeKey() }
    let newPub = newKey.map(pubHex) ?? last.pub
    var r = Rec(counter: last.counter + 1, prev: sha(last.full), dd: sha("devices=\(devices)"), pub: newPub, sig: "")
    r.sig = sign(old, r.body)   // signed by the CURRENT key: presence prompt here
    reg.devices = devices; reg.recs.append(r)
    if let nk = newKey {
        FileManager.default.createFile(atPath: blobPath(a[2]) + ".old", contents: old.dataRepresentation, attributes: [.posixPermissions: 0o600])
        FileManager.default.createFile(atPath: blobPath(a[2]), contents: nk.dataRepresentation, attributes: [.posixPermissions: 0o600])
        print("rotated: new FINGERPRINT \(group(sha(newPub))) (re-pin it)")
    }
    writeFile(regPath(a[2]), reg.text)
    anchorWrite(kc, head: sha(r.full), counter: r.counter)
    print("OK \(a[1]) counter=\(r.counter) anchored")
case "forge-rotate":
    guard var reg = parseReg((try? String(contentsOfFile: regPath(a[2]), encoding: .utf8)) ?? "") else { die(2, "no registry to forge on") }
    let k = loadKey(blobPath(a[2])); let last = reg.recs.last!
    var r = Rec(counter: last.counter + 1, prev: sha(last.full), dd: sha("devices=\(reg.devices)"), pub: a.count > 3 ? a[3] : pubHex(k), sig: "")
    r.sig = sign(k, r.body); reg.recs.append(r); writeFile(regPath(a[2]), reg.text)
    print("forged record appended (signed by the attacker's key, not by the previous key)")
default: die(2, "unknown command")
}
