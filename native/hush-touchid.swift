// Touch ID gate for hush.
//
// Deliberately tiny and deliberately honest about its scope: this proves a
// human with an enrolled fingerprint is physically at the machine right now.
// It does NOT protect the identity key at rest — that needs a Secure Enclave
// key (native/hush-enclave.swift, CryptoKit dataRepresentation; see docs/BIOMETRY.md).
//
// Usage:
//   hush-touchid check            print "yes|no <type>"
//   hush-touchid auth <reason>    prompt for Touch ID / Face ID
//
// Exit codes:  0 = authenticated, 1 = denied/cancelled, 2 = unavailable.
//
// Build:  swiftc -O hush-touchid.swift -o hush-touchid

import Foundation
import LocalAuthentication

let args = CommandLine.arguments

if args.count == 2 && (args[1] == "check" || args[1] == "--check") {
    let ctx = LAContext()
    var err: NSError?
    let can = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    // 1 = Touch ID, 2 = Face ID, 0 = none
    print("\(can ? "yes" : "no") \(ctx.biometryType.rawValue)")
    exit(can ? 0 : 2)
}

let reason: String
if args.count >= 3 && args[1] == "auth" {
    reason = args[2]
} else if args.count > 1 && args[1] != "check" && args[1] != "--check" {
    reason = args[1]
} else {
    reason = "unlock your hush vault"
}

let ctx = LAContext()
// No password fallback: if biometry fails we want the caller to decide,
// not to silently downgrade to something weaker.
ctx.localizedFallbackTitle = ""

var err: NSError?
guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
    FileHandle.standardError.write(
        "unavailable: \(err?.localizedDescription ?? "no biometry")\n".data(using: .utf8)!)
    exit(2)
}

let sem = DispatchSemaphore(value: 0)
var authorized = false
ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, _ in
    authorized = ok
    sem.signal()
}
sem.wait()

exit(authorized ? 0 : 1)
