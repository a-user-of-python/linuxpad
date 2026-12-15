import SwiftUI
import Foundation
import UIKit

// Gate 1: run a static musl aarch64 ELF natively (JIT-mapped, svc-patched)
// vs the identical compute compiled into the app. Median of 3 each,
// alternating. No fabricated numbers: failures are shown as failures.

struct RunOutcome {
    var guestTimes: [Double] = []
    var nativeTimes: [Double] = []
    var guestChecksum: String = ""
    var nativeChecksum: String = ""
    var svcSites: Int = 0
    var output: String = ""
    var syscallLog: String = ""
    var error: String = ""
    var method: String = ""
    var smoke: String = ""
    var breadcrumbs: String = ""
    var emulatedFaults: Int = 0
}

func median(_ xs: [Double]) -> Double {
    let s = xs.sorted()
    return s.isEmpty ? 0 : s[s.count / 2]
}

struct ContentView: View {
    @State private var running = false
    @State private var outcome: RunOutcome? = nil
    @State private var diagnostics: String = ""
    @State private var jitNote: String = ""

    func refreshDiagnostics() {
        var buf = [CChar](repeating: 0, count: 1024)
        lp_jit_diagnostics(&buf, buf.count)
        diagnostics = String(cString: buf)
    }

    // Ask StikDebug to attach its universal.js JIT script to this process.
    // StikDebug returns to LinuxPad; then tap Run Gate 1 test.
    func requestJIT() {
        let bundleID = Bundle.main.bundleIdentifier ?? "com.user.linuxpad"
        var c = URLComponents()
        c.scheme = "stikdebug"
        c.host = "enable-jit"
        c.queryItems = [
            URLQueryItem(name: "bundle-id", value: bundleID),
            URLQueryItem(name: "pid", value: String(getpid())),
            URLQueryItem(name: "script-name", value: "universal.js"),
        ]
        guard let url = c.url else { jitNote = "Could not build StikDebug URL."; return }
        if UIApplication.shared.canOpenURL(url) {
            jitNote = "Opening StikDebug — approve the JIT request there. It should bring you back here; then tap Run Gate 1 test."
            UIApplication.shared.open(url)
        } else {
            jitNote = "StikDebug not found (stikdebug:// scheme unavailable). Launch LinuxPad from StikDebug's JIT tab with the universal.js script instead."
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("LinuxPad — Gate 1")
                    .font(.largeTitle).bold()
                Text("Static musl aarch64 guest, run as native code in JIT memory with svc sites patched to a syscall shim, vs the identical compute compiled into this app. Median of 3 runs each, alternating.")
                    .font(.body)

                Button(running ? "Running…" : "Run Gate 1 test") {
                    runTest()
                }
                .font(.title3).bold()
                .disabled(running)

                Button("Request JIT from StikDebug") { requestJIT() }
                    .font(.title3)
                if !jitNote.isEmpty {
                    Text(jitNote).font(.body)
                }

                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("JIT diagnostics").font(.headline)
                        Button("Refresh") { refreshDiagnostics() }
                    }
                    Text(diagnostics.isEmpty ? "(tap Refresh)" : diagnostics)
                        .font(.callout.monospaced())
                        .textSelection(.enabled)
                }

                if let o = outcome {
                    if !o.error.isEmpty {
                        Text("Guest did not run")
                            .font(.title2).bold()
                        Text(o.error).font(.body)
                        if !o.method.isEmpty {
                            Text("Executable memory method: \(o.method)").font(.body)
                        }
                    } else {
                        resultsView(o)
                    }
                    section("Smoke guest", o.smoke)
                    section("Breadcrumbs", o.breadcrumbs)
                    section("Guest output", o.output)
                    section("Syscalls shimmed (\(o.svcSites) svc sites patched)", o.syscallLog)
                } else {
                    Text("Before running: tap Request JIT from StikDebug (approve there), or launch LinuxPad from StikDebug\u{2019}s JIT tab with the universal.js script. CS_DEBUGGED above should say YES before the first run.")
                        .font(.body)
                }
            }
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .onAppear { refreshDiagnostics() }
    }

    @ViewBuilder
    func resultsView(_ o: RunOutcome) -> some View {
        let g = median(o.guestTimes)
        let n = median(o.nativeTimes)
        VStack(alignment: .leading, spacing: 8) {
            Text("Results (median of 3)").font(.title2).bold()
            Text(String(format: "Guest (musl ELF, native): %.3f s", g)).font(.body)
            Text(String(format: "Native (in-app): %.3f s", n)).font(.body)
            if n > 0 {
                Text(String(format: "Guest / native ratio: %.2f×  (1.00 = same speed)", g / n))
                    .font(.body).bold()
            }
            Text("Guest checksum: \(o.guestChecksum)").font(.body.monospaced())
            Text("Native checksum: \(o.nativeChecksum)").font(.body.monospaced())
            if o.guestChecksum == o.nativeChecksum && !o.guestChecksum.isEmpty {
                Text("Checksums match — guest computed the right answer.")
                    .font(.body).bold()
            } else {
                Text("CHECKSUM MISMATCH — timing is not trustworthy.")
                    .font(.body).bold()
            }
            Text("Executable memory: \(o.method); emulated guest load/store faults: \(o.emulatedFaults)").font(.body)
            Text("All runs — guest: \(o.guestTimes.map { String(format: "%.3f", $0) }.joined(separator: ", ")) s; native: \(o.nativeTimes.map { String(format: "%.3f", $0) }.joined(separator: ", ")) s")
                .font(.callout)
        }
    }

    @ViewBuilder
    func section(_ title: String, _ body: String) -> some View {
        if !body.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text(title).font(.headline)
                Text(body)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
            }
        }
    }

    func runTest() {
        running = true
        outcome = nil
        DispatchQueue.global(qos: .userInitiated).async {
            var o = RunOutcome()
            guard let elfPath = Bundle.main.path(forResource: "guest", ofType: "elf") else {
                o.error = "guest.elf missing from app bundle."
                DispatchQueue.main.async { outcome = o; running = false }
                return
            }
            for _ in 0..<3 {
                // Native baseline first each round.
                let t0 = Date()
                let nativeSum = lp_native_bench()
                o.nativeTimes.append(Date().timeIntervalSince(t0))
                o.nativeChecksum = String(format: "%016llx", nativeSum)

                var r = elfPath.withCString { lp_run_guest($0) }
                o.svcSites = Int(r.svc_sites)
                o.emulatedFaults = Int(r.emulated_faults)
                o.method = withUnsafeBytes(of: &r.method) { raw in
                    String(cString: raw.baseAddress!.assumingMemoryBound(to: CChar.self))
                }
                o.smoke = withUnsafeBytes(of: &r.smoke) { raw in
                    String(cString: raw.baseAddress!.assumingMemoryBound(to: CChar.self))
                }
                o.breadcrumbs = withUnsafeBytes(of: &r.breadcrumbs) { raw in
                    String(cString: raw.baseAddress!.assumingMemoryBound(to: CChar.self))
                }
                o.output = String(cString: r.output)
                o.syscallLog = String(cString: r.syscall_log)
                if r.ok == 0 {
                    o.error = withUnsafeBytes(of: &r.error) { raw in
                        String(cString: raw.baseAddress!.assumingMemoryBound(to: CChar.self))
                    }
                    free(r.output); free(r.syscall_log)
                    break
                }
                o.guestTimes.append(r.seconds)
                if let line = o.output.split(separator: "\n").first(where: { $0.contains("checksum") }),
                   let hex = line.split(separator: " ").last {
                    o.guestChecksum = String(hex)
                }
                free(r.output); free(r.syscall_log)
            }
            DispatchQueue.main.async { outcome = o; running = false; refreshDiagnostics() }
        }
    }
}
