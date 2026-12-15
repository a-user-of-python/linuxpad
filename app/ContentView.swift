import SwiftUI
import Foundation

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
}

func median(_ xs: [Double]) -> Double {
    let s = xs.sorted()
    return s.isEmpty ? 0 : s[s.count / 2]
}

struct ContentView: View {
    @State private var running = false
    @State private var outcome: RunOutcome? = nil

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

                if let o = outcome {
                    if !o.error.isEmpty {
                        Text("Guest did not run")
                            .font(.title2).bold()
                        Text(o.error).font(.body)
                    } else {
                        resultsView(o)
                    }
                    section("Guest output", o.output)
                    section("Syscalls shimmed (\(o.svcSites) svc sites patched)", o.syscallLog)
                } else {
                    Text("Before running: enable JIT for LinuxPad (StikDebug). Without JIT the guest cannot be mapped executable and the test will say so plainly.")
                        .font(.body)
                }
            }
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
        }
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
            DispatchQueue.main.async { outcome = o; running = false }
        }
    }
}
