import SwiftUI
import Foundation
import UIKit

// Gate 1: run a static musl aarch64 ELF natively (JIT-mapped, svc-patched)
// vs the identical compute compiled into the app. Median of 3 each,
// alternating. Gate 2: run real Fedora 44 aarch64 coreutils (dynamic
// glibc, ld.so loads libraries through the shim) from the embedded
// rootfs slice. No fabricated numbers: failures are shown as failures.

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

struct Gate2Command: Identifiable {
    let id = UUID()
    let label: String
    let guestPath: String
    let argv: [String]
}

struct Gate2Result: Identifiable {
    let id = UUID()
    var label: String = ""
    var ok: Bool = false
    var exitCode: Int = 0
    var output: String = ""
    var error: String = ""
    var smoke: String = ""
    var breadcrumbs: String = ""
    var syscallLog: String = ""
    var seconds: Double = 0
}

let gate2Commands: [Gate2Command] = [
    Gate2Command(label: "ls /", guestPath: "/usr/bin/ls",
                 argv: ["/usr/bin/ls", "/"]),
    Gate2Command(label: "ls /usr/bin", guestPath: "/usr/bin/ls",
                 argv: ["/usr/bin/ls", "/usr/bin"]),
    Gate2Command(label: "cat /etc/os-release", guestPath: "/usr/bin/cat",
                 argv: ["/usr/bin/cat", "/etc/os-release"]),
    Gate2Command(label: "uname -a", guestPath: "/usr/bin/uname",
                 argv: ["/usr/bin/uname", "-a"]),
    Gate2Command(label: "echo hello from Fedora coreutils",
                 guestPath: "/usr/bin/echo",
                 argv: ["/usr/bin/echo", "hello", "from", "Fedora", "coreutils"]),
    Gate2Command(label: "env", guestPath: "/usr/bin/env",
                 argv: ["/usr/bin/env"]),
    Gate2Command(label: "id", guestPath: "/usr/bin/id",
                 argv: ["/usr/bin/id"]),
    Gate2Command(label: "pwd", guestPath: "/usr/bin/pwd",
                 argv: ["/usr/bin/pwd"]),
    Gate2Command(label: "wc /etc/os-release", guestPath: "/usr/bin/wc",
                 argv: ["/usr/bin/wc", "/etc/os-release"]),
    Gate2Command(label: "head -n 3 /etc/os-release",
                 guestPath: "/usr/bin/head",
                 argv: ["/usr/bin/head", "-n", "3", "/etc/os-release"]),
    // --parallel=1: clone/pthread is Gate 3; single-threaded sort is
    // still the real Fedora binary doing real work.
    Gate2Command(label: "sort --parallel=1 /usr/share/linuxpad/hello.txt",
                 guestPath: "/usr/bin/sort",
                 argv: ["/usr/bin/sort", "--parallel=1",
                        "/usr/share/linuxpad/hello.txt"]),
    Gate2Command(label: "true", guestPath: "/usr/bin/true",
                 argv: ["/usr/bin/true"]),
]

func median(_ xs: [Double]) -> Double {
    let s = xs.sorted()
    return s.isEmpty ? 0 : s[s.count / 2]
}

struct ContentView: View {
    @State private var running = false
    @State private var outcome: RunOutcome? = nil
    @State private var diagnostics: String = ""
    @State private var jitNote: String = ""
    @State private var gate2Results: [Gate2Result] = []
    @State private var gate2Running = false
    @State private var gate2RunningLabel: String = ""
    @State private var runStartedAt: Date? = nil
    @State private var heartbeat = Date()
    @State private var tapLog: String = ""
    @State private var prepareStatus: String = ""
    @State private var preparing = false
    @State private var tracedNow: Int32 = 0
    @State private var guestStatus: String = ""
    @State private var prepareFailedThisAttach = false
    @Environment(\.scenePhase) private var scenePhase
    // 1s UI heartbeat while a run is active: if the seconds keep
    // ticking the app is alive (guest/acquisition working); if they
    // stop, the whole process is stopped (debugger holding it at
    // the TXM brk) -- that distinction is the v0.2.5 diagnostic.
    let heartbeatTimer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    func refreshDiagnostics() {
        var buf = [CChar](repeating: 0, count: 4096)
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
                Text("LinuxPad — Gate 2")
                    .font(.largeTitle).bold()
                Text("Gate 2: real Fedora 44 aarch64 coreutils (dynamic glibc) running natively in JIT memory. ld.so loads libc and friends through the syscall shim; files come from the embedded rootfs slice. Gate 1 (static musl bench) is below.")
                    .font(.body)

                Button(running ? "Running…" : "Run Gate 1 test") {
                    runTest()
                }
                .font(.title3).bold()
                .disabled(running || gate2Running || preparing)

                Button("Request JIT from StikDebug") { requestJIT() }
                    .font(.title3)
                    .disabled(running || gate2Running || preparing)
                if !jitNote.isEmpty {
                    Text(jitNote).font(.body)
                }
                if !prepareStatus.isEmpty {
                    Text(prepareStatus).font(.body).bold()
                }
                if tracedNow == 1 && lp_region_ready() == 0 && !preparing {
                    Button("Prepare executable region now") { startPrepare() }
                        .font(.title3)
                        .disabled(running || gate2Running)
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

                VStack(alignment: .leading, spacing: 10) {
                    Text("Gate 2 commands").font(.title2).bold()
                    Button(gate2Running ? "Running \(gate2RunningLabel)…" : "Run all Gate 2 commands") {
                        runGate2(gate2Commands)
                    }
                    .font(.title3).bold()
                    .disabled(gate2Running || running || preparing)
                    if gate2Running {
                        Text("Running \(gate2RunningLabel)… (\(lp_watchdog_seconds())s watchdog per command; a hung command reports a timeout instead of freezing)")
                            .font(.body)
                        Text(heartbeatText())
                            .font(.body.monospaced())
                        if !guestStatus.isEmpty {
                            Text(guestStatus)
                                .font(.body.monospaced())
                        }
                        Text("If heartbeat + guest counters keep moving, the guest is working/spinning and the watchdog will report a timeout with breadcrumbs. If both stop, the whole process is stopped (debugger) — screenshot it.")
                            .font(.body)
                        if !tapLog.isEmpty {
                            Text(tapLog).font(.callout.monospaced())
                        }
                    }
                    ForEach(gate2Commands) { cmd in
                        Button(cmd.label) { runGate2([cmd]) }
                            .font(.body.monospaced())
                            .disabled(gate2Running || running || preparing)
                    }
                    ForEach(gate2Results) { res in
                        VStack(alignment: .leading, spacing: 6) {
                            Text("$ \(res.label)")
                                .font(.headline.monospaced())
                            if res.ok {
                                Text("exit \(res.exitCode) in \(String(format: "%.3f", res.seconds)) s")
                                    .font(.body)
                            } else {
                                Text("FAILED: \(res.error)").font(.body)
                            }
                            if !res.output.isEmpty {
                                Text(res.output)
                                    .font(.callout.monospaced())
                                    .textSelection(.enabled)
                            }
                            section("Smoke", res.smoke)
                            section("Breadcrumbs", res.breadcrumbs)
                            DisclosureGroup("Syscall log") {
                                Text(res.syscallLog)
                                    .font(.caption.monospaced())
                                    .textSelection(.enabled)
                            }
                        }
                    }
                }

                Text("Gate 1").font(.title2).bold()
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
        .onChange(of: scenePhase) { phase in
            // Returning from StikDebug: diagnostics must reflect the
            // attach that just happened, not the pre-attach snapshot
            // (v0.2.5 screenshot showed CS_DEBUGGED: no + "no
            // acquisition attempted yet" during a frozen run because
            // diagnostics only refreshed onAppear/manual/after-run).
            if phase == .active { refreshDiagnostics() }
        }
        .onReceive(heartbeatTimer) { now in
            heartbeat = now
            var gbuf = [CChar](repeating: 0, count: 512)
            lp_guest_status(&gbuf, gbuf.count)
            guestStatus = String(cString: gbuf)
            // Live diagnostics once a second: P_TRACED and the
            // acquisition log stay current while a run is active.
            refreshDiagnostics()
            // v0.2.6: prepare the executable region IMMEDIATELY when
            // the debugger attaches, while universal.js is in its
            // dispatch loop. Deferring the TXM brk until a command
            // tap froze on device even with the debugger attached:
            // by tap time the script may no longer be servicing
            // breakpoints, and the brk stops the whole process.
            // Level-triggered, not edge: v0.2.6 consumed the attach
            // transition if a run was active that second, so
            // auto-prepare never fired and the tap-time brk froze.
            let traced = lp_jit_traced()
            tracedNow = traced
            if traced == 0 { prepareFailedThisAttach = false }
            if traced == 1 && lp_region_ready() == 0
                && !prepareFailedThisAttach
                && !preparing && !running && !gate2Running {
                startPrepare()
            }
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

    func startPrepare() {
        preparing = true
        prepareStatus = "Debugger attached — preparing executable region now (app pauses briefly while StikDebug prepares it)…"
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
            DispatchQueue.global(qos: .userInitiated).async {
                var errBuf = [CChar](repeating: 0, count: 768)
                let rc = lp_prepare_region(&errBuf, errBuf.count)
                let err = String(cString: errBuf)
                DispatchQueue.main.async {
                    preparing = false
                    if rc != 0 { prepareFailedThisAttach = true }
                    prepareStatus = rc == 0
                        ? "Executable region ready. Tap a Gate 2 command."
                        : "Region prepare failed: \(err)"
                    refreshDiagnostics()
                }
            }
        }
    }

    func heartbeatText() -> String {
        guard let start = runStartedAt else { return "" }
        let elapsed = Int(heartbeat.timeIntervalSince(start))
        return "heartbeat: app alive, \(elapsed)s since run tapped"
    }

    func runTest() {
        if lp_region_ready() == 0 {
            outcome = RunOutcome(error: preparing
                ? "Executable region is still preparing — wait for \"Executable region ready\", then run again. No request was sent from this tap."
                : "Executable region is not ready, so no StikDebug request was sent from this tap. Tap \"Request JIT from StikDebug\", approve with universal.js, wait for \"Executable region ready\", then run again.")
            refreshDiagnostics()
            return
        }
        tapLog = "tap Gate 1 at \(Date()) mainThread=\(Thread.isMainThread) P_TRACED=\(lp_jit_traced())"
        refreshDiagnostics()
        running = true
        runStartedAt = Date()
        heartbeat = Date()
        outcome = nil
        // Let SwiftUI render the running state BEFORE any guest or
        // acquisition work starts (v0.2.4 froze with buttons still
        // blue: the background thread reached the TXM brk and the
        // debugger stopped the process before the first render).
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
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
            DispatchQueue.main.async { outcome = o; running = false; runStartedAt = nil; refreshDiagnostics() }
        }
        }
    }

    func runGate2(_ commands: [Gate2Command]) {
        if lp_region_ready() == 0 {
            gate2Results = [Gate2Result(
                label: commands.first?.label ?? "Gate 2",
                error: preparing
                    ? "Executable region is still preparing — wait for \"Executable region ready\", then run again. No request was sent from this tap."
                    : "Executable region is not ready, so no StikDebug request was sent from this tap. Tap \"Request JIT from StikDebug\", approve with universal.js, wait for \"Executable region ready\", then run again.")]
            refreshDiagnostics()
            return
        }
        tapLog = "tap Gate 2 \(commands.first?.label ?? "") at \(Date()) mainThread=\(Thread.isMainThread) P_TRACED=\(lp_jit_traced())"
        refreshDiagnostics()
        gate2Running = true
        gate2RunningLabel = commands.first?.label ?? ""
        runStartedAt = Date()
        heartbeat = Date()
        gate2Results = []
        // Render-first delay, same reason as runTest above.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
        DispatchQueue.global(qos: .userInitiated).async {
            guard let rootfs = Bundle.main.path(forResource: "rootfs", ofType: nil) else {
                DispatchQueue.main.async {
                    gate2Results = [Gate2Result(label: "rootfs",
                        error: "rootfs slice missing from app bundle.")]
                    gate2Running = false; gate2RunningLabel = ""; runStartedAt = nil
                }
                return
            }
            var results: [Gate2Result] = []
            for cmd in commands {
                DispatchQueue.main.async { gate2RunningLabel = cmd.label }
                var res = Gate2Result(label: cmd.label)
                let cArgv: [UnsafePointer<CChar>?] =
                    cmd.argv.map { UnsafePointer(strdup($0)) }
                var r = rootfs.withCString { rootPtr in
                    cmd.guestPath.withCString { guestPtr in
                        cArgv.withUnsafeBufferPointer { buf in
                            lp_run_command(rootPtr, guestPtr,
                                           buf.baseAddress,
                                           Int32(cmd.argv.count))
                        }
                    }
                }
                cArgv.forEach { free(UnsafeMutableRawPointer(mutating: $0)) }
                res.ok = r.ok != 0
                res.exitCode = Int(r.exit_code)
                res.seconds = r.seconds
                res.output = String(cString: r.output)
                res.syscallLog = String(cString: r.syscall_log)
                res.error = withUnsafeBytes(of: &r.error) { raw in
                    String(cString: raw.baseAddress!.assumingMemoryBound(to: CChar.self))
                }
                res.smoke = withUnsafeBytes(of: &r.smoke) { raw in
                    String(cString: raw.baseAddress!.assumingMemoryBound(to: CChar.self))
                }
                res.breadcrumbs = withUnsafeBytes(of: &r.breadcrumbs) { raw in
                    String(cString: raw.baseAddress!.assumingMemoryBound(to: CChar.self))
                }
                free(r.output); free(r.syscall_log)
                results.append(res)
                let snapshot = results
                DispatchQueue.main.async { gate2Results = snapshot }
                if !res.ok { break }
            }
            DispatchQueue.main.async {
                gate2Running = false
                gate2RunningLabel = ""
                runStartedAt = nil
                refreshDiagnostics()
            }
        }
        }
    }
}
