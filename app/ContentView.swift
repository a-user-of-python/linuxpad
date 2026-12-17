import SwiftUI
import Foundation
import UIKit

// Gate 1: run a static musl aarch64 ELF natively (JIT-mapped, svc-patched)
// vs the identical compute compiled into the app. Median of 3 each,
// alternating. Gate 2: run real Fedora 44 aarch64 coreutils (dynamic
// glibc, ld.so loads libraries through the shim) from the embedded
// rootfs slice. No fabricated numbers: failures are shown as failures.
//
// Protocol (v0.2.9 UI order mirrors it):
//   1. Request JIT from StikDebug (universal.js attaches).
//   2. App auto-prepares the executable region while attached
//      (P_TRACED = yes), then shows "Executable region ready".
//   3. Detach in StikDebug (P_TRACED = no, region stays ready).
//   4. Run Gate 2 (or Gate 1). Running while still attached is
//      refused in the UI and in the loader: a guest brk would stop
//      the whole process under the debugger.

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
    // Start of the current prepare / Gate 1 / Gate 2 activity, for
    // the ticking elapsed clock (single-flight: never two at once).
    @State private var activityStartedAt: Date? = nil
    @State private var heartbeat = Date()
    @State private var tapLog: String = ""
    @State private var prepareStatus: String = ""
    @State private var preparing = false
    @State private var tracedNow: Int32 = 0
    @State private var regionReady = false
    @State private var guestStatus: String = ""
    @State private var prepareFailedThisAttach = false
    @State private var prepareFailures = 0
    @State private var prepareRetryAfter: Date? = nil
    @State private var jitRequestedAt: Date? = nil
    @State private var tickCount = 0
    @State private var copyNote: String = ""
    // Live copy of scenePhase for use inside asyncAfter closures: the
    // @Environment value captured by a closure is a snapshot from when
    // the view struct was created, @State storage is shared/live.
    @State private var currentPhase: ScenePhase = .active
    @Environment(\.scenePhase) private var scenePhase
    // 1s UI heartbeat: if the clock keeps ticking the app is alive
    // (guest/acquisition working); if it stops, the whole process is
    // stopped (debugger holding it at the TXM brk) -- that distinction
    // is the v0.2.5 diagnostic. Diagnostics text itself is refreshed
    // only while busy, on traced/region transitions, or every ~5s
    // idle (it is the expensive part, not the clock).
    let heartbeatTimer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var isBusy: Bool { preparing || running || gate2Running }

    var appVersion: String {
        (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "?"
    }
    var appBuild: String {
        (Bundle.main.infoDictionary?["CFBundleVersion"] as? String) ?? "?"
    }

    var statusLine: String {
        let tracedText = tracedNow == 1 ? "yes" : (tracedNow == 0 ? "no" : "unknown")
        let activity: String
        if preparing {
            activity = "preparing"
        } else if running {
            activity = "Gate 1 running"
        } else if gate2Running {
            activity = "Gate 2 running \(gate2RunningLabel)"
        } else {
            activity = "idle"
        }
        return "P_TRACED: \(tracedText) • region: \(regionReady ? "ready" : "not ready") • \(activity)"
    }

    func refreshDiagnostics() {
        var buf = [CChar](repeating: 0, count: 4096)
        lp_jit_diagnostics(&buf, buf.count)
        diagnostics = String(cString: buf)
    }

    func appendTapLog(_ line: String) {
        tapLog = tapLog.isEmpty ? line : tapLog + "\n" + line
        if tapLog.count > 4000 {
            tapLog = String(tapLog.suffix(4000))
        }
    }

    func copyDiagnostics() {
        UIPasteboard.general.string = """
            LinuxPad v\(appVersion) (build \(appBuild))
            \(statusLine)
            prepare: \(prepareStatus)
            tapLog: \(tapLog)
            guest: \(guestStatus)
            \(diagnostics)
            """
        copyNote = "Diagnostics copied."
    }

    // Ask StikDebug to attach its universal.js JIT script to this process.
    // StikDebug returns to LinuxPad; the region then auto-prepares while
    // attached. Detach in StikDebug before running anything.
    func requestJIT() {
        guard !running && !gate2Running && !preparing else { return }
        if lp_region_ready() == 1 {
            regionReady = true
            jitRequestedAt = nil
            jitNote = "Executable region is already ready — no JIT request needed. If P_TRACED says yes, detach in StikDebug, then run Gate 2."
            return
        }
        // A fresh request is a fresh attach: clear the prepare latch
        // and retry budget so auto-prepare can run again.
        prepareFailedThisAttach = false
        prepareFailures = 0
        prepareRetryAfter = nil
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
            jitRequestedAt = Date()
            jitNote = "Opening StikDebug — approve the JIT request there. It should bring you back here; wait for \"Executable region ready\", detach in StikDebug, then run Gate 2."
            UIApplication.shared.open(url, options: [:]) { success in
                DispatchQueue.main.async {
                    if success {
                        // Keep the waiting clock running unless the
                        // attach/prepare already finished meanwhile.
                        if jitRequestedAt == nil && lp_jit_traced() != 1
                            && lp_region_ready() == 0 {
                            jitRequestedAt = Date()
                        }
                    } else {
                        jitRequestedAt = nil
                        jitNote = "StikDebug did not open (open returned failure). Launch LinuxPad from StikDebug's JIT tab with the universal.js script instead."
                    }
                }
            }
        } else {
            jitRequestedAt = nil
            jitNote = "StikDebug not found (stikdebug:// scheme unavailable). Launch LinuxPad from StikDebug's JIT tab with the universal.js script instead."
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            // Pinned header: version/build + live status, always
            // visible without scrolling (screenshot-friendly).
            Text("LinuxPad — Gate 2")
                .font(.largeTitle).bold()
            Text("v\(appVersion) (build \(appBuild)) • \(heartbeat.formatted(date: .omitted, time: .standard))")
                .font(.callout.monospaced())
            Text(statusLine)
                .font(.callout.monospaced()).bold()
            Divider()
            ScrollView {
                // LazyVStack: Gate 2 results carry big syscall logs;
                // only visible rows should be built each heartbeat.
                LazyVStack(alignment: .leading, spacing: 16) {
                    Text("Gate 2: real Fedora 44 aarch64 coreutils (dynamic glibc) running natively in JIT memory. ld.so loads libc and friends through the syscall shim; files come from the embedded rootfs slice. Protocol: Request JIT, wait for the region to prepare while attached, detach in StikDebug, then run. Gate 1 (static musl bench) is below.")
                        .font(.body)

                    // 1. Request JIT.
                    Button("Request JIT from StikDebug") { requestJIT() }
                        .font(.title3).bold()
                        .disabled(running || gate2Running || preparing || regionReady)
                    if regionReady {
                        Text("Region ready — Request JIT is disabled. Detach in StikDebug if P_TRACED says yes, then run Gate 2.")
                            .font(.body)
                    }
                    if !jitNote.isEmpty {
                        Text(jitNote).font(.body)
                    }
                    if let requestedAt = jitRequestedAt, tracedNow != 1, !regionReady {
                        Text("Waiting for StikDebug attach… \(max(0, Int(heartbeat.timeIntervalSince(requestedAt))))s (approve universal.js there; P_TRACED should flip to yes)")
                            .font(.body.monospaced())
                    }

                    // 2. Prepare status (auto while attached).
                    if !prepareStatus.isEmpty {
                        Text(prepareStatus).font(.body).bold()
                    } else if !regionReady {
                        Text("Prepare status: waiting for debugger attach (P_TRACED: yes), then the region prepares automatically.")
                            .font(.body)
                    }
                    if tracedNow == 1 && !regionReady && !preparing {
                        Button("Prepare executable region now") { startPrepare(manual: true) }
                            .font(.title3)
                            .disabled(running || gate2Running)
                    }
                    if isBusy {
                        activityStatusView()
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("JIT diagnostics").font(.headline)
                            Button("Refresh") { refreshDiagnostics() }
                            Button("Copy") { copyDiagnostics() }
                            if !copyNote.isEmpty {
                                Text(copyNote).font(.callout)
                            }
                        }
                        Text(diagnostics.isEmpty ? "(tap Refresh)" : diagnostics)
                            .font(.callout.monospaced())
                            .textSelection(.enabled)
                        if !isBusy && !tapLog.isEmpty {
                            Text(tapLog)
                                .font(.callout.monospaced())
                                .textSelection(.enabled)
                        }
                    }

                    // 3. Gate 2.
                    Text("Gate 2 commands").font(.title2).bold()
                    Button(gate2Running ? "Running \(gate2RunningLabel)…" : "Run all Gate 2 commands") {
                        runGate2(gate2Commands)
                    }
                    .font(.title3).bold()
                    .disabled(gate2Running || running || preparing)
                    if gate2Running {
                        Text("Running \(gate2RunningLabel)… (\(lp_watchdog_seconds())s watchdog per command; a hung command reports a timeout instead of freezing)")
                            .font(.body)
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

                    // 4. Gate 1.
                    Text("Gate 1").font(.title2).bold()
                    Button(running ? "Running…" : "Run Gate 1 test") {
                        runTest()
                    }
                    .font(.title3).bold()
                    .disabled(running || gate2Running || preparing)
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
                        Text("Before running: tap Request JIT from StikDebug (approve there), or launch LinuxPad from StikDebug\u{2019}s JIT tab with the universal.js script. Wait until P_TRACED says yes and the region is ready, detach in StikDebug (P_TRACED: no, region: ready), then run.")
                            .font(.body)
                    }
                }
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(.horizontal)
        .padding(.top)
        .onAppear {
            currentPhase = scenePhase
            tracedNow = lp_jit_traced()
            regionReady = lp_region_ready() == 1
            refreshDiagnostics()
        }
        .onChange(of: scenePhase) { _, phase in
            currentPhase = phase
            if phase == .active {
                // Returning (e.g. from StikDebug): diagnostics must
                // reflect the attach that just happened, not the
                // pre-attach snapshot. A return to active also clears
                // the prepare latch/retry budget and the stale
                // "opening StikDebug" note; the waiting clock and
                // heartbeat auto-prepare take it from here.
                prepareFailedThisAttach = false
                prepareFailures = 0
                prepareRetryAfter = nil
                jitNote = ""
                tracedNow = lp_jit_traced()
                regionReady = lp_region_ready() == 1
                refreshDiagnostics()
            } else {
                let phaseName = phase == .background ? "background" : "inactive"
                appendTapLog("scene \(phaseName) at \(Date()) busy=\(isBusy) P_TRACED=\(lp_jit_traced()) regionReady=\(lp_region_ready() == 1) — heartbeat clock may jump; prepare only runs while active")
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didReceiveMemoryWarningNotification)) { _ in
            // Syscall logs are the biggest retained strings; drop
            // them first under memory pressure, keep results/errors.
            outcome?.syscallLog = ""
            gate2Results = gate2Results.map { res in
                var copy = res
                copy.syscallLog = ""
                return copy
            }
            appendTapLog("memory warning at \(Date()) — dropped syscall logs")
        }
        .onReceive(heartbeatTimer) { now in
            heartbeat = now
            tickCount += 1
            let traced = lp_jit_traced()
            let ready = lp_region_ready() == 1
            let transition = traced != tracedNow || ready != regionReady
            tracedNow = traced
            regionReady = ready
            if traced == 0 {
                prepareFailedThisAttach = false
                prepareFailures = 0
                prepareRetryAfter = nil
            }
            if traced == 1 || ready {
                jitRequestedAt = nil
            }
            if isBusy || transition {
                var gbuf = [CChar](repeating: 0, count: 512)
                lp_guest_status(&gbuf, gbuf.count)
                guestStatus = String(cString: gbuf)
            }
            if isBusy || transition || tickCount % 5 == 0 {
                refreshDiagnostics()
            }
            // Prepare the executable region IMMEDIATELY when the
            // debugger attaches, while universal.js is in its
            // dispatch loop (v0.2.6). Level-triggered, not edge.
            // Only while active: preparing from the background would
            // hit the TXM brk with nobody servicing it. Failures get
            // 2 delayed auto-retries, then latch until a scene
            // return to active / fresh JIT request / manual tap.
            let retryDue = prepareRetryAfter.map { now >= $0 } ?? true
            if currentPhase == .active
                && UIApplication.shared.applicationState == .active
                && traced == 1 && !ready
                && !prepareFailedThisAttach && retryDue
                && !preparing && !running && !gate2Running {
                startPrepare()
            }
        }
    }

    // Heartbeat/status block shown during prepare, Gate 1 and Gate 2.
    @ViewBuilder
    func activityStatusView() -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(heartbeatText())
                .font(.body.monospaced())
            if !guestStatus.isEmpty {
                Text(guestStatus)
                    .font(.body.monospaced())
            }
            Text("If the heartbeat clock + guest counters keep moving, the app is working/spinning and the watchdog will report a timeout with breadcrumbs. If both stop, the whole process is stopped (debugger) — screenshot it.")
                .font(.body)
            if !tapLog.isEmpty {
                Text(tapLog).font(.callout.monospaced())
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

    func startPrepare(manual: Bool = false) {
        // Single-flight: never overlap prepare with a run or itself.
        guard !preparing && !running && !gate2Running else { return }
        if lp_region_ready() == 1 {
            regionReady = true
            prepareStatus = "Executable region ready. Detach in StikDebug if P_TRACED says yes, then tap a Gate 2 command."
            return
        }
        if manual {
            // Manual tap is the escape hatch past the failure latch.
            prepareFailedThisAttach = false
            prepareFailures = 0
            prepareRetryAfter = nil
        }
        preparing = true
        activityStartedAt = Date()
        heartbeat = Date()
        prepareStatus = "Debugger attached — preparing executable region now (app pauses briefly while StikDebug prepares it)…"
        appendTapLog("prepare start at \(Date()) manual=\(manual) P_TRACED=\(lp_jit_traced())")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
            // Recheck live state before the TXM brk: the app may have
            // backgrounded or the debugger detached during the
            // render-first delay. Aborting here is not a failure --
            // no latch, no retry budget spent; heartbeat retries
            // when active + attached again.
            guard currentPhase == .active
                    && UIApplication.shared.applicationState == .active else {
                preparing = false
                activityStartedAt = nil
                prepareStatus = "Prepare paused: app not active. Return to LinuxPad; it will retry while the debugger stays attached."
                appendTapLog("prepare aborted before brk: scene not active at \(Date())")
                return
            }
            guard lp_jit_traced() == 1 else {
                preparing = false
                activityStartedAt = nil
                tracedNow = lp_jit_traced()
                prepareStatus = "Prepare skipped: debugger no longer attached (P_TRACED: no). Tap Request JIT from StikDebug again."
                appendTapLog("prepare aborted before brk: P_TRACED != 1 at \(Date())")
                refreshDiagnostics()
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                var errBuf = [CChar](repeating: 0, count: 768)
                let rc = lp_prepare_region(&errBuf, errBuf.count)
                let err = String(cString: errBuf)
                DispatchQueue.main.async {
                    preparing = false
                    activityStartedAt = nil
                    regionReady = lp_region_ready() == 1
                    tracedNow = lp_jit_traced()
                    if rc == 0 {
                        prepareFailedThisAttach = false
                        prepareFailures = 0
                        prepareRetryAfter = nil
                        jitNote = ""
                        jitRequestedAt = nil
                        prepareStatus = "Executable region ready. Detach in StikDebug, then tap a Gate 2 command."
                    } else {
                        prepareFailures += 1
                        if prepareFailures <= 2 {
                            // 2 auto-retries with delay, then latch.
                            prepareRetryAfter = Date().addingTimeInterval(2)
                            prepareStatus = "Region prepare failed (attempt \(prepareFailures) of 3): \(err) Retrying in ~2s while the debugger stays attached…"
                        } else {
                            prepareFailedThisAttach = true
                            prepareRetryAfter = nil
                            prepareStatus = "Region prepare failed after 3 attempts: \(err) Auto-retry stopped for this attach — tap \"Prepare executable region now\", or detach/re-request JIT."
                        }
                    }
                    refreshDiagnostics()
                }
            }
        }
    }

    func heartbeatText() -> String {
        let clock = heartbeat.formatted(date: .omitted, time: .standard)
        guard let start = activityStartedAt else {
            return "heartbeat: app alive, \(clock)"
        }
        let elapsed = Int(heartbeat.timeIntervalSince(start))
        return "heartbeat: app alive, \(elapsed)s elapsed • \(clock)"
    }

    func runTest() {
        // Single-flight.
        guard !running && !gate2Running else { return }
        if lp_jit_traced() == 1 {
            outcome = RunOutcome(error: "debugger still attached - detach in StikDebug, then run again. (P_TRACED: yes, region: \(lp_region_ready() == 1 ? "ready" : "not ready"))")
            refreshDiagnostics()
            return
        }
        if lp_region_ready() == 0 {
            outcome = RunOutcome(error: preparing
                ? "Executable region is still preparing — wait for \"Executable region ready\", then run again. No request was sent from this tap."
                : "Executable region is not ready, so no StikDebug request was sent from this tap. Tap \"Request JIT from StikDebug\", approve with universal.js, wait for \"Executable region ready\", detach in StikDebug, then run again.")
            refreshDiagnostics()
            return
        }
        regionReady = true
        tapLog = "tap Gate 1 at \(Date()) mainThread=\(Thread.isMainThread) P_TRACED=\(lp_jit_traced())"
        refreshDiagnostics()
        running = true
        activityStartedAt = Date()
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
                DispatchQueue.main.async { outcome = o; running = false; activityStartedAt = nil }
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
                if let out = r.output { o.output = String(cString: out) }
                if let log = r.syscall_log { o.syscallLog = String(cString: log) }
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
            DispatchQueue.main.async { outcome = o; running = false; activityStartedAt = nil; refreshDiagnostics() }
        }
        }
    }

    func runGate2(_ commands: [Gate2Command]) {
        // Single-flight.
        guard !gate2Running && !running else { return }
        if lp_jit_traced() == 1 {
            gate2Results = [Gate2Result(
                label: commands.first?.label ?? "Gate 2",
                error: "debugger still attached - detach in StikDebug, then run again. (P_TRACED: yes, region: \(lp_region_ready() == 1 ? "ready" : "not ready"))")]
            refreshDiagnostics()
            return
        }
        if lp_region_ready() == 0 {
            gate2Results = [Gate2Result(
                label: commands.first?.label ?? "Gate 2",
                error: preparing
                    ? "Executable region is still preparing — wait for \"Executable region ready\", then run again. No request was sent from this tap."
                    : "Executable region is not ready, so no StikDebug request was sent from this tap. Tap \"Request JIT from StikDebug\", approve with universal.js, wait for \"Executable region ready\", detach in StikDebug, then run again.")]
            refreshDiagnostics()
            return
        }
        regionReady = true
        tapLog = "tap Gate 2 \(commands.first?.label ?? "") at \(Date()) mainThread=\(Thread.isMainThread) P_TRACED=\(lp_jit_traced())"
        refreshDiagnostics()
        gate2Running = true
        gate2RunningLabel = commands.first?.label ?? ""
        activityStartedAt = Date()
        heartbeat = Date()
        gate2Results = []
        // Render-first delay, same reason as runTest above.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
        DispatchQueue.global(qos: .userInitiated).async {
            guard let rootfs = Bundle.main.path(forResource: "rootfs", ofType: nil) else {
                DispatchQueue.main.async {
                    gate2Results = [Gate2Result(label: "rootfs",
                        error: "rootfs slice missing from app bundle.")]
                    gate2Running = false; gate2RunningLabel = ""; activityStartedAt = nil
                }
                return
            }
            var results: [Gate2Result] = []
            for cmd in commands {
                DispatchQueue.main.async { gate2RunningLabel = cmd.label }
                var res = Gate2Result(label: cmd.label)
                // strdup can return NULL; never hand a nil argv entry
                // (or crash building one) to the loader.
                var cArgv: [UnsafePointer<CChar>?] = []
                var strdupFailed = false
                for arg in cmd.argv {
                    if let dup = strdup(arg) {
                        cArgv.append(UnsafePointer(dup))
                    } else {
                        strdupFailed = true
                        break
                    }
                }
                if strdupFailed {
                    cArgv.forEach { free(UnsafeMutableRawPointer(mutating: $0)) }
                    res.error = "Out of memory building argv (strdup failed) — command not run."
                    results.append(res)
                    let snapshot = results
                    DispatchQueue.main.async { gate2Results = snapshot }
                    break
                }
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
                if let out = r.output { res.output = String(cString: out) }
                if let log = r.syscall_log { res.syscallLog = String(cString: log) }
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
                activityStartedAt = nil
                refreshDiagnostics()
            }
        }
        }
    }
}
