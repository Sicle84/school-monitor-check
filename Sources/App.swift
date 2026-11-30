import SwiftUI
import AppKit
import UniformTypeIdentifiers

@main
enum Entry {
    static func main() {
        // Text mode: `School Monitor Check.app/Contents/MacOS/SchoolMonitorCheck --text`
        if CommandLine.arguments.contains("--text") {
            let done = DispatchSemaphore(value: 0)
            Task.detached {
                let report = await Scanner.run()
                print(report.text())
                done.signal()
            }
            done.wait()
            exit(0)
        }
        MonitorCheckApp.main()
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

struct MonitorCheckApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var model = ScanModel()

    var body: some Scene {
        WindowGroup("School Monitor Check") {
            ContentView()
                .environmentObject(model)
                .frame(minWidth: 680, minHeight: 560)
                .onAppear { if model.report == nil { model.scan() } }
        }
        .defaultSize(width: 860, height: 820)
        .commands { CommandGroup(replacing: .newItem) {} }
    }
}

@MainActor
final class ScanModel: ObservableObject {
    @Published var report: Report?
    @Published var scanning = false
    @Published var copied = false

    func scan() {
        guard !scanning else { return }
        scanning = true
        Task {
            let r = await Task.detached { await Scanner.run() }.value
            self.report = r
            self.scanning = false
        }
    }

    func copyReport() {
        guard let report else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(report.text(), forType: .string)
        copied = true
        Task { try? await Task.sleep(nanoseconds: 2_000_000_000); copied = false }
    }

    func saveReport() {
        guard let report else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "School Monitor Check Report.txt"
        panel.allowedContentTypes = [.plainText]
        if panel.runModal() == .OK, let url = panel.url {
            try? report.text().write(to: url, atomically: true, encoding: .utf8)
        }
    }
}

// MARK: - Styling

extension Level {
    var color: Color {
        switch self {
        case .ok: return .green
        case .info: return .blue
        case .watch: return .orange
        case .alert: return .red
        }
    }
    var symbol: String {
        switch self {
        case .ok: return "checkmark.circle.fill"
        case .info: return "info.circle.fill"
        case .watch: return "eye.circle.fill"
        case .alert: return "exclamationmark.triangle.fill"
        }
    }
}

// MARK: - Views

struct ContentView: View {
    @EnvironmentObject var model: ScanModel

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            if let report = model.report {
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        SummaryCard(report: report)
                        ForEach(report.sections) { SectionCard(section: $0) }
                        footer
                    }
                    .padding(20)
                    .frame(maxWidth: 900)
                    .frame(maxWidth: .infinity)
                }
                .overlay(alignment: .top) {
                    if model.scanning { ProgressView().controlSize(.small).padding(8) }
                }
            } else {
                VStack(spacing: 14) {
                    ProgressView()
                    Text("Checking this Mac and network…").font(.headline)
                    Text("This takes about 10–20 seconds. Nothing is changed and nothing is uploaded.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    var header: some View {
        HStack(spacing: 12) {
            Image(systemName: "eye.trianglebadge.exclamationmark")
                .font(.system(size: 26, weight: .semibold))
                .foregroundStyle(.tint)
            VStack(alignment: .leading, spacing: 2) {
                Text("School Monitor Check").font(.title2.bold())
                Text("See what your school or organization can monitor on this Mac. Read-only.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            Button { model.copyReport() } label: {
                Label(model.copied ? "Copied" : "Copy Report", systemImage: model.copied ? "checkmark" : "doc.on.doc")
            }
            .disabled(model.report == nil)
            Button { model.saveReport() } label: { Label("Save…", systemImage: "square.and.arrow.down") }
                .disabled(model.report == nil)
            Button { model.scan() } label: { Label("Scan Again", systemImage: "arrow.clockwise") }
                .keyboardShortcut("r")
                .disabled(model.scanning)
                .buttonStyle(.borderedProminent)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
    }

    var footer: some View {
        Text("This app only reads settings, so it can't detect everything. Tools that run on the school's servers or on the network itself may not leave traces on your Mac. Reports can include your school's server and certificate names: review one before sharing it.")
            .font(.footnote)
            .foregroundStyle(.secondary)
            .padding(.top, 4)
    }
}

struct SummaryCard: View {
    let report: Report

    var overall: Level { report.sections.map(\.worst).max() ?? .ok }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: overall.symbol).font(.title).foregroundStyle(overall.color)
                VStack(alignment: .leading, spacing: 2) {
                    Text(headline).font(.title3.bold())
                    Text("Scanned \(report.date.formatted(date: .omitted, time: .shortened))")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            if !report.canSee.isEmpty {
                Text("Your school / organization can likely see:").font(.headline).padding(.top, 4)
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(report.canSee, id: \.self) { item in
                        Label { Text(item) } icon: { Image(systemName: "eye.fill").foregroundStyle(.orange) }
                    }
                }
            }
            if !report.notFound.isEmpty {
                Text("Not detected:").font(.headline).padding(.top, 4)
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(report.notFound, id: \.self) { item in
                        Label { Text(item) } icon: { Image(systemName: "checkmark").foregroundStyle(.green) }
                    }
                }
            }
        }
        .textSelection(.enabled)
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(overall.color.opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(overall.color.opacity(0.35)))
    }

    var headline: String {
        switch overall {
        case .alert: return "Active monitoring detected"
        case .watch: return "Monitoring is possible"
        case .info: return "Little monitoring detected"
        case .ok: return "No monitoring detected"
        }
    }
}

struct SectionCard: View {
    let section: ReportSection

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: section.symbol).font(.title3).foregroundStyle(.secondary).frame(width: 26)
                VStack(alignment: .leading, spacing: 1) {
                    Text(section.title).font(.headline)
                    Text(section.blurb).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Text(section.worst.label)
                    .font(.caption.bold())
                    .padding(.horizontal, 8).padding(.vertical, 3)
                    .background(Capsule().fill(section.worst.color.opacity(0.15)))
                    .foregroundStyle(section.worst.color)
            }
            .padding(14)
            Divider()
            ForEach(Array(section.findings.enumerated()), id: \.element.id) { index, finding in
                FindingRow(finding: finding)
                if index < section.findings.count - 1 { Divider().padding(.leading, 48) }
            }
        }
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.08)))
    }
}

struct FindingRow: View {
    let finding: Finding
    @State private var expanded = false

    var hasMore: Bool { !finding.details.isEmpty || !finding.explanation.isEmpty }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button {
                if hasMore { withAnimation(.easeInOut(duration: 0.15)) { expanded.toggle() } }
            } label: {
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: finding.level.symbol)
                        .foregroundStyle(finding.level.color)
                        .font(.body)
                        .frame(width: 22)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(finding.title).font(.body.weight(.semibold))
                        Text(finding.summary).font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    if hasMore {
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                            .rotationEffect(.degrees(expanded ? 90 : 0))
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if expanded {
                VStack(alignment: .leading, spacing: 8) {
                    if !finding.explanation.isEmpty {
                        Text(finding.explanation).font(.callout)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if !finding.details.isEmpty {
                        VStack(alignment: .leading, spacing: 3) {
                            ForEach(finding.details, id: \.self) { d in
                                Text(d).font(.system(.caption, design: .monospaced))
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.05)))
                    }
                }
                .textSelection(.enabled)
                .padding(.leading, 34)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }
}
