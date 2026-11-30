import Foundation

/// How much a finding matters for the user's privacy.
enum Level: Int, Comparable, CaseIterable {
    case ok = 0      // nothing to worry about
    case info = 1    // good to know, not monitoring by itself
    case watch = 2   // monitoring is possible / likely
    case alert = 3   // monitoring capability is active right now

    static func < (a: Level, b: Level) -> Bool { a.rawValue < b.rawValue }

    var label: String {
        switch self {
        case .ok: return "OK"
        case .info: return "Info"
        case .watch: return "Possible monitoring"
        case .alert: return "Active monitoring"
        }
    }

    var textTag: String {
        switch self {
        case .ok: return "[ OK  ]"
        case .info: return "[INFO ]"
        case .watch: return "[WATCH]"
        case .alert: return "[ALERT]"
        }
    }
}

struct Finding: Identifiable {
    let id = UUID()
    var title: String
    var level: Level
    var summary: String
    var details: [String] = []
    var explanation: String = ""
}

struct ReportSection: Identifiable {
    let id = UUID()
    var title: String
    var symbol: String
    var blurb: String
    var findings: [Finding]

    var worst: Level { findings.map(\.level).max() ?? .ok }
}

struct Report {
    var date = Date()
    var sections: [ReportSection]
    /// Plain-English list of things the organization can likely see.
    var canSee: [String]
    /// Plain-English list of common monitoring methods that were NOT found.
    var notFound: [String]

    func text() -> String {
        var out: [String] = []
        let df = DateFormatter()
        df.dateStyle = .medium
        df.timeStyle = .short
        out.append("SCHOOL MONITOR CHECK — report generated \(df.string(from: date))")
        out.append("Host: macOS \(ProcessInfo.processInfo.operatingSystemVersionString)")
        out.append("")
        out.append("WHAT YOUR SCHOOL / ORGANIZATION CAN LIKELY SEE")
        if canSee.isEmpty { out.append("  • Nothing beyond what any network can see was detected.") }
        for s in canSee { out.append("  • \(s)") }
        if !notFound.isEmpty {
            out.append("")
            out.append("NOT DETECTED")
            for s in notFound { out.append("  • \(s)") }
        }
        for section in sections {
            out.append("")
            out.append(String(repeating: "=", count: 70))
            out.append(section.title.uppercased())
            out.append(String(repeating: "=", count: 70))
            for f in section.findings {
                out.append("\(f.level.textTag) \(f.title)")
                out.append("        \(f.summary)")
                for d in f.details { out.append("          - \(d)") }
                if !f.explanation.isEmpty { out.append("        Why it matters: \(f.explanation)") }
            }
        }
        out.append("")
        out.append("Note: this report can include your school's server names and certificate names.")
        out.append("Review it before sharing it publicly.")
        return out.joined(separator: "\n")
    }
}
