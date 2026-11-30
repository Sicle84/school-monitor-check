import Foundation

/// Runs a command-line tool and returns its combined output. Never throws:
/// a missing tool or a timeout simply returns whatever was captured.
func sh(_ path: String, _ args: [String] = [], timeout: TimeInterval = 20) -> String {
    guard FileManager.default.isExecutableFile(atPath: path) else { return "" }
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    do { try p.run() } catch { return "" }
    DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
        if p.isRunning { p.terminate() }
    }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return String(decoding: data, as: UTF8.self)
}

/// Reads a property list file (XML or binary) into a dictionary.
func readPlist(_ path: String) -> [String: Any]? {
    guard let data = FileManager.default.contents(atPath: path) else { return nil }
    return (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
}

func listDir(_ path: String) -> [String] {
    (try? FileManager.default.contentsOfDirectory(atPath: path)) ?? []
}

extension String {
    var trimmed: String { trimmingCharacters(in: .whitespacesAndNewlines) }

    /// Value after "key :" or "key:" on a line, e.g. "Security : WPA2".
    func value(after key: String) -> String? {
        for line in components(separatedBy: .newlines) {
            let t = line.trimmed
            guard t.hasPrefix(key) else { continue }
            let rest = String(t.dropFirst(key.count)).trimmed
            guard rest.hasPrefix(":") else { continue }
            return String(rest.dropFirst()).trimmed
        }
        return nil
    }
}
