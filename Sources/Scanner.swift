import Foundation
import SystemConfiguration

/// Runs every check. Everything is read-only: nothing on the Mac is changed,
/// and no data is sent anywhere except the HTTPS handshake test to public sites.
enum Scanner {
    static let tlsHosts = ["www.google.com", "www.wikipedia.org", "www.youtube.com", "www.reddit.com",
                           "discord.com", "www.instagram.com", "www.tiktok.com", "chatgpt.com"]

    static func run() async -> Report {
        var ctx = Context()
        async let tls = runTLS()

        let enrollment = checkEnrollment(&ctx)
        let profiles = checkProfiles(&ctx)
        let software = checkSoftware(&ctx)
        let browser = checkBrowsers(&ctx)
        let network = checkNetwork(&ctx)
        let tlsResults = await tls
        let certs = checkCertificates(&ctx, tls: tlsResults)
        let accounts = accountsSection()

        let sections = [enrollment, profiles, software, browser, certs, network, accounts]
        return Report(sections: sections, canSee: ctx.canSee, notFound: ctx.notFound(sections: sections))
    }

    // MARK: - Context

    struct Context {
        var canSee: [String] = []
        var interceptionSeen = false
        var screenViewingSeen = false
        var webFilterSeen = false
        var endpointSeen = false

        mutating func see(_ s: String?) {
            guard let s, !canSee.contains(s) else { return }
            canSee.append(s)
        }

        func notFound(sections: [ReportSection]) -> [String] {
            var out: [String] = []
            if !interceptionSeen { out.append("HTTPS decryption on the tested sites (page contents look private from the network)") }
            if !screenViewingSeen { out.append("Classroom screen-viewing or remote-control software") }
            if !webFilterSeen { out.append("On-device web filter or proxy") }
            if !endpointSeen { out.append("Endpoint security software that logs the apps you run") }
            return out
        }
    }

    // MARK: - 1. Device management (MDM)

    static func checkEnrollment(_ ctx: inout Context) -> ReportSection {
        let out = sh("/usr/bin/profiles", ["status", "-type", "enrollment"])
        let dep = out.value(after: "Enrolled via DEP")?.lowercased().hasPrefix("yes") ?? false
        let mdm = out.value(after: "MDM enrollment")?.lowercased().hasPrefix("yes") ?? false
        let server = out.value(after: "MDM server") ?? ""
        let host = URL(string: server)?.host ?? server
        let vendor = KnownVendors.mdmVendor(from: server)

        var findings: [Finding] = []
        if mdm {
            ctx.see("Installed apps, device details and settings (device management)")
            var details = ["Management server: \(host.isEmpty ? "unknown" : host)"]
            if let vendor { details.append("Looks like: \(vendor)") }
            details.append("Enrolled automatically at purchase (DEP / Automated Device Enrollment): \(dep ? "Yes" : "No")")
            findings.append(Finding(
                title: "This Mac is managed by an organization",
                level: dep ? .alert : .watch,
                summary: "Managed by \(vendor ?? (host.isEmpty ? "an MDM server" : host)).",
                details: details,
                explanation: "Device management (MDM) lets the organization install or remove apps, push settings, certificates and filters, and read the list of installed apps and device details. MDM alone can't read your messages or browsing, but it's how other monitoring tools get installed."
                    + (dep ? " Automatic enrollment means the device was registered to the organization when it was bought. You can't remove it, and it usually means the organization owns this Mac." : "")))
        } else {
            findings.append(Finding(title: "Not enrolled in device management", level: .ok,
                                    summary: "No MDM enrollment was found.",
                                    explanation: "No organization is remotely managing this Mac's settings."))
        }
        return ReportSection(title: "Device Management", symbol: "building.columns",
                       blurb: "Whether an organization remotely controls this Mac.", findings: findings)
    }

    // MARK: - 2. Configuration profiles

    struct PayloadInfo { let title: String; let level: Level; let explanation: String; let canSee: String? }

    static let payloadMeanings: [String: PayloadInfo] = [
        "com.apple.webcontent-filter": .init(title: "Web content filter", level: .alert,
            explanation: "A filter can see and block the websites you visit, often on every network, not just at school.",
            canSee: "Websites you visit (web content filter)"),
        "com.apple.familycontrols.contentfilter": .init(title: "Screen Time web restrictions", level: .watch,
            explanation: "Screen Time limits which websites load. Whoever manages Screen Time (school or family) can see usage reports.",
            canSee: nil),
        "com.apple.vpn.managed": .init(title: "Managed VPN", level: .alert,
            explanation: "Your traffic can be sent through the organization's servers, even when you're not at school.",
            canSee: "Internet traffic sent through their VPN"),
        "com.apple.vpn.managed.applayer": .init(title: "Per-app VPN", level: .watch,
            explanation: "Traffic from certain apps is sent through the organization's servers.", canSee: nil),
        "com.apple.proxy.http.global": .init(title: "Global web proxy", level: .alert,
            explanation: "All web traffic goes through the organization's proxy on every network.",
            canSee: "Websites you visit (global proxy)"),
        "com.apple.dnsSettings.managed": .init(title: "Managed DNS", level: .watch,
            explanation: "Every website name your Mac looks up goes to a server the organization chose, on every network.",
            canSee: "Domains you visit, on any network (managed DNS)"),
        "com.apple.dnsProxy.managed": .init(title: "DNS proxy", level: .alert,
            explanation: "An app intercepts every website name your Mac looks up.",
            canSee: "Domains you visit, on any network (DNS proxy)"),
        "com.apple.education": .init(title: "Apple Classroom", level: .alert,
            explanation: "Nearby teachers can view your screen, open apps or websites and lock your Mac during class.",
            canSee: "Your screen during class (Apple Classroom)"),
        "com.apple.security.root": .init(title: "Root certificate installed", level: .watch,
            explanation: "A root certificate can vouch for any website. With a firewall doing 'SSL inspection', it lets the network decrypt HTTPS. See the HTTPS test.",
            canSee: nil),
        "com.apple.security.pkcs1": .init(title: "Certificate installed", level: .info,
            explanation: "Usually used for school Wi-Fi or servers. See the certificates section for details.", canSee: nil),
        "com.apple.security.pem": .init(title: "Certificate installed", level: .info,
            explanation: "Usually used for school Wi-Fi or servers. See the certificates section for details.", canSee: nil),
        "com.apple.security.pkcs12": .init(title: "Identity certificate", level: .info,
            explanation: "Identifies this device or you to school Wi-Fi or servers.", canSee: nil),
        "com.apple.security.scep": .init(title: "Identity certificate", level: .info,
            explanation: "Identifies this device to school Wi-Fi or servers.", canSee: nil),
        "com.apple.security.acme": .init(title: "Identity certificate", level: .info,
            explanation: "Identifies this device to school Wi-Fi or servers.", canSee: nil),
        "com.apple.wifi.managed": .init(title: "Managed Wi-Fi settings", level: .info,
            explanation: "The organization pre-configured Wi-Fi networks.", canSee: nil),
        "com.apple.TCC.configuration-profile-policy": .init(title: "Pre-approved privacy permissions", level: .watch,
            explanation: "Some apps were given privacy permissions by the organization. See 'Privacy permissions' below.", canSee: nil),
        "com.apple.MCX.FileVault2": .init(title: "FileVault managed", level: .info,
            explanation: "Disk encryption is managed by the organization.", canSee: nil),
        "com.apple.security.FDERecoveryKeyEscrow": .init(title: "FileVault recovery key held by organization", level: .info,
            explanation: "The organization has a key that can unlock this Mac's disk if it has the device.",
            canSee: "Files on the disk, if they have the Mac (recovery key)"),
        "com.apple.extensiblesso": .init(title: "Single sign-on", level: .info,
            explanation: "Signs you in to school services automatically.", canSee: nil),
        "com.apple.system-extension-policy": .init(title: "Pre-approved system extensions", level: .info,
            explanation: "Security or network extensions were approved without asking you. See 'Monitoring software'.", canSee: nil),
        "com.apple.servicemanagement": .init(title: "Managed background items", level: .info,
            explanation: "Keeps the organization's background apps running. You can't turn them off in Login Items.", canSee: nil),
        "com.apple.applicationaccess": .init(title: "Restrictions", level: .info,
            explanation: "Some features are turned off or restricted.", canSee: nil),
        "com.apple.screensharing": .init(title: "Screen sharing settings", level: .watch,
            explanation: "Screen sharing settings are managed. An administrator may be able to view your screen.", canSee: nil),
        "com.apple.SubmitDiagInfo": .init(title: "Diagnostics reporting", level: .info,
            explanation: "Controls whether crash and usage data go to Apple.", canSee: nil),
        "com.apple.loginwindow": .init(title: "Login window settings", level: .info, explanation: "", canSee: nil),
        "com.apple.screensaver": .init(title: "Screen saver / lock settings", level: .info, explanation: "", canSee: nil),
        "com.apple.notificationsettings": .init(title: "Notification settings", level: .info, explanation: "", canSee: nil),
        "com.apple.security.firewall": .init(title: "Firewall settings", level: .info, explanation: "", canSee: nil),
        "com.apple.systempolicy.control": .init(title: "App security policy (Gatekeeper)", level: .info, explanation: "", canSee: nil),
        "com.apple.NetworkBrowser": .init(title: "AirDrop / network browsing settings", level: .info, explanation: "", canSee: nil),
    ]

    static let restrictionMeanings: [String: String] = [
        "allowSafariPrivateBrowsing": "Private browsing is turned off in Safari",
        "allowSafariHistoryClearing": "You can't clear Safari history",
        "allowEraseContentAndSettings": "You can't erase this Mac",
        "allowAirDrop": "AirDrop is turned off",
        "allowScreenShot": "Screenshots are turned off",
        "allowVPNCreation": "You can't add your own VPN",
        "allowUIConfigurationProfileInstallation": "You can't install your own profiles",
    ]

    static func checkProfiles(_ ctx: inout Context) -> ReportSection {
        struct Payload { let type: String; let profile: String; let org: String; let data: String }
        var payloads: [Payload] = []
        let json = sh("/usr/sbin/system_profiler", ["SPConfigurationProfileDataType", "-json"], timeout: 30)
        if let data = json.data(using: .utf8),
           let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let groups = root["SPConfigurationProfileDataType"] as? [[String: Any]] {
            for group in groups {
                for profile in (group["_items"] as? [[String: Any]]) ?? [] {
                    var pname = (profile["_name"] as? String) ?? ""
                    if pname.isEmpty { pname = (profile["spconfigprofile_install_source"] as? String).map { "(\($0) setting)" } ?? "(unnamed profile)" }
                    for payload in (profile["_items"] as? [[String: Any]]) ?? [] {
                        payloads.append(Payload(type: (payload["_name"] as? String) ?? "unknown",
                                                profile: pname,
                                                org: (payload["spconfigprofile_organization"] as? String) ?? (profile["spconfigprofile_organization"] as? String) ?? "",
                                                data: (payload["spconfigprofile_payload_data"] as? String) ?? ""))
                    }
                }
            }
        }

        var findings: [Finding] = []
        if payloads.isEmpty {
            findings.append(Finding(title: "No configuration profiles", level: .ok,
                                    summary: "No organization settings profiles are installed."))
        } else {
            let orgs = Set(payloads.map(\.org).filter { !$0.isEmpty && $0 != "JAMF Software" }).sorted()
            findings.append(Finding(title: "\(Set(payloads.map(\.profile)).count) settings profiles installed",
                                    level: .info,
                                    summary: orgs.isEmpty ? "Profiles are installed on this Mac." : "Installed by: \(orgs.joined(separator: ", "))",
                                    details: Array(Set(payloads.map(\.profile))).sorted(),
                                    explanation: "Profiles are how organizations push settings to Macs. You can see them in System Settings > General > Device Management."))

            // Group payloads by meaning.
            var grouped: [String: (info: PayloadInfo, profiles: Set<String>)] = [:]
            var unknown = Set<String>()
            for p in payloads where p.type != "com.apple.mdm" {
                if let info = payloadMeanings[p.type] {
                    var entry = grouped[info.title] ?? (info, [])
                    entry.profiles.insert(p.profile)
                    grouped[info.title] = entry
                } else {
                    unknown.insert(p.type)
                }
            }
            for (_, entry) in grouped.sorted(by: { ($0.value.info.level, $1.key) > ($1.value.info.level, $0.key) }) {
                ctx.see(entry.info.canSee)
                if entry.info.title.contains("filter") || entry.info.title.contains("web restrictions") { ctx.webFilterSeen = true }
                if entry.info.title.contains("proxy") || entry.info.title.contains("VPN") { ctx.webFilterSeen = true }
                if entry.info.title == "Apple Classroom" { ctx.screenViewingSeen = true }
                findings.append(Finding(title: entry.info.title, level: entry.info.level,
                                        summary: "From: \(entry.profiles.sorted().joined(separator: ", "))",
                                        explanation: entry.info.explanation))
            }

            // Notable restrictions.
            var restrictions: [String] = []
            for p in payloads where p.type == "com.apple.applicationaccess" {
                for (key, meaning) in restrictionMeanings where p.data.range(of: "\(key) = 0;") != nil {
                    if !restrictions.contains(meaning) { restrictions.append(meaning) }
                }
            }
            if !restrictions.isEmpty {
                let historyLocked = restrictions.contains { $0.contains("history") || $0.contains("Private browsing") }
                findings.append(Finding(title: "Notable restrictions", level: historyLocked ? .watch : .info,
                                        summary: "\(restrictions.count) privacy-related restriction(s).",
                                        details: restrictions,
                                        explanation: historyLocked ? "With private browsing off and history clearing blocked, your browsing history stays on this Mac where anyone with access to it can review it." : ""))
            }
            if !unknown.isEmpty {
                findings.append(Finding(title: "Other managed settings", level: .info,
                                        summary: "\(unknown.count) other setting type(s).",
                                        details: unknown.sorted(),
                                        explanation: "Less common settings. Search the name to learn what each controls."))
            }
        }

        findings.append(contentsOf: checkPrivacyPermissions(&ctx))
        return ReportSection(title: "Settings Profiles & Permissions", symbol: "doc.badge.gearshape",
                       blurb: "Settings the organization pushed to this Mac.", findings: findings)
    }

    // MARK: Privacy permissions granted by profile (PPPC)

    static let tccMeanings: [String: (String, Level)] = [
        "ScreenCapture": ("Record your screen", .alert),
        "ListenEvent": ("Monitor keyboard input", .alert),
        "Accessibility": ("Control your Mac and read on-screen text", .alert),
        "PostEvent": ("Send keystrokes and clicks", .watch),
        "SystemPolicyAllFiles": ("Read all your files (Full Disk Access)", .watch),
        "SystemPolicyDocumentsFolder": ("Read your Documents folder", .watch),
        "SystemPolicyDesktopFolder": ("Read your Desktop folder", .watch),
        "SystemPolicyDownloadsFolder": ("Read your Downloads folder", .watch),
        "AppleEvents": ("Control other apps", .info),
        "Camera": ("Use the camera", .alert),
        "Microphone": ("Use the microphone", .alert),
    ]

    static func checkPrivacyPermissions(_ ctx: inout Context) -> [Finding] {
        var files = ["/Library/Managed Preferences/com.apple.TCC.configuration-profile-policy.plist"]
        let user = NSUserName()
        files.append("/Library/Managed Preferences/\(user)/com.apple.TCC.configuration-profile-policy.plist")

        var lines: [String] = []
        var worst: Level = .info
        for file in files {
            guard let plist = readPlist(file), let services = plist["Services"] as? [String: Any] else { continue }
            for (service, value) in services {
                for entry in (value as? [[String: Any]]) ?? [] {
                    let allowed = (entry["Allowed"] as? Bool) ?? ((entry["Allowed"] as? Int) == 1)
                    let auth = (entry["Authorization"] as? String) ?? ""
                    let granted = allowed || auth == "Allow" || auth == "AllowStandardUserToSetSystemService"
                    guard granted else { continue }
                    let id = (entry["Identifier"] as? String) ?? "unknown app"
                    let (meaning, lvl) = tccMeanings[service] ?? (service, .info)
                    let how = auth == "AllowStandardUserToSetSystemService" ? " (you can approve it without an admin)" : ""
                    let line = "\(id) → \(meaning)\(how)"
                    if !lines.contains(line) { lines.append(line) }
                    worst = max(worst, lvl)
                    if service == "ScreenCapture" { ctx.see("Your screen (an app was pre-approved to record it: \(id))") }
                    if service == "ListenEvent" { ctx.see("Keyboard input (an app was pre-approved to monitor it: \(id))") }
                }
            }
        }
        guard !lines.isEmpty else { return [] }
        return [Finding(title: "Privacy permissions", level: worst,
                        summary: "\(lines.count) permission(s) granted to apps by the organization, not by you.",
                        details: lines.sorted(),
                        explanation: "macOS normally asks you before an app can record the screen, read keystrokes or access your files. These were approved in advance. Check each app name to see who makes it.")]
    }

    // MARK: - 3. Monitoring software

    static func checkSoftware(_ ctx: inout Context) -> ReportSection {
        let home = NSHomeDirectory()
        var evidence: [(source: String, item: String)] = []
        func add(_ dir: String, label: String) {
            for item in listDir(dir) { evidence.append((label, item)) }
        }
        add("/Library/LaunchDaemons", label: "Background service")
        add("/Library/LaunchAgents", label: "Login agent")
        add("\(home)/Library/LaunchAgents", label: "Your login agent")
        add("/Applications", label: "App")
        add("/Applications/Utilities", label: "App")
        add("/Library/Application Support", label: "Support folder")
        add("/Library/Managed Preferences", label: "Managed settings")
        add("/usr/local", label: "Installed tool")
        for line in sh("/bin/ps", ["-axo", "comm="]).components(separatedBy: .newlines) where !line.trimmed.isEmpty {
            evidence.append(("Running process", line.trimmed))
        }
        let lowered = evidence.map { ($0.source, $0.item, $0.item.lowercased()) }

        var findings: [Finding] = []
        for vendor in KnownVendors.all {
            var hits: [String] = []
            for (source, item, low) in lowered where vendor.keywords.contains(where: { low.contains($0) }) {
                let shown = source == "Running process" ? (item as NSString).lastPathComponent : item
                let h = "\(source): \(shown)"
                if !hits.contains(h) { hits.append(h) }
            }
            // Apple Remote Desktop only counts if the agent is actually running.
            if vendor.name.hasPrefix("Apple Remote Desktop") {
                hits = hits.filter { $0.hasPrefix("Running process") }
            }
            guard !hits.isEmpty else { continue }
            let running = hits.contains { $0.hasPrefix("Running process") }
            ctx.see(vendor.canSee)
            if vendor.canSee?.localizedCaseInsensitiveContains("screen") == true { ctx.screenViewingSeen = true }
            if vendor.category.contains("filter") || vendor.category.contains("Student") { ctx.webFilterSeen = true }
            if vendor.category.contains("Endpoint") { ctx.endpointSeen = true }
            findings.append(Finding(title: vendor.name, level: vendor.level,
                                    summary: "\(vendor.category) · \(running ? "running now" : "installed")",
                                    details: Array(hits.prefix(8)) + (hits.count > 8 ? ["…and \(hits.count - 8) more"] : []),
                                    explanation: vendor.whatItCanDo))
        }

        // System extensions (security & network extensions).
        var category = ""
        for raw in sh("/usr/bin/systemextensionsctl", ["list"]).components(separatedBy: .newlines) {
            let line = raw.trimmed
            if line.hasPrefix("---") {
                category = line.components(separatedBy: " ").dropFirst().first ?? ""
                continue
            }
            guard line.contains("[activated enabled]") else { continue }
            // Format: *  *  TEAMID  bundle.id (version)  Name  [state]
            let name = line.components(separatedBy: ")").dropFirst().first?
                .components(separatedBy: "[").first?.trimmed ?? line
            let bundle = line.components(separatedBy: " (").first?.components(separatedBy: .whitespaces).last ?? ""
            if category.contains("endpoint_security") {
                ctx.endpointSeen = true
                ctx.see("Apps you open and files they touch (endpoint security extension)")
                findings.append(Finding(title: "Endpoint security extension: \(name)", level: .alert,
                                        summary: "Active · \(bundle)",
                                        explanation: "Endpoint security extensions get a live feed of every app launched and can watch file activity on this Mac."))
            } else if category.contains("network_extension") {
                ctx.webFilterSeen = true
                ctx.see("Network traffic handled by \(name) (network extension)")
                findings.append(Finding(title: "Network extension: \(name)", level: .alert,
                                        summary: "Active · \(bundle)",
                                        explanation: "Network extensions can see, filter or reroute network traffic: as a content filter, DNS proxy or VPN. Some are your own apps (like a VPN you installed)."))
            }
        }

        if findings.isEmpty {
            findings.append(Finding(title: "No known monitoring software found", level: .ok,
                                    summary: "Checked \(KnownVendors.all.count) known products and active system extensions.",
                                    explanation: "This uses a list of known products, so a tool it doesn't know about wouldn't show up here."))
        }
        return ReportSection(title: "Monitoring Software", symbol: "eye",
                       blurb: "Known monitoring, filtering, security and remote-access tools.",
                       findings: findings.sorted { $0.level > $1.level })
    }

    // MARK: - 4. Browser policies

    static func checkBrowsers(_ ctx: inout Context) -> ReportSection {
        let user = NSUserName()
        let browsers: [(String, String)] = [("Google Chrome", "com.google.Chrome"), ("Microsoft Edge", "com.microsoft.Edge"),
                                            ("Brave", "com.brave.Browser"), ("Firefox", "org.mozilla.firefox")]
        var findings: [Finding] = []
        for (name, domain) in browsers {
            var policy: [String: Any] = [:]
            for path in ["/Library/Managed Preferences/\(domain).plist", "/Library/Managed Preferences/\(user)/\(domain).plist"] {
                if let p = readPlist(path) { policy.merge(p) { _, new in new } }
            }
            guard !policy.isEmpty else { continue }

            var details: [String] = []
            var level: Level = .info
            var forced: [String] = []
            for item in (policy["ExtensionInstallForcelist"] as? [String]) ?? [] {
                forced.append(item.components(separatedBy: ";").first ?? item)
            }
            if let settings = policy["ExtensionSettings"] as? [String: Any] {
                for (id, v) in settings where ((v as? [String: Any])?["installation_mode"] as? String) == "force_installed" {
                    if !forced.contains(id) { forced.append(id) }
                }
            }
            if !forced.isEmpty {
                level = .alert
                ctx.webFilterSeen = true
                ctx.see("Browsing in \(name) through forced extensions")
                details.append("Extensions installed by the organization (you can't remove these):")
                details += forced.map { "   \($0)  →  look up: chromewebstore.google.com/detail/\($0)" }
            }
            if policy["CloudManagementEnrollmentToken"] != nil {
                level = max(level, .watch)
                details.append("Enrolled in cloud browser management: the organization can see the browser version, extensions and, if enabled, browsing reports.")
            }
            if let inc = policy["IncognitoModeAvailability"] as? Int, inc == 1 {
                level = max(level, .watch)
                details.append("Incognito / private windows are turned off.")
            }
            if let hist = policy["AllowDeletingBrowserHistory"] as? Bool, !hist {
                level = max(level, .watch)
                details.append("You can't delete browsing history.")
            }
            if policy["ProxyMode"] != nil || policy["ProxySettings"] != nil || policy["ProxyPacUrl"] != nil {
                level = .alert; ctx.webFilterSeen = true
                ctx.see("Websites visited in \(name) (browser proxy)")
                details.append("A proxy is forced for this browser.")
            }
            if policy["DnsOverHttpsTemplates"] != nil {
                details.append("Encrypted DNS is set to an organization-chosen server.")
            }
            if policy["RestrictSigninToPattern"] != nil || policy["BrowserSignin"] != nil {
                details.append("Browser sign-in is controlled (often forced to your school account).")
            }
            if policy["URLBlocklist"] != nil { details.append("Some websites are blocked by policy.") }
            if policy["ForceGoogleSafeSearch"] != nil || policy["ForceYouTubeRestrict"] != nil {
                details.append("SafeSearch / YouTube restricted mode is enforced.")
            }
            details.append("\(policy.keys.filter { !$0.hasPrefix("Payload") }.count) policy setting(s) in total. Open chrome://policy (or edge://policy) to see them all.")
            findings.append(Finding(title: "\(name) is managed", level: level,
                                    summary: forced.isEmpty ? "Browser policies are set by the organization." : "\(forced.count) forced extension(s).",
                                    details: details,
                                    explanation: "Monitoring extensions like GoGuardian, Securly and Lightspeed are usually force-installed this way. They can see every page you open in that browser."))
        }
        if findings.isEmpty {
            findings.append(Finding(title: "No managed browser policies", level: .ok,
                                    summary: "Chrome, Edge, Brave and Firefox have no organization policies.",
                                    explanation: "Signing in to a school account inside the browser can still apply policies from the cloud. Check chrome://policy."))
        }
        return ReportSection(title: "Browsers", symbol: "globe",
                       blurb: "Policies and extensions forced on your web browsers.", findings: findings)
    }

    // MARK: - 5. Certificates & HTTPS inspection

    static func runTLS() async -> [TLSResult] {
        await withTaskGroup(of: TLSResult.self) { group in
            for host in tlsHosts { group.addTask { await TLSProbe.check(host: host) } }
            var results: [TLSResult] = []
            for await r in group { results.append(r) }
            return results.sorted { $0.host < $1.host }
        }
    }

    static func customRoots() -> [String] {
        var names: [String] = []
        for args in [["dump-trust-settings", "-d"], ["dump-trust-settings"]] {
            for line in sh("/usr/bin/security", args).components(separatedBy: .newlines) {
                let t = line.trimmed
                guard t.hasPrefix("Cert "), let colon = t.firstIndex(of: ":") else { continue }
                let name = String(t[t.index(after: colon)...]).trimmed
                if !name.isEmpty && !names.contains(name) { names.append(name) }
            }
        }
        return names
    }

    static func hint(forCert name: String) -> String? {
        let low = name.lowercased()
        if name.range(of: #"^F[GW][0-9A-Z]{4,}[0-9]{6,}$"#, options: .regularExpression) != nil {
            return "looks like a Fortinet FortiGate firewall serial number. FortiGate uses these for HTTPS inspection"
        }
        if let h = KnownVendors.certHints.first(where: { low.contains($0.0) }) {
            return "name suggests \(h.1)"
        }
        return nil
    }

    static func checkCertificates(_ ctx: inout Context, tls: [TLSResult]) -> ReportSection {
        var findings: [Finding] = []

        let intercepted = tls.filter { $0.outcome == .intercepted }
        let failed = tls.filter { $0.outcome == .failed }
        let normal = tls.filter { $0.outcome == .normal }
        if !intercepted.isEmpty {
            ctx.interceptionSeen = true
            ctx.see("Full contents of HTTPS websites: pages, searches and anything you type (HTTPS inspection)")
            let issuers = Set(intercepted.map(\.issuer)).sorted()
            findings.append(Finding(
                title: "HTTPS traffic is being decrypted",
                level: .alert,
                summary: "\(intercepted.count) of \(tls.count) test sites were intercepted, vouched for by: \(issuers.joined(separator: ", "))",
                details: intercepted.map { "\($0.host) → certificate from \($0.issuer)" }
                    + normal.map { "\($0.host) → not intercepted (\($0.issuer))" },
                explanation: "Instead of the real website's certificate, your Mac received one signed by a certificate the organization installed. That means a firewall or filter is opening encrypted traffic, reading it and re-encrypting it. On these connections it can see full page contents, searches, form entries and messages typed on websites. Apps with end-to-end encryption (iMessage, Signal, WhatsApp) still protect message contents."))
        } else if !normal.isEmpty {
            findings.append(Finding(title: "HTTPS looks private on this network", level: .ok,
                                    summary: "\(normal.count) of \(tls.count) test sites used their real public certificates.",
                                    details: normal.map { "\($0.host) → \($0.issuer)" },
                                    explanation: "No decryption was detected for these sites on the network you're on right now. Results can differ on another network, or for sites that weren't tested."))
        }
        if !failed.isEmpty {
            findings.append(Finding(title: "Some test sites didn't connect", level: .info,
                                    summary: "\(failed.count) site(s) failed. They may be blocked by a filter, or you may be offline.",
                                    details: failed.map { "\($0.host): \($0.error ?? "certificate not trusted (\($0.issuer))")" }))
        }

        let roots = customRoots()
        if roots.isEmpty {
            findings.append(Finding(title: "No extra trusted certificates", level: .ok,
                                    summary: "Only Apple's built-in root certificates are trusted."))
        } else {
            let hinted = roots.compactMap { r in hint(forCert: r).map { "\(r)  ← \($0)" } }
            let plain = roots.filter { hint(forCert: $0) == nil }
            findings.append(Finding(
                title: "\(roots.count) extra trusted certificate(s)",
                level: hinted.isEmpty ? .watch : .alert,
                summary: hinted.isEmpty ? "Certificates were added to this Mac's trust settings." : "At least one looks like it belongs to a firewall or web filter.",
                details: hinted + plain,
                explanation: "Each of these is trusted to vouch for any website. A school's own server certificates are harmless, but a firewall or filter certificate is what makes HTTPS inspection possible. Check the HTTPS test above to see whether it's happening on this network."))
        }
        return ReportSection(title: "Encryption (HTTPS)", symbol: "lock.shield",
                       blurb: "Whether encrypted web traffic can be opened and read.", findings: findings)
    }

    // MARK: - 6. Network

    static func wifiInterface() -> String? {
        let lines = sh("/usr/sbin/networksetup", ["-listallhardwareports"]).components(separatedBy: .newlines)
        for (i, line) in lines.enumerated() where line.contains("Wi-Fi") || line.contains("AirPort") {
            if i + 1 < lines.count, let dev = lines[i + 1].value(after: "Device") { return dev }
        }
        return nil
    }

    static func isPrivate(_ ip: String) -> Bool {
        if ip.hasPrefix("10.") || ip.hasPrefix("192.168.") || ip.hasPrefix("fd") || ip.hasPrefix("fe80") || ip.hasPrefix("169.254.") { return true }
        let parts = ip.split(separator: ".").compactMap { Int($0) }
        if parts.count == 4 {
            if parts[0] == 172 && (16...31).contains(parts[1]) { return true }
            if parts[0] == 100 && (64...127).contains(parts[1]) { return true }
        }
        return false
    }

    static let publicDNS: [String: String] = [
        "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google",
        "9.9.9.9": "Quad9", "149.112.112.112": "Quad9",
        "208.67.222.222": "Cisco Umbrella / OpenDNS (often used for filtering)",
        "208.67.220.220": "Cisco Umbrella / OpenDNS (often used for filtering)",
        "208.67.222.123": "OpenDNS FamilyShield (filtering)", "208.67.220.123": "OpenDNS FamilyShield (filtering)",
        "185.228.168.168": "CleanBrowsing (filtering)", "185.228.168.9": "CleanBrowsing (filtering)",
    ]

    static func checkNetwork(_ ctx: inout Context) -> ReportSection {
        var findings: [Finding] = []

        // Wi-Fi security type
        if let ifname = wifiInterface() {
            let summary = sh("/usr/sbin/ipconfig", ["getsummary", ifname])
            let security = summary.value(after: "Security") ?? ""
            let s = security.uppercased()
            if security.isEmpty {
                findings.append(Finding(title: "Not connected to Wi-Fi", level: .info,
                                        summary: "Wi-Fi (\(ifname)) isn't connected, or its details are unavailable."))
            } else if s.contains("8021X") || s.contains("ENTERPRISE") || s.contains("EAP") {
                ctx.see("Which account is online and when (Wi-Fi sign-in with your own login)")
                findings.append(Finding(title: "Enterprise Wi-Fi (signed in with an account)", level: .watch,
                                        summary: "Security: \(security)",
                                        explanation: "You joined this network with a username, or with a certificate tied to you or this device. The network knows exactly who is connected, so anything it logs is tied to your account, not just an anonymous device."))
            } else if s.contains("NONE") || s.contains("OPEN") {
                findings.append(Finding(title: "Open Wi-Fi (no encryption)", level: .watch,
                                        summary: "Security: \(security)",
                                        explanation: "Anyone nearby can capture traffic on this network. Website contents are still protected by HTTPS, but the names of the sites you visit are visible."))
            } else {
                findings.append(Finding(title: "Password-protected Wi-Fi", level: .info,
                                        summary: "Security: \(security)",
                                        explanation: "Shared-password network. The network operator can still see which sites you connect to."))
            }
        }

        // Proxy
        if let proxies = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] {
            var p: [String] = []
            if (proxies["HTTPEnable"] as? Int) == 1 { p.append("HTTP proxy: \(proxies["HTTPProxy"] ?? "?"):\(proxies["HTTPPort"] ?? "?")") }
            if (proxies["HTTPSEnable"] as? Int) == 1 { p.append("HTTPS proxy: \(proxies["HTTPSProxy"] ?? "?"):\(proxies["HTTPSPort"] ?? "?")") }
            if (proxies["SOCKSEnable"] as? Int) == 1 { p.append("SOCKS proxy: \(proxies["SOCKSProxy"] ?? "?")") }
            if (proxies["ProxyAutoConfigEnable"] as? Int) == 1 { p.append("Auto-config (PAC) file: \(proxies["ProxyAutoConfigURLString"] ?? "?")") }
            if (proxies["ProxyAutoDiscoveryEnable"] as? Int) == 1 { p.append("Automatic proxy discovery (WPAD) is on") }
            if p.isEmpty {
                findings.append(Finding(title: "No web proxy", level: .ok, summary: "Web traffic goes straight out, not through a proxy."))
            } else {
                ctx.webFilterSeen = true
                ctx.see("Websites you visit (web proxy)")
                findings.append(Finding(title: "Web proxy in use", level: .alert, summary: "Traffic is sent through a proxy.",
                                        details: p,
                                        explanation: "A proxy is a middleman for web traffic. It logs every site you visit and is often used for filtering."))
            }
        }

        // DNS
        var servers: [String] = []
        for line in sh("/usr/sbin/scutil", ["--dns"]).components(separatedBy: .newlines) where line.contains("nameserver[") {
            let v = line.components(separatedBy: ":").dropFirst().joined(separator: ":").trimmed
            if !v.isEmpty, !servers.contains(v) { servers.append(v) }
        }
        if !servers.isEmpty {
            let described = servers.map { s -> String in
                if let n = publicDNS[s] { return "\(s) (\(n))" }
                return isPrivate(s) ? "\(s) (local network server)" : s
            }
            let filtering = servers.contains { publicDNS[$0]?.contains("filtering") == true }
            let local = servers.contains(where: isPrivate)
            if local || filtering { ctx.see("Names of websites you look up (DNS)") }
            findings.append(Finding(title: local ? "DNS handled by the local network" : (filtering ? "Filtering DNS service" : "DNS servers"),
                                    level: (local || filtering) ? .watch : .info,
                                    summary: "Website names are looked up through: \(servers.prefix(3).joined(separator: ", "))",
                                    details: described,
                                    explanation: "Before visiting any site, your Mac asks a DNS server for its address. That server sees every domain name you visit (like youtube.com, not the full page). Schools commonly log and filter DNS."))
        }

        // VPN
        let nc = sh("/usr/sbin/scutil", ["--nc", "list"]).components(separatedBy: .newlines)
            .filter { $0.contains("(") && $0.contains("\"") }
            .compactMap { line -> String? in
                let parts = line.components(separatedBy: "\"")
                guard parts.count >= 2 else { return nil }
                let state = line.components(separatedBy: "(").dropFirst().first?.components(separatedBy: ")").first ?? ""
                return "\(parts[1]) — \(state)"
            }
        let defIf = sh("/sbin/route", ["-n", "get", "default"]).value(after: "interface") ?? ""
        let tunnel = defIf.hasPrefix("utun") || defIf.hasPrefix("ipsec") || defIf.hasPrefix("ppp")
        findings.append(Finding(title: tunnel ? "Traffic is going through a VPN/tunnel" : "No VPN active",
                                level: .info,
                                summary: tunnel ? "Default route uses \(defIf)." : "Default route uses \(defIf.isEmpty ? "unknown" : defIf).",
                                details: nc.isEmpty ? ["No VPN configurations found."] : nc,
                                explanation: tunnel ? "A VPN hides traffic from the local network, but whoever runs the VPN sees it instead. Check whether it's yours or the organization's." : ""))

        findings.append(Finding(title: "What any network owner can see", level: .info,
                                summary: "Every network sees which sites you connect to, when, and how much data.",
                                explanation: "Even with HTTPS, the network sees website names (from DNS and the TLS handshake), timing and data volume. HTTPS hides the page contents and full address unless HTTPS inspection is in use (see the Encryption section)."))
        return ReportSection(title: "Network", symbol: "wifi",
                       blurb: "What the Wi-Fi network you're on can observe.", findings: findings)
    }

    // MARK: - 7. Accounts (can't be scanned locally)

    static func accountsSection() -> ReportSection {
        ReportSection(title: "School Accounts (not visible from this Mac)", symbol: "person.crop.circle.badge.questionmark",
                blurb: "Monitoring that happens on the school's servers, not on your Mac.",
                findings: [
                    Finding(title: "School Google / Microsoft accounts", level: .info,
                            summary: "Anything in a school account is visible to the school, on any device.",
                            explanation: "Email, Drive/OneDrive files, Docs, chats and calendar in a school account sit on servers the school administers. Services like Gaggle, GoGuardian Beacon and Bark for Schools scan them on the server, so this app can't detect them."),
                    Finding(title: "Browser sync", level: .info,
                            summary: "If your browser is signed in to a school account, synced history and extensions follow you.",
                            explanation: "Signing in to Chrome with a school account can apply the school's policies and extensions on any computer, including a personal one."),
                ])
    }
}
