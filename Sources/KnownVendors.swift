import Foundation

/// A piece of monitoring, management or filtering software that might be on the Mac.
/// Keywords are matched (lower-cased) against launch daemon/agent names, installed
/// app names, Application Support folders, managed preference files and running
/// process paths.
struct Vendor {
    let name: String
    let keywords: [String]
    let category: String
    let level: Level
    let whatItCanDo: String
    /// Added to the "can likely see" summary when found.
    let canSee: String?
}

enum KnownVendors {
    static let all: [Vendor] = [
        // Device management agents
        Vendor(name: "Jamf Pro (management agent)", keywords: ["com.jamf.management", "com.jamfsoftware", "/usr/local/jamf"],
               category: "Device management", level: .watch,
               whatItCanDo: "Runs IT scripts as administrator, collects inventory (installed apps, device details, settings) and installs or removes software.",
               canSee: "Installed apps and device details (Jamf inventory)"),
        Vendor(name: "Jamf Protect", keywords: ["com.jamf.protect", "jamf protect"],
               category: "Endpoint security", level: .alert,
               whatItCanDo: "Security monitoring that records which apps and processes run, and can log file and network activity, then sends it to the organization.",
               canSee: "Apps you open and processes that run (Jamf Protect)"),
        Vendor(name: "Jamf Connect", keywords: ["com.jamf.connect"],
               category: "Account login", level: .info,
               whatItCanDo: "Links your Mac login to your school account. It does not monitor activity by itself.", canSee: nil),
        Vendor(name: "Jamf Trust / Safe Internet", keywords: ["com.jamf.trust", "jamf trust", "safeinternet", "safe internet"],
               category: "Web filtering", level: .alert,
               whatItCanDo: "Filters web traffic and can log the domains you visit.",
               canSee: "Domains you visit (Jamf web protection)"),
        Vendor(name: "Mosyle", keywords: ["mosyle"], category: "Device management", level: .watch,
               whatItCanDo: "Device management agent: installs apps, enforces settings, collects inventory. Mosyle can also include web filtering.",
               canSee: "Installed apps and device details (Mosyle)"),
        Vendor(name: "Kandji", keywords: ["kandji"], category: "Device management", level: .watch,
               whatItCanDo: "Device management agent: runs scripts as administrator and collects inventory.",
               canSee: "Installed apps and device details (Kandji)"),
        Vendor(name: "Addigy", keywords: ["addigy"], category: "Device management", level: .watch,
               whatItCanDo: "Device management agent with remote control and script support.",
               canSee: "Installed apps and device details (Addigy)"),
        Vendor(name: "JumpCloud", keywords: ["jumpcloud"], category: "Device management", level: .watch,
               whatItCanDo: "Device management agent: runs commands and collects inventory.",
               canSee: "Installed apps and device details (JumpCloud)"),
        Vendor(name: "Microsoft Intune", keywords: ["com.microsoft.intune", "intune"], category: "Device management", level: .watch,
               whatItCanDo: "Device management agent: runs scripts and collects inventory.",
               canSee: "Installed apps and device details (Intune)"),
        Vendor(name: "Hexnode", keywords: ["hexnode"], category: "Device management", level: .watch,
               whatItCanDo: "Device management agent.", canSee: "Installed apps and device details (Hexnode)"),
        Vendor(name: "FileWave", keywords: ["filewave"], category: "Device management", level: .watch,
               whatItCanDo: "Device management agent.", canSee: "Installed apps and device details (FileWave)"),
        Vendor(name: "Workspace ONE", keywords: ["airwatch", "workspace one", "com.vmware.hub"], category: "Device management", level: .watch,
               whatItCanDo: "Device management agent.", canSee: "Installed apps and device details (Workspace ONE)"),
        Vendor(name: "osquery / Fleet", keywords: ["osquery", "fleetdm"], category: "Device inspection", level: .alert,
               whatItCanDo: "Lets administrators query almost anything on the Mac: running apps, files, browser extensions, network connections.",
               canSee: "Detailed system information on request (osquery)"),

        // Classroom & student-safety tools
        Vendor(name: "GoGuardian", keywords: ["goguardian"], category: "Student monitoring", level: .alert,
               whatItCanDo: "Logs browsing activity; teachers can see open tabs and your screen during class.",
               canSee: "Websites, open tabs and possibly your screen (GoGuardian)"),
        Vendor(name: "Securly", keywords: ["securly"], category: "Student monitoring", level: .alert,
               whatItCanDo: "Web filtering with activity reports; may flag searches and send reports to the school or parents.",
               canSee: "Websites and searches (Securly)"),
        Vendor(name: "Lightspeed Systems", keywords: ["lightspeed"], category: "Student monitoring", level: .alert,
               whatItCanDo: "Web filtering, activity reports and classroom screen viewing.",
               canSee: "Websites and possibly your screen (Lightspeed)"),
        Vendor(name: "Hapara", keywords: ["hapara"], category: "Student monitoring", level: .alert,
               whatItCanDo: "Teachers can see your open tabs and browsing during class.",
               canSee: "Open tabs and browsing during class (Hapara)"),
        Vendor(name: "LanSchool", keywords: ["lanschool"], category: "Classroom screen viewing", level: .alert,
               whatItCanDo: "Teachers can view your screen live, see thumbnails and take control.",
               canSee: "Your screen, live (LanSchool)"),
        Vendor(name: "NetSupport", keywords: ["netsupport"], category: "Classroom screen viewing", level: .alert,
               whatItCanDo: "Teachers can view and control your screen.",
               canSee: "Your screen, live (NetSupport)"),
        Vendor(name: "Dyknow", keywords: ["dyknow"], category: "Classroom screen viewing", level: .alert,
               whatItCanDo: "Teachers can view your screen and running apps.", canSee: "Your screen and apps (Dyknow)"),
        Vendor(name: "Impero", keywords: ["impero"], category: "Student monitoring", level: .alert,
               whatItCanDo: "Screen viewing, keyword detection and activity logging.", canSee: "Your screen and typed keywords (Impero)"),
        Vendor(name: "Linewize / Qoria", keywords: ["linewize", "classwize", "qoria", "familyzone"], category: "Student monitoring", level: .alert,
               whatItCanDo: "Web filtering, activity logging and classroom screen viewing.", canSee: "Websites and possibly your screen (Linewize)"),
        Vendor(name: "Blocksi", keywords: ["blocksi"], category: "Student monitoring", level: .alert,
               whatItCanDo: "Web filtering and classroom monitoring.", canSee: "Websites (Blocksi)"),
        Vendor(name: "Deledao", keywords: ["deledao"], category: "Student monitoring", level: .alert,
               whatItCanDo: "AI web filtering that analyzes page content.", canSee: "Websites and page content (Deledao)"),
        Vendor(name: "Smoothwall", keywords: ["smoothwall"], category: "Web filtering", level: .alert,
               whatItCanDo: "Web filtering and safeguarding alerts.", canSee: "Websites (Smoothwall)"),

        // Network security / web filtering
        Vendor(name: "iboss", keywords: ["iboss"], category: "Web filtering", level: .alert,
               whatItCanDo: "Routes web traffic through a cloud filter that can inspect it.", canSee: "Websites, possibly full HTTPS contents (iboss)"),
        Vendor(name: "ContentKeeper", keywords: ["contentkeeper"], category: "Web filtering", level: .alert,
               whatItCanDo: "Web filtering and logging.", canSee: "Websites (ContentKeeper)"),
        Vendor(name: "Cisco Umbrella / Secure Client", keywords: ["umbrella", "com.cisco.anyconnect", "cisco secure client"], category: "Web filtering / VPN", level: .alert,
               whatItCanDo: "Filters DNS and can route traffic through Cisco, logging the domains you visit on any network.",
               canSee: "Domains you visit, on any network (Cisco)"),
        Vendor(name: "Zscaler", keywords: ["zscaler"], category: "Web filtering", level: .alert,
               whatItCanDo: "Routes traffic through Zscaler's cloud, which often decrypts HTTPS for inspection.", canSee: "Websites, possibly full HTTPS contents (Zscaler)"),
        Vendor(name: "Netskope", keywords: ["netskope"], category: "Web filtering", level: .alert,
               whatItCanDo: "Routes and inspects web traffic.", canSee: "Websites, possibly full HTTPS contents (Netskope)"),
        Vendor(name: "Forcepoint", keywords: ["forcepoint", "websense"], category: "Web filtering", level: .alert,
               whatItCanDo: "Web filtering and data-loss monitoring.", canSee: "Websites (Forcepoint)"),
        Vendor(name: "FortiClient", keywords: ["forticlient", "com.fortinet"], category: "Web filtering / VPN", level: .alert,
               whatItCanDo: "Web filtering, VPN and endpoint monitoring.", canSee: "Websites (FortiClient)"),
        Vendor(name: "Palo Alto GlobalProtect", keywords: ["globalprotect", "com.paloaltonetworks"], category: "VPN / web filtering", level: .alert,
               whatItCanDo: "Sends traffic through the organization's firewall.", canSee: "Traffic routed via their firewall (GlobalProtect)"),

        // Endpoint security
        Vendor(name: "CrowdStrike Falcon", keywords: ["crowdstrike"], category: "Endpoint security", level: .alert,
               whatItCanDo: "Records processes, files and network connections for security analysis.", canSee: "Apps you open and processes that run (CrowdStrike)"),
        Vendor(name: "SentinelOne", keywords: ["sentinelone"], category: "Endpoint security", level: .alert,
               whatItCanDo: "Records processes, files and network connections.", canSee: "Apps you open and processes that run (SentinelOne)"),
        Vendor(name: "Sophos", keywords: ["sophos"], category: "Endpoint security / web filtering", level: .alert,
               whatItCanDo: "Antivirus with optional web filtering and activity logging.", canSee: "Apps and possibly websites (Sophos)"),
        Vendor(name: "Microsoft Defender", keywords: ["wdav", "microsoft defender"], category: "Endpoint security", level: .watch,
               whatItCanDo: "Antivirus and endpoint monitoring.", canSee: "Apps you open and processes that run (Defender)"),
        Vendor(name: "Absolute", keywords: ["com.absolute", "absolute software"], category: "Device tracking", level: .watch,
               whatItCanDo: "Tracks device location and can lock or wipe it.", canSee: "Device location (Absolute)"),

        // Parental control (may come from family rather than school)
        Vendor(name: "Qustodio", keywords: ["qustodio"], category: "Parental control", level: .alert,
               whatItCanDo: "Logs websites, app use and screen time.", canSee: "Websites and app use (Qustodio)"),
        Vendor(name: "Bark", keywords: ["com.bark", "bark.us"], category: "Parental control", level: .alert,
               whatItCanDo: "Monitors activity and sends alerts.", canSee: "Activity alerts (Bark)"),

        // Remote access
        Vendor(name: "Apple Remote Desktop (Remote Management)", keywords: ["ardagent"], category: "Remote access", level: .alert,
               whatItCanDo: "Remote Management is on: an administrator can view and control your screen.",
               canSee: "Your screen, if an admin connects (Remote Management)"),
        Vendor(name: "TeamViewer", keywords: ["teamviewer"], category: "Remote access", level: .watch,
               whatItCanDo: "Remote screen viewing and control.", canSee: "Your screen, if someone connects (TeamViewer)"),
        Vendor(name: "AnyDesk", keywords: ["anydesk"], category: "Remote access", level: .watch,
               whatItCanDo: "Remote screen viewing and control.", canSee: "Your screen, if someone connects (AnyDesk)"),
        Vendor(name: "Splashtop", keywords: ["splashtop"], category: "Remote access", level: .watch,
               whatItCanDo: "Remote screen viewing and control.", canSee: "Your screen, if someone connects (Splashtop)"),
        Vendor(name: "ScreenConnect", keywords: ["screenconnect", "connectwise"], category: "Remote access", level: .watch,
               whatItCanDo: "Remote screen viewing and control.", canSee: "Your screen, if someone connects (ScreenConnect)"),

        // Low impact
        Vendor(name: "PaperCut", keywords: ["papercut"], category: "Print tracking", level: .info,
               whatItCanDo: "Logs what you print (document name, page count, time).", canSee: "Names of documents you print (PaperCut)"),
    ]

    /// Certificate-name hints that suggest a web filter or HTTPS inspection appliance.
    static let certHints: [(String, String)] = [
        ("fortinet", "Fortinet firewall"), ("fortigate", "Fortinet FortiGate firewall"),
        ("sophos", "Sophos firewall"), ("zscaler", "Zscaler"), ("securly", "Securly"),
        ("goguardian", "GoGuardian"), ("lightspeed", "Lightspeed"), ("iboss", "iboss"),
        ("contentkeeper", "ContentKeeper"), ("palo alto", "Palo Alto firewall"), ("netskope", "Netskope"),
        ("umbrella", "Cisco Umbrella"), ("cisco", "Cisco"), ("smoothwall", "Smoothwall"),
        ("linewize", "Linewize"), ("forcepoint", "Forcepoint"), ("barracuda", "Barracuda"),
        ("check point", "Check Point firewall"), ("checkpoint", "Check Point firewall"),
        ("untangle", "Untangle firewall"), ("deledao", "Deledao"), ("blocksi", "Blocksi"),
        ("meraki", "Cisco Meraki"), ("sonicwall", "SonicWall firewall"), ("watchguard", "WatchGuard firewall"),
        ("inspection", "SSL inspection"), ("decrypt", "SSL decryption"), ("mitm", "traffic interception"),
        ("proxy", "web proxy"), ("filter", "web filter"),
    ]

    /// Guesses the MDM product from its server URL.
    static func mdmVendor(from server: String) -> String? {
        let s = server.lowercased()
        let table: [(String, String)] = [
            ("jamfcloud", "Jamf Pro"), ("jamf", "Jamf"), ("casper", "Jamf Pro"), (":8443/mdm", "Jamf Pro"),
            ("zuludesk", "Jamf School"), ("mosyle", "Mosyle"), ("kandji", "Kandji"),
            ("manage.microsoft.com", "Microsoft Intune"), ("addigy", "Addigy"), ("jumpcloud", "JumpCloud"),
            ("simplemdm", "SimpleMDM"), ("meraki", "Cisco Meraki"), ("hexnode", "Hexnode"),
            ("awmdm", "Workspace ONE"), ("airwatch", "Workspace ONE"), ("filewave", "FileWave"),
            ("lightspeed", "Lightspeed MDM"), ("fleetdm", "Fleet"),
        ]
        return table.first { s.contains($0.0) }?.1
    }
}
