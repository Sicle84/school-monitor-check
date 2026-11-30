<p align="center"><img src="Icon/AppIcon-1024.png" width="160" alt="School Monitor Check icon"></p>

# School Monitor Check

A free, open-source Mac app that shows you **what your school (or employer) can monitor** on your Mac and network, in plain English.

It's **read-only**. It doesn't change, disable or bypass anything. It just tells you what's there, so you can decide what to keep off a managed device.

## What it checks

| Area | What it looks for |
|---|---|
| **Device management** | Whether the Mac is enrolled in MDM (Jamf, Mosyle, Kandji, Intune, …) and whether it was enrolled automatically at purchase |
| **Settings profiles** | Web content filters, managed VPNs, global proxies, managed DNS, Apple Classroom, root certificates, FileVault key escrow, restrictions (for example private browsing being turned off) |
| **Privacy permissions** | Apps the organization pre-approved to record the screen, monitor keystrokes, control the Mac or read all files |
| **Monitoring software** | 45+ known tools: GoGuardian, Securly, Lightspeed, LanSchool, Hapara, NetSupport, Jamf Protect, CrowdStrike, Zscaler, Cisco Umbrella, remote-access tools, and more. Also any active endpoint security or network system extensions |
| **Browsers** | Force-installed extensions and policies in Chrome, Edge, Brave and Firefox (incognito turned off, forced proxy, cloud management) |
| **HTTPS inspection** | Connects to 8 popular sites and checks whether the certificate came from the real website or from a certificate your organization installed. If it's the organization's, a firewall is decrypting your HTTPS traffic |
| **Network** | Wi-Fi security type (enterprise login vs shared password), proxies, who handles your DNS, VPN status |

It ends with a summary: **"Your school can likely see: …"** and **"Not detected: …"**.

## Install

### Option 1: Download

1. Download `SchoolMonitorCheck-x.y.z.zip` from [Releases](../../releases) and unzip it.
2. Because the app isn't notarized by Apple, the first time you open it **right-click (or Control-click) the app → Open → Open**. On newer macOS versions you may need to go to **System Settings → Privacy & Security → Open Anyway** instead.

> Some managed Macs block apps from unidentified developers. If yours does, use Option 2 on a Mac where you can install the Command Line Tools, or just read the checklist below.

### Option 2: Build from source

Needs macOS 13 or later and the Xcode Command Line Tools (`xcode-select --install`).

```bash
git clone https://github.com/<your-username>/school-monitor-check.git
cd school-monitor-check
./build.sh
open "build/School Monitor Check.app"
```

### Text-only mode

```bash
"build/School Monitor Check.app/Contents/MacOS/SchoolMonitorCheck" --text
```

## Privacy

- Everything runs locally. **No data is collected or uploaded.**
- The only network activity is a TLS handshake (no page download) with 8 public websites, to test for HTTPS inspection.
- No admin password is needed. The app only reads what a normal user can already see.
- **Before sharing a report**, remember it can contain your school's server names, certificate names and profile names.

## What it *can't* see

- **Monitoring on the school's servers.** Email, Drive, Docs and chats in a school Google or Microsoft account can be scanned server-side (Gaggle, GoGuardian Beacon, Bark for Schools) on any device.
- **Network-side logging.** Any network can log which sites you connect to, even if nothing is installed on your Mac.
- **Unknown tools.** Software detection uses a list of known products. If you find one that's missing, please open an issue or PR.
- HTTPS inspection only shows up on the network that does it. Run the scan at school **and** at home to compare.

## Understanding the results

| Icon | Meaning |
|---|---|
| 🔴 Active monitoring | A monitoring capability is installed and active |
| 🟠 Possible monitoring | Monitoring is possible or likely, depending on how it's configured |
| 🔵 Info | Good to know, not monitoring by itself |
| 🟢 OK | Nothing found |

**Practical advice:** if a Mac is managed by your school, treat it as a school device. Use your own phone or computer on your own network for anything private. Don't try to disable or remove school management. It's usually against your school's acceptable-use policy, and the management tools will report it.

## Contributing

Detections live in plain Swift tables, so they're easy to extend:

- `Sources/KnownVendors.swift`: monitoring products and certificate-name hints
- `Sources/Scanner.swift`: `payloadMeanings` (profile types), `tccMeanings` (privacy permissions), `publicDNS`

PRs that add vendors, fix false positives or improve explanations are welcome. Please keep the app read-only.

## License

MIT
