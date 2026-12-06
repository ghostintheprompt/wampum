import SwiftUI

enum WorkbenchSurface: String, CaseIterable, Identifiable {
    case code = "Code"
    case browser = "Browser"
    case recon = "Recon"
    case artex = "ARTEX"
    case access = "Access"
    case ai = "AI Red Team"
    case wireless = "Wireless"
    case findings = "Findings"
    case integrity = "Integrity"
    case controller = "Controller"

    var id: String { rawValue }

    enum Section: String, CaseIterable {
        case workspace = "Workspace"
        case security = "Security & Audit"
        case governance = "Governance"
    }

    var section: Section {
        switch self {
        case .code, .browser: return .workspace
        case .recon, .artex, .access, .ai, .wireless, .findings: return .security
        case .integrity, .controller: return .governance
        }
    }

    var icon: String {
        switch self {
        case .code: return "chevron.left.forwardslash.chevron.right"
        case .browser: return "globe"
        case .recon: return "antenna.radiowaves.left.and.right"
        case .artex: return "point.3.connected.trianglepath.dotted"
        case .access: return "key.horizontal"
        case .ai: return "sparkles.rectangle.stack"
        case .wireless: return "wifi.router"
        case .findings: return "checkmark.shield"
        case .integrity: return "checkmark.seal"
        case .controller: return "terminal"
        }
    }

    var isSecurityTool: Bool {
        section == .security
    }

    static func fromStartEnvironment(_ raw: String?) -> WorkbenchSurface {
        guard let raw else { return .code }
        switch raw.lowercased() {
        case "integrity": return .integrity
        case "browser": return .browser
        case "tools", "recon": return .recon
        case "artex": return .artex
        case "access": return .access
        case "ai": return .ai
        case "wireless": return .wireless
        case "findings": return .findings
        case "controller": return .controller
        default: return .code
        }
    }
}

enum WampumPalette {
    static let canvas       = Color(red: 0.055, green: 0.063, blue: 0.078) // #0E1014
    static let sidebar      = Color(red: 0.075, green: 0.086, blue: 0.106) // #13161B
    static let surface      = Color(red: 0.098, green: 0.114, blue: 0.141) // #191D24
    static let elevated     = Color(red: 0.129, green: 0.149, blue: 0.184) // #21262F
    static let input        = Color(red: 0.063, green: 0.075, blue: 0.094) // #101318
    static let border       = Color.white.opacity(0.08)
    static let borderStrong = Color.white.opacity(0.15)

    static let accent       = Color(red: 0.31, green: 0.56, blue: 0.97)   // #4F8FF7 steel cobalt
    static let emerald      = Color(red: 0.20, green: 0.83, blue: 0.60)   // #34D399 verified/live
    static let amber        = Color(red: 0.96, green: 0.64, blue: 0.20)   // #F5A333 warning/lead
    static let crimson      = Color(red: 0.94, green: 0.35, blue: 0.35)   // #F05959 error/block

    static let textPrimary   = Color.white.opacity(0.93)
    static let textSecondary = Color.white.opacity(0.62)
    static let textMuted     = Color.white.opacity(0.40)
}

struct StatusPill: View {
    enum Tone { case neutral, info, ok, warn, danger }
    let text: String
    var tone: Tone = .neutral
    var icon: String? = nil

    private var fg: Color {
        switch tone {
        case .neutral: return WampumPalette.textSecondary
        case .info:    return WampumPalette.accent
        case .ok:      return WampumPalette.emerald
        case .warn:    return WampumPalette.amber
        case .danger:  return WampumPalette.crimson
        }
    }

    var body: some View {
        HStack(spacing: 5) {
            if let icon {
                Image(systemName: icon)
                    .font(.system(size: 9, weight: .semibold))
            }
            Text(text)
                .font(.system(size: 11, weight: .medium))
                .lineLimit(1)
        }
        .foregroundStyle(fg)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(fg.opacity(0.12))
        .overlay(
            RoundedRectangle(cornerRadius: 5)
                .stroke(fg.opacity(0.26), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 5))
    }
}

struct WorkbenchCard<Trailing: View, Content: View>: View {
    let title: String
    var subtitle: String? = nil
    var icon: String? = nil
    let trailing: Trailing
    let content: Content

    init(
        _ title: String,
        subtitle: String? = nil,
        icon: String? = nil,
        @ViewBuilder trailing: () -> Trailing = { EmptyView() },
        @ViewBuilder content: () -> Content
    ) {
        self.title = title
        self.subtitle = subtitle
        self.icon = icon
        self.trailing = trailing()
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 8) {
                if let icon {
                    Image(systemName: icon)
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(WampumPalette.accent)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(WampumPalette.textPrimary)
                    if let subtitle, !subtitle.isEmpty {
                        Text(subtitle)
                            .font(.system(size: 11.5))
                            .foregroundStyle(WampumPalette.textSecondary)
                    }
                }
                Spacer(minLength: 8)
                trailing
            }
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(WampumPalette.surface)
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(WampumPalette.border, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }
}

struct DarkTextEditor: View {
    @Binding var text: String
    var placeholder: String = ""
    var minHeight: CGFloat = 76
    var maxHeight: CGFloat? = nil
    var monospaced: Bool = true

    var body: some View {
        ZStack(alignment: .topLeading) {
            if text.isEmpty && !placeholder.isEmpty {
                Text(placeholder)
                    .font(monospaced ? .system(size: 12, design: .monospaced) : .system(size: 12.5))
                    .foregroundStyle(WampumPalette.textMuted)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 9)
                    .allowsHitTesting(false)
            }
            TextEditor(text: $text)
                .font(monospaced ? .system(size: 12, design: .monospaced) : .system(size: 12.5))
                .foregroundStyle(WampumPalette.textPrimary)
                .scrollContentBackground(.hidden)
                .padding(5)
        }
        .frame(minHeight: minHeight, maxHeight: maxHeight)
        .background(WampumPalette.input)
        .overlay(
            RoundedRectangle(cornerRadius: 7)
                .stroke(WampumPalette.borderStrong, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 7))
    }
}

struct SubTabBar<Tab: Hashable & Identifiable>: View {
    let tabs: [Tab]
    @Binding var selection: Tab
    let label: (Tab) -> String
    var icon: ((Tab) -> String?)? = nil

    var body: some View {
        HStack(spacing: 4) {
            ForEach(tabs) { tab in
                let isSelected = selection == tab
                Button {
                    selection = tab
                } label: {
                    HStack(spacing: 6) {
                        if let iconName = icon?(tab) {
                            Image(systemName: iconName)
                                .font(.system(size: 11, weight: .medium))
                        }
                        Text(label(tab))
                            .font(.system(size: 12, weight: isSelected ? .semibold : .medium))
                            .lineLimit(1)
                    }
                    .foregroundStyle(isSelected ? WampumPalette.textPrimary : WampumPalette.textSecondary)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 6)
                    .background(isSelected ? WampumPalette.elevated : Color.clear)
                    .overlay(
                        RoundedRectangle(cornerRadius: 6)
                            .stroke(isSelected ? WampumPalette.borderStrong : Color.clear, lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                }
                .buttonStyle(.plain)
            }
            Spacer(minLength: 0)
        }
        .padding(4)
        .background(WampumPalette.sidebar)
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(WampumPalette.border, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

struct WorkbenchEmptyState: View {
    let icon: String
    let title: String
    let detail: String
    var actionTitle: String? = nil
    var action: (() -> Void)? = nil

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 26, weight: .light))
                .foregroundStyle(WampumPalette.textMuted)
            Text(title)
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(WampumPalette.textPrimary)
            Text(detail)
                .font(.system(size: 12))
                .foregroundStyle(WampumPalette.textSecondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 340)
            if let actionTitle, let action {
                Button(actionTitle, action: action)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.regular)
                    .padding(.top, 4)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }
}
