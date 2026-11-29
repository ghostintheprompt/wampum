import Foundation

enum ProjectCheckTaskKind: String, CaseIterable {
    case build
    case test
    case lint

    var title: String { rawValue.capitalized }
}

struct ProjectCheckTask: Identifiable, Equatable {
    let kind: ProjectCheckTaskKind
    let name: String
    let command: String
    let source: String
    fileprivate let declaration: Data

    var id: String { "\(source):\(kind.rawValue)" }
}

struct ProjectCheckTaskCatalog {
    let tasks: [ProjectCheckTask]
    let notices: [String]
}

enum ProjectCheckTaskDiscovery {
    private static let maximumDeclarationSize = 1_048_576

    private enum DeclarationRead {
        case missing
        case data(Data)
        case issue(String)
    }

    static func discover(in root: URL) -> ProjectCheckTaskCatalog {
        var tasks: [ProjectCheckTask] = []
        var notices: [String] = []

        switch readDeclaration("Package.swift", in: root) {
        case .data(let declaration):
            tasks.append(ProjectCheckTask(kind: .build, name: "Swift Package Build",
                                          command: "swift build", source: "Package.swift",
                                          declaration: declaration))
            tasks.append(ProjectCheckTask(kind: .test, name: "Swift Package Test",
                                          command: "swift test", source: "Package.swift",
                                          declaration: declaration))
        case .issue(let notice):
            notices.append(notice)
        case .missing:
            break
        }

        let package = packageTasks(in: root)
        tasks += package.tasks
        notices += package.notices

        makefileSearch: for filename in ["GNUmakefile", "makefile", "Makefile"] {
            switch readDeclaration(filename, in: root) {
            case .missing:
                continue
            case .issue(let notice):
                notices.append(notice)
                break makefileSearch
            case .data(let declaration):
                guard let text = String(data: declaration, encoding: .utf8) else {
                    notices.append("\(filename) is not valid UTF-8; Make tasks were not discovered.")
                    break makefileSearch
                }
                let targets = makeTargets(in: text)
                for kind in ProjectCheckTaskKind.allCases where targets.contains(kind.rawValue) {
                    tasks.append(ProjectCheckTask(kind: kind, name: "Make \(kind.title)",
                                                  command: "make \(kind.rawValue)", source: filename,
                                                  declaration: declaration))
                }
                break makefileSearch
            }
        }

        return ProjectCheckTaskCatalog(tasks: tasks, notices: notices)
    }

    private static func packageTasks(in root: URL) -> (tasks: [ProjectCheckTask], notices: [String]) {
        let declaration: Data
        switch readDeclaration("package.json", in: root) {
        case .data(let data):
            declaration = data
        case .issue(let notice):
            return ([], [notice])
        case .missing:
            return ([], [])
        }
        guard let object = try? JSONSerialization.jsonObject(with: declaration),
              let package = object as? [String: Any] else {
            return ([], ["package.json is not a valid JSON object; npm tasks were not discovered."])
        }
        guard let scripts = package["scripts"] as? [String: Any] else {
            return package["scripts"] == nil
                ? ([], [])
                : ([], ["package.json scripts must be an object; npm tasks were not discovered."])
        }
        let (runner, managerSource, managerNotice) = packageRunner(for: package, root: root)
        guard let runner, let managerSource else { return ([], [managerNotice ?? "Package manager is ambiguous; tasks were not discovered."]) }
        var tasks: [ProjectCheckTask] = []
        var notices: [String] = managerNotice.map { [$0] } ?? []
        for kind in ProjectCheckTaskKind.allCases {
            guard let declared = scripts[kind.rawValue] else { continue }
            guard let script = declared as? String,
                  !script.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                notices.append("package.json script '\(kind.rawValue)' is empty or not a string; it was not exposed as a task.")
                continue
            }
            tasks.append(ProjectCheckTask(kind: kind, name: "\(runner) \(kind.title)",
                                          command: "\(runner) run \(kind.rawValue)",
                                          source: "package.json scripts / \(managerSource)",
                                          declaration: declaration))
        }
        return (tasks, notices)
    }

    private static func packageRunner(for package: [String: Any], root: URL) -> (String?, String?, String?) {
        if let raw = package["packageManager"] {
            guard let declaration = raw as? String, let runner = packageRunner(declaration) else {
                return (nil, nil, "package.json has an unsupported packageManager declaration; named scripts were not exposed.")
            }
            return (runner, "packageManager", nil)
        }
        let lockfiles: [(String, [String])] = [
            ("pnpm", ["pnpm-lock.yaml"]),
            ("yarn", ["yarn.lock"]),
            ("bun", ["bun.lock", "bun.lockb"]),
            ("npm", ["package-lock.json"])
        ]
        let present = lockfiles.filter { _, names in names.contains { isRegularFile($0, in: root) } }
        guard present.count <= 1 else {
            return (nil, nil, "Multiple package-manager lockfiles were found; set packageManager in package.json before using named scripts.")
        }
        if let (runner, _) = present.first { return (runner, "\(runner) lockfile", nil) }
        return ("npm", "npm default", nil)
    }

    private static func packageRunner(_ declaration: String) -> String? {
        let name = declaration.split(separator: "@", maxSplits: 1).first.map(String.init)?.lowercased()
        guard let name, ["npm", "yarn", "pnpm", "bun"].contains(name) else { return nil }
        return name
    }

    private static func makeTargets(in text: String) -> Set<String> {
        var targets = Set<String>()
        let supported = Set(ProjectCheckTaskKind.allCases.map(\.rawValue))
        for line in text.split(whereSeparator: \.isNewline) {
            guard let first = line.first, !first.isWhitespace else { continue }
            let declaration = line.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0]
            guard let colon = declaration.firstIndex(of: ":") else { continue }
            let afterColon = declaration.index(after: colon)
            if afterColon < declaration.endIndex, declaration[afterColon] == "=" { continue }
            let names = declaration[..<colon].split(whereSeparator: \.isWhitespace).map(String.init)
            guard names != [".PHONY"] else { continue }
            targets.formUnion(names.filter { supported.contains($0) })
        }
        return targets
    }

    private static func readDeclaration(_ filename: String, in root: URL) -> DeclarationRead {
        let url = root.appendingPathComponent(filename, isDirectory: false)
        guard FileManager.default.fileExists(atPath: url.path) else { return .missing }
        guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]),
              values.isSymbolicLink != true,
              values.isRegularFile == true,
              let size = values.fileSize,
              size <= maximumDeclarationSize else {
            return .issue("\(filename) is not a regular file under 1 MiB; tasks from it were not discovered.")
        }
        guard let data = try? Data(contentsOf: url), data.count <= maximumDeclarationSize else {
            return .issue("\(filename) could not be read within the 1 MiB limit; tasks from it were not discovered.")
        }
        return .data(data)
    }

    private static func isRegularFile(_ filename: String, in root: URL) -> Bool {
        let url = root.appendingPathComponent(filename, isDirectory: false)
        guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]) else { return false }
        return values.isSymbolicLink != true && values.isRegularFile == true
    }
}
