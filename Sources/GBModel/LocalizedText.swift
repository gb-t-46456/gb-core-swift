import Foundation

public enum GBLanguage: String, CaseIterable, Sendable {
    case enUS = "en-US"
    case zhCN = "zh-CN"
    case zhTW = "zh-TW"

    public var displayName: String {
        switch self {
        case .enUS: return "English"
        case .zhCN: return "简体中文"
        case .zhTW: return "繁體中文"
        }
    }
}

/// Multilingual description supporting en-US, zh-CN and zh-TW, with graceful
/// fallback for legacy plain-string values.
public struct LocalizedText: Codable, Equatable, Hashable, Sendable {
    public var values: [String: String]

    public init(_ values: [String: String] = [:]) {
        self.values = values
    }

    public init(enUS: String, zhCN: String? = nil, zhTW: String? = nil) {
        values = ["en-US": enUS, "zh-CN": zhCN ?? enUS, "zh-TW": zhTW ?? zhCN ?? enUS]
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let single = try? container.decode(String.self) {
            values = ["en-US": single]
            return
        }
        values = try container.decode([String: String].self)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(values)
    }

    public subscript(language: GBLanguage) -> String? {
        values[language.rawValue]
    }

    public func localized(_ language: GBLanguage) -> String {
        if let value = values[language.rawValue], !value.isEmpty { return value }
        return values[GBLanguage.enUS.rawValue]
            ?? values[GBLanguage.zhCN.rawValue]
            ?? values[GBLanguage.zhTW.rawValue]
            ?? values.values.sorted().first
            ?? ""
    }

    public var isEmpty: Bool { values.isEmpty }
}
