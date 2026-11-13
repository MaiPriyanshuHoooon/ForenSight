import Foundation

/// RFC 8259 reader with System.Text.Json's defaults: no trailing commas, no comments, duplicate keys
/// last-wins, max depth 64, lone surrogate escapes refused. Foundation's parser differs on all of the
/// first three, which the request-cases.json parity table caught.
enum StrictJSON {
    struct Number {}

    static func parse(_ text: String) -> Any? {
        var p = Parser(s: Array(text.unicodeScalars))
        guard let v = p.value(depth: 0) else { return nil }
        p.ws()
        return p.i == p.s.count ? v : nil
    }

    private struct Parser {
        let s: [Unicode.Scalar]
        var i = 0

        mutating func ws() { while i < s.count, [" ", "\t", "\n", "\r"].contains(s[i]) { i += 1 } }

        mutating func lit(_ w: String) -> Bool {
            let w = Array(w.unicodeScalars)
            guard i + w.count <= s.count, Array(s[i ..< i + w.count]) == w else { return false }
            i += w.count; return true
        }

        mutating func value(depth: Int) -> Any? {
            ws()
            guard i < s.count else { return nil }
            switch s[i] {
            case "{":
                guard depth < 64 else { return nil }
                i += 1; ws()
                var o: [String: Any] = [:]
                if lit("}") { return o }
                while true {
                    ws()
                    guard i < s.count, s[i] == "\"", let k = string() else { return nil }
                    ws()
                    guard lit(":"), let v = value(depth: depth + 1) else { return nil }
                    o[k] = v
                    ws()
                    if lit("}") { return o }
                    guard lit(",") else { return nil }
                }
            case "[":
                guard depth < 64 else { return nil }
                i += 1; ws()
                var a: [Any] = []
                if lit("]") { return a }
                while true {
                    guard let v = value(depth: depth + 1) else { return nil }
                    a.append(v); ws()
                    if lit("]") { return a }
                    guard lit(",") else { return nil }
                }
            case "\"": return string()
            case "t": return lit("true") ? true : nil
            case "f": return lit("false") ? false : nil
            case "n": return lit("null") ? NSNull() : nil
            default: return number()
            }
        }

        mutating func digits() -> Int {
            let start = i
            while i < s.count, ("0" ... "9").contains(s[i]) { i += 1 }
            return i - start
        }

        mutating func number() -> Any? {
            _ = lit("-")
            if lit("0") {} else if i < s.count, ("1" ... "9").contains(s[i]) { _ = digits() } else { return nil }
            if lit("."), digits() == 0 { return nil }
            if i < s.count, s[i] == "e" || s[i] == "E" {
                i += 1
                if !lit("+") { _ = lit("-") }
                if digits() == 0 { return nil }
            }
            return Number()
        }

        mutating func hex4() -> UInt32? {
            guard i + 4 <= s.count, let v = UInt32(String(String.UnicodeScalarView(s[i ..< i + 4])), radix: 16) else { return nil }
            i += 4; return v
        }

        mutating func string() -> String? {
            i += 1
            var out = String.UnicodeScalarView()
            while i < s.count {
                let c = s[i]; i += 1
                switch c {
                case "\"": return String(out)
                case "\\":
                    guard i < s.count else { return nil }
                    let e = s[i]; i += 1
                    switch e {
                    case "\"", "\\", "/": out.append(e)
                    case "b": out.append("\u{08}")
                    case "f": out.append("\u{0C}")
                    case "n": out.append("\n")
                    case "r": out.append("\r")
                    case "t": out.append("\t")
                    case "u":
                        guard let hi = hex4() else { return nil }
                        if (0xD800 ... 0xDBFF).contains(hi) {
                            guard lit("\\u"), let lo = hex4(), (0xDC00 ... 0xDFFF).contains(lo) else { return nil }
                            out.append(Unicode.Scalar(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))!)
                        } else {
                            guard let u = Unicode.Scalar(hi) else { return nil } // lone low surrogate
                            out.append(u)
                        }
                    default: return nil
                    }
                default:
                    guard c.value >= 0x20 else { return nil }
                    out.append(c)
                }
            }
            return nil
        }
    }
}
