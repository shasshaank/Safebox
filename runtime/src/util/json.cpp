#include "safebox/util/json.hpp"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <string>

namespace safebox::json {
namespace {

void append_escaped(std::string& out, const std::string& s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
}

void write_indent(std::string& out, std::size_t depth) {
    out.append(depth * 2, ' ');
}

void serialize_impl(const Value& v, std::string& out, bool pretty, std::size_t depth) {
    switch (v.type) {
        case Value::Type::Null:
            out += "null";
            return;
        case Value::Type::Bool:
            out += v.bool_val ? "true" : "false";
            return;
        case Value::Type::Int:
            out += std::to_string(v.int_val);
            return;
        case Value::Type::String:
            append_escaped(out, v.string_val);
            return;
        case Value::Type::Array: {
            out.push_back('[');
            if (!v.array_val.empty()) {
                for (std::size_t i = 0; i < v.array_val.size(); ++i) {
                    if (i > 0) out.push_back(',');
                    if (pretty) {
                        out.push_back('\n');
                        write_indent(out, depth + 1);
                    }
                    serialize_impl(v.array_val[i], out, pretty, depth + 1);
                }
                if (pretty) {
                    out.push_back('\n');
                    write_indent(out, depth);
                }
            }
            out.push_back(']');
            return;
        }
        case Value::Type::Object: {
            out.push_back('{');
            if (!v.object_val.empty()) {
                std::size_t i = 0;
                for (const auto& [k, val] : v.object_val) {
                    if (i++ > 0) out.push_back(',');
                    if (pretty) {
                        out.push_back('\n');
                        write_indent(out, depth + 1);
                    }
                    append_escaped(out, k);
                    out += pretty ? ": " : ":";
                    serialize_impl(val, out, pretty, depth + 1);
                }
                if (pretty) {
                    out.push_back('\n');
                    write_indent(out, depth);
                }
            }
            out.push_back('}');
            return;
        }
    }
}

class Parser {
public:
    explicit Parser(const std::string& input) : s_(input) {}

    bool parse_root(Value& out, std::string& error) {
        skip_ws();
        if (!parse_value(out, error, 0)) {
            return false;
        }
        skip_ws();
        if (pos_ != s_.size()) {
            error = "unexpected trailing characters at offset " + std::to_string(pos_);
            return false;
        }
        return true;
    }

private:
    const std::string& s_;
    std::size_t pos_{0};

    void skip_ws() {
        while (pos_ < s_.size() &&
               (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }

    bool parse_hex4(unsigned int& out) {
        if (pos_ + 4 > s_.size()) return false;
        unsigned int val = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = s_[pos_++];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= static_cast<unsigned int>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<unsigned int>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val |= static_cast<unsigned int>(c - 'A' + 10);
            else return false;
        }
        out = val;
        return true;
    }

    bool parse_string(std::string& out, std::string& error) {
        if (pos_ >= s_.size() || s_[pos_] != '"') {
            error = "expected '\"' at offset " + std::to_string(pos_);
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20) {
                error = "unescaped control character in JSON string";
                return false;
            }
            if (c == '\\') {
                if (pos_ >= s_.size()) {
                    error = "truncated escape sequence in JSON string";
                    return false;
                }
                const char esc = s_[pos_++];
                switch (esc) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        unsigned int cp = 0;
                        if (!parse_hex4(cp)) {
                            error = "invalid \\u escape sequence";
                            return false;
                        }
                        if (cp == 0) {
                            error = "embedded NUL (\\u0000) is not allowed in SafeBox JSON strings";
                            return false;
                        }
                        if (cp >= 0xD800 && cp <= 0xDFFF) {
                            error = "UTF-16 surrogate code points are not allowed in SafeBox JSON strings";
                            return false;
                        }
                        if (cp < 0x80) {
                            out.push_back(static_cast<char>(cp));
                        } else if (cp < 0x800) {
                            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        } else {
                            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        }
                        break;
                    }
                    default:
                        error = "invalid escape sequence in JSON string";
                        return false;
                }
            } else {
                out.push_back(c);
            }
        }
        error = "unterminated JSON string";
        return false;
    }

    bool parse_number(Value& out, std::string& error) {
        const std::size_t start = pos_;
        if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            error = "invalid number at offset " + std::to_string(start);
            return false;
        }
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) {
            error = "floating-point numbers are not supported in canonical SafeBox JSON";
            return false;
        }
        const std::string tok = s_.substr(start, pos_ - start);
        char* end = nullptr;
        errno = 0;
        const long long val = std::strtoll(tok.c_str(), &end, 10);
        if (errno != 0 || end != tok.c_str() + tok.size()) {
            error = "integer overflow in JSON number: " + tok;
            return false;
        }
        out = Value::make_int(static_cast<std::int64_t>(val));
        return true;
    }

    bool parse_value(Value& out, std::string& error, int depth) {
        if (depth > 64) {
            error = "JSON nesting depth exceeded";
            return false;
        }
        skip_ws();
        if (pos_ >= s_.size()) {
            error = "unexpected end of JSON input";
            return false;
        }
        const char c = s_[pos_];
        if (c == 'n' && s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out = Value::make_null();
            return true;
        }
        if (c == 't' && s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out = Value::make_bool(true);
            return true;
        }
        if (c == 'f' && s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out = Value::make_bool(false);
            return true;
        }
        if (c == '"') {
            std::string str;
            if (!parse_string(str, error)) return false;
            out = Value::make_string(std::move(str));
            return true;
        }
        if (c == '[') {
            ++pos_;
            out = Value::make_array();
            skip_ws();
            if (pos_ < s_.size() && s_[pos_] == ']') {
                ++pos_;
                return true;
            }
            for (;;) {
                Value elem;
                if (!parse_value(elem, error, depth + 1)) return false;
                out.array_val.push_back(std::move(elem));
                skip_ws();
                if (pos_ >= s_.size()) {
                    error = "unterminated JSON array";
                    return false;
                }
                if (s_[pos_] == ']') {
                    ++pos_;
                    return true;
                }
                if (s_[pos_] != ',') {
                    error = "expected ',' or ']' in JSON array";
                    return false;
                }
                ++pos_;
            }
        }
        if (c == '{') {
            ++pos_;
            out = Value::make_object();
            skip_ws();
            if (pos_ < s_.size() && s_[pos_] == '}') {
                ++pos_;
                return true;
            }
            for (;;) {
                skip_ws();
                std::string key;
                if (!parse_string(key, error)) return false;
                skip_ws();
                if (pos_ >= s_.size() || s_[pos_] != ':') {
                    error = "expected ':' after JSON object key";
                    return false;
                }
                ++pos_;
                Value val;
                if (!parse_value(val, error, depth + 1)) return false;
                if (out.object_val.count(key) > 0) {
                    error = "duplicate JSON object key: " + key;
                    return false;
                }
                out.object_val[std::move(key)] = std::move(val);
                skip_ws();
                if (pos_ >= s_.size()) {
                    error = "unterminated JSON object";
                    return false;
                }
                if (s_[pos_] == '}') {
                    ++pos_;
                    return true;
                }
                if (s_[pos_] != ',') {
                    error = "expected ',' or '}' in JSON object";
                    return false;
                }
                ++pos_;
            }
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            return parse_number(out, error);
        }
        error = "unexpected character in JSON at offset " + std::to_string(pos_);
        return false;
    }
};

}  // namespace

std::string serialize(const Value& value, bool pretty) {
    std::string out;
    serialize_impl(value, out, pretty, 0);
    if (pretty) {
        out.push_back('\n');
    }
    return out;
}

bool parse(const std::string& input, Value& out, std::string& error) {
    constexpr std::size_t kMaxJsonInputBytes = 64 * 1024 * 1024;
    if (input.size() > kMaxJsonInputBytes) {
        error = "JSON input exceeds maximum allowed size";
        return false;
    }
    Parser p(input);
    return p.parse_root(out, error);
}

}  // namespace safebox::json
