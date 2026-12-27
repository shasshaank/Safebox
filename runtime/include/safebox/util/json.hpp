#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace safebox::json {

struct Value {
    enum class Type { Null, Bool, Int, String, Array, Object };

    Type type{Type::Null};
    bool bool_val{false};
    std::int64_t int_val{0};
    std::string string_val;
    std::vector<Value> array_val;
    // std::map keeps object keys sorted lexicographically for canonical JSON.
    std::map<std::string, Value> object_val;

    static Value make_null() { return Value{}; }
    static Value make_bool(bool b) { Value v; v.type = Type::Bool; v.bool_val = b; return v; }
    static Value make_int(std::int64_t i) { Value v; v.type = Type::Int; v.int_val = i; return v; }
    static Value make_string(std::string s) { Value v; v.type = Type::String; v.string_val = std::move(s); return v; }
    static Value make_array(std::vector<Value> a = {}) { Value v; v.type = Type::Array; v.array_val = std::move(a); return v; }
    static Value make_object(std::map<std::string, Value> o = {}) { Value v; v.type = Type::Object; v.object_val = std::move(o); return v; }

    [[nodiscard]] bool is_null() const noexcept { return type == Type::Null; }
    [[nodiscard]] bool is_bool() const noexcept { return type == Type::Bool; }
    [[nodiscard]] bool is_int() const noexcept { return type == Type::Int; }
    [[nodiscard]] bool is_string() const noexcept { return type == Type::String; }
    [[nodiscard]] bool is_array() const noexcept { return type == Type::Array; }
    [[nodiscard]] bool is_object() const noexcept { return type == Type::Object; }

    [[nodiscard]] const Value* find(const std::string& key) const noexcept {
        if (!is_object()) return nullptr;
        auto it = object_val.find(key);
        return it == object_val.end() ? nullptr : &it->second;
    }
};

// Deterministic canonical JSON serialization (sorted keys, LF newline, no trailing spaces).
std::string serialize(const Value& value, bool pretty = true);

// Strict JSON parser (rejects trailing garbage and malformed escapes/numbers).
bool parse(const std::string& input, Value& out, std::string& error);

}  // namespace safebox::json
