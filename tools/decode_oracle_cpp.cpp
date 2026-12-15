// Decoder oracle for the lean-s7commplus conformance corpus, through the C++ wrapper:
// `KIND HEX` lines in, `ok RESULT CONSUMED` or `err` out, as DecodeMain.lean answers.
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "s7commplus/legitimation.hpp"
#include "s7commplus/pvalue.hpp"
#include "s7commplus/typeinfo.hpp"
#include "s7commplus/vlq.hpp"

namespace {

std::optional<std::vector<std::uint8_t>> parse_hex(const std::string& text) {
    if (text.size() % 2 != 0) return std::nullopt;
    auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<std::uint8_t> bytes;
    for (std::size_t i = 0; i < text.size(); i += 2) {
        int high = digit(text[i]), low = digit(text[i + 1]);
        if (high < 0 || low < 0) return std::nullopt;
        bytes.push_back(static_cast<std::uint8_t>(high * 16 + low));
    }
    return bytes;
}

template <typename T>
std::string ok(const s7commplus::Decoded<T>& decoded) {
    std::ostringstream out;
    out << "ok " << +decoded.value << ' ' << decoded.consumed;
    return out.str();
}

std::string answer(const std::string& line) {
    std::string trimmed = line;
    while (!trimmed.empty() && (trimmed.back() == '\r' || trimmed.back() == ' ')) trimmed.pop_back();
    auto space = trimmed.find(' ');
    std::string kind = trimmed.substr(0, space);
    std::vector<std::uint8_t> data;
    if (space != std::string::npos) {
        std::string hex = trimmed.substr(space + 1);
        if (hex.find(' ') != std::string::npos) return "err";
        auto parsed = parse_hex(hex);
        if (!parsed) return "err";
        data = *parsed;
    }
    try {
        if (kind == "u32") return ok(s7commplus::vlq::decode_u32(data.data(), data.size()));
        if (kind == "u64") return ok(s7commplus::vlq::decode_u64(data.data(), data.size()));
        if (kind == "i32") return ok(s7commplus::vlq::decode_i32(data.data(), data.size()));
        if (kind == "i64") return ok(s7commplus::vlq::decode_i64(data.data(), data.size()));
        if (kind == "pvalue") {
            auto decoded = s7commplus::decode_pvalue(data.data(), data.size());
            std::ostringstream out;
            out << "ok ";
            for (std::uint8_t byte : decoded.value.raw()) {
                static const char digits[] = "0123456789abcdef";
                out << digits[byte >> 4] << digits[byte & 15];
            }
            out << ' ' << decoded.consumed;
            return out.str();
        }
        if (kind == "challenge") {
            std::ostringstream out;
            out << "ok ";
            for (std::uint8_t byte : s7commplus::decode_legitimation_challenge(data.data(), data.size())) {
                static const char digits[] = "0123456789abcdef";
                out << digits[byte >> 4] << digits[byte & 15];
            }
            out << " 0";
            return out.str();
        }
        if (kind == "vartypes") {
            auto decoded = s7commplus::decode_vartype_list(data.data(), data.size());
            std::ostringstream out;
            out << "ok ";
            for (std::size_t i = 0; i < decoded.value.size(); i++) {
                const auto& v = decoded.value[i];
                out << (i ? ";" : "") << v.lid << ':' << v.symbol_crc << ':' << +v.softdatatype << ':'
                    << v.attribute_flags << ':' << +v.bitoffset_flags;
            }
            out << ' ' << decoded.consumed;
            return out.str();
        }
        if (kind == "varnames") {
            auto decoded = s7commplus::decode_varname_list(data.data(), data.size());
            std::ostringstream out;
            out << "ok ";
            for (std::size_t i = 0; i < decoded.value.size(); i++) {
                if (i) out << ',';
                for (unsigned char byte : decoded.value[i]) {
                    static const char digits[] = "0123456789abcdef";
                    out << digits[byte >> 4] << digits[byte & 15];
                }
            }
            out << ' ' << decoded.consumed;
            return out.str();
        }
        if (kind == "level") return "ok " + std::to_string(s7commplus::decode_protection_level(data.data(), data.size())) + " 0";
        if (kind == "mode") {
            auto mode = s7commplus::session_version_legitimation_mode(data.data(), data.size());
            return std::string("ok ") + s7commplus::legitimation_mode_name(mode) + " 0";
        }
    } catch (const s7commplus::DecodeError&) {
    }
    return "err";
}

}  // namespace

int main() {
    std::ios::sync_with_stdio(false);
    std::string line;
    while (std::getline(std::cin, line)) std::cout << answer(line) << '\n';
    return 0;
}
