/// @file
/// C++17 view of s7commplus/comments.h: the TIA comments keyed by variable name.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "s7commplus/comments.h"

namespace s7commplus {

/// The comments of a program; see s7commplus_comments. Move-only; owns the C result.
class Comments {
public:
    /// One variable's comment: (language, text) pairs in the order of languages_present().
    struct Entry {
        std::string name;
        std::vector<std::pair<std::string, std::string>> texts;
    };

    Comments() { c_ = s7commplus_comments{}; }
    /// Take ownership of a C result.
    explicit Comments(s7commplus_comments& c) : c_(c) { c = s7commplus_comments{}; }
    Comments(Comments&& other) noexcept : c_(other.c_) { other.c_ = s7commplus_comments{}; }
    Comments& operator=(Comments&& other) noexcept {
        if (this != &other) {
            s7commplus_comments_free(&c_);
            c_ = other.c_;
            other.c_ = s7commplus_comments{};
        }
        return *this;
    }
    Comments(const Comments&) = delete;
    Comments& operator=(const Comments&) = delete;
    ~Comments() { s7commplus_comments_free(&c_); }

    /// Resolve the comments of an EXPLORE reply of the program; see s7commplus_collect_comments.
    /// Returns the status; on failure `out` is left empty.
    static s7commplus_status collect(const std::uint8_t* reply, std::size_t size, Comments& out,
                                     std::size_t max_comments = S7COMMPLUS_COMMENTS_MAX_COMMENTS,
                                     std::size_t max_depth = S7COMMPLUS_COMMENTS_MAX_DEPTH) {
        s7commplus_comments c;
        s7commplus_status status = s7commplus_collect_comments(reply, size, max_comments, max_depth, &c);
        if (status == S7COMMPLUS_OK) out = Comments(c);
        return status;
    }

    std::size_t size() const { return c_.count; }
    bool empty() const { return c_.count == 0; }

    /// Every language a comment has, the default first.
    std::vector<std::string> languages_present() const {
        return std::vector<std::string>(c_.languages, c_.languages + c_.language_count);
    }

    /// Every entry, in the order the Python client gives them.
    std::vector<Entry> entries() const {
        std::vector<Entry> out;
        out.reserve(c_.count);
        for (std::size_t i = 0; i < c_.count; i++) {
            Entry entry{c_.entries[i].name, {}};
            for (std::size_t k = 0; k < c_.entries[i].text_count; k++) {
                entry.texts.emplace_back(c_.entries[i].texts[k].language, c_.entries[i].texts[k].text);
            }
            out.push_back(std::move(entry));
        }
        return out;
    }

    /// The comment stored for exactly this name, in its first language.
    std::optional<std::string> get(const std::string& name) const {
        const char* text = s7commplus_comments_get(&c_, name.c_str());
        return text ? std::optional<std::string>(text) : std::nullopt;
    }

    /// The comment of a variable, its array or its field in every element; see
    /// s7commplus_comments_find. An empty `language` takes the default.
    std::optional<std::string> find(const std::string& name, const std::string& language = {}) const {
        const char* text = s7commplus_comments_find(&c_, name.c_str(), language.empty() ? nullptr : language.c_str());
        return text ? std::optional<std::string>(text) : std::nullopt;
    }

    /// What find() returns for each language, as (language, text) pairs.
    std::vector<std::pair<std::string, std::string>> languages(const std::string& name) const {
        std::vector<s7commplus_comment_text> texts(c_.language_count + 1);
        std::size_t count = s7commplus_comments_languages(&c_, name.c_str(), texts.data(), c_.language_count);
        std::vector<std::pair<std::string, std::string>> out;
        for (std::size_t i = 0; i < count && i < c_.language_count; i++) out.emplace_back(texts[i].language, texts[i].text);
        return out;
    }

    const s7commplus_comments& c() const { return c_; }

private:
    s7commplus_comments c_;
};

}  // namespace s7commplus
