/// @file
/// C++17 wrapper over the C client: RAII ownership and exceptions instead of status codes.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <utility>
#include <stdexcept>
#include <string>
#include <vector>

#include "s7commplus/block.hpp"
#include "s7commplus/client.h"
#include "s7commplus/comments.hpp"
#include "s7commplus/notification.hpp"
#include "s7commplus/program.hpp"
#include "s7commplus/pvalue.hpp"
#include "s7commplus/values.hpp"

namespace s7commplus {

/// What the PLC's device string says about it (s7commplus_device_info).
struct DeviceInfo {
    std::string order_number;
    std::string firmware;
    std::optional<std::string> name;    ///< from the device table
    std::optional<std::string> family;  ///< "s7-1200", "s7-1500", "s7-1500-sp", "plcsim" or "et200"

    static DeviceInfo from(const s7commplus_device_info& c) {
        DeviceInfo info;
        info.order_number = c.order_number;
        info.firmware = c.firmware;
        if (c.name != nullptr) info.name = c.name;
        if (c.family != nullptr) info.family = c.family;
        return info;
    }
};

/// (SystemOMS, ProjectOMS) of the session; ProjectOMS empty when the PLC did not say.
struct OmsVersion {
    std::uint32_t system_oms = 0;
    std::optional<std::uint32_t> project_oms;
};

/// The device information of a PAOM device string, or nothing when it does not parse.
inline std::optional<DeviceInfo> parse_device_string(const std::string& device_string) {
    s7commplus_device_info c;
    if (s7commplus_parse_device_string(device_string.c_str(), &c) != S7COMMPLUS_OK) return std::nullopt;
    return DeviceInfo::from(c);
}

/// What a CPU reports about itself (s7commplus_identification); empty where the PLC refused the read or left the record empty.
struct Identification {
    std::optional<std::string> order_number;
    std::optional<std::string> serial_number;
    std::optional<std::uint16_t> hardware_revision;
    std::optional<std::string> firmware;
    std::optional<std::string> plant_designation;
    std::optional<std::string> location;
    std::optional<std::string> installation_date;
    std::optional<std::string> additional_information;
    std::optional<std::string> module_name;
};

/// A failed client call: the status, the client's message and, for a PLC refusal, its
/// return value.
class Error : public std::runtime_error {
public:
    Error(s7commplus_status status, const std::string& message, std::uint64_t return_value = 0)
        : std::runtime_error(message), status_(status), return_value_(return_value) {}
    s7commplus_status status() const noexcept { return status_; }
    std::uint64_t return_value() const noexcept { return return_value_; }

private:
    s7commplus_status status_;
    std::uint64_t return_value_;
};

struct ConnectOptions {
    std::string host;
    std::uint16_t port = 102;
    int timeout_ms = 5000;
    int request_timeout_ms = 0;  ///< 0: timeout_ms
    std::string remote_tsap;     ///< empty: "SIMATIC-ROOT-HMI"
    bool use_tls = false;
    std::string tls_ca_file;
    std::string tls_cert_file;
    std::string tls_key_file;
    std::string tls_cert_fingerprint;  ///< hex SHA-256 of the PLC certificate
    bool tls_allow_untrusted = false;  ///< accept any certificate without a CA file or fingerprint; see the C options
    std::optional<std::string> password;  ///< legitimate with it after connecting (TLS or V1 SessionKey)
    std::string username;                 ///< with password: a UMAC user (new exchange only)
    /// V1 SessionKey: the public key "FF:HHHHHHHHHHHHHHHH" of a PLC that names only its key
    /// family; empty tries the family's bundled keys.
    std::string session_key_fingerprint;
    long session_key_renewal_ms = 0;  ///< 0: every 25 minutes, < 0: never
    bool auto_reconnect = false;      ///< retry reads once on a new session after a lost connection
    std::uint32_t session_role = 0;   ///< ServerSession.Role to ask for, 0 for none; see s7commplus_connect_options
};

/// One region of a multi-item read or write: for a read, size `data` to the bytes to read;
/// `error` is the PLC's error for the item, 0 when it succeeded.
struct DbItem {
    std::uint16_t db = 0;
    std::uint32_t start = 0;
    std::vector<std::uint8_t> data;
    std::uint64_t error = 0;
};

/// An object of the PLC program; `block_number` is 0 for an object that is not a block.
struct ProgramObject {
    std::uint32_t rid = 0;
    std::uint32_t class_id = 0;
    std::string name;
    std::uint32_t block_number = 0;
    bool is_datablock = false;
    std::optional<std::uint32_t> language;  ///< Block.BlockLanguage, when the reply carried it
    bool knowhow_protected = false;
    bool unlinked = false;
    std::uint32_t class_flags = 0;
    bool is_failsafe = false;  ///< a block of the safety program of a failsafe CPU
    std::string block_type;    ///< "DB", "FB", "FC", "OB", "SFB" or "SFC"; empty for an object that is no block
};

/// A readable tag, as browse() lists it.
struct Variable {
    std::string name;
    std::string access_sequence;
    std::uint32_t softdatatype = 0;
    std::uint64_t opt_address = 0;
    std::uint32_t opt_bitoffset = 0;
    std::uint64_t nonopt_address = 0;
    std::uint32_t nonopt_bitoffset = 0;
    std::uint32_t symbol_crc = 0;
    std::uint32_t string_length = 0;
    std::vector<s7commplus_dimension> dimensions;
    bool retain = false;     ///< keeps its value when the CPU restarts
    bool accessible = true;  ///< HMIs and other clients may read it
    bool writable = true;    ///< HMIs and other clients may write it
    bool visible = true;     ///< shown in lists of an HMI

    static Variable from(const s7commplus_variable& v) {
        return {v.name, v.access_sequence, v.softdatatype, v.opt_address, v.opt_bitoffset, v.nonopt_address,
                v.nonopt_bitoffset, v.symbol_crc, v.string_length,
                std::vector<s7commplus_dimension>(v.dimensions, v.dimensions + v.dimension_count),
                s7commplus_variable_retain(&v) != 0, s7commplus_variable_accessible(&v) != 0,
                s7commplus_variable_writable(&v) != 0, s7commplus_variable_visible(&v) != 0};
    }
};

struct SymbolAddress {
    std::uint32_t access_area = 0;
    std::vector<std::uint32_t> lids;
    std::uint32_t symbol_crc = 0;
};

/// One item of a data subscription: a browse access sequence's area and LIDs.
struct SubscriptionItem {
    std::uint32_t access_area = 0;
    std::vector<std::uint32_t> lids;
    std::optional<std::uint32_t> access_sub_area;  ///< default: DB value actual, or controller area
    std::uint32_t symbol_crc = 0;
    std::uint32_t reference_id = 0;  ///< 0: the item's 1-based position

    /// From an access sequence such as "8A0E0007.A.2".
    static SubscriptionItem from_access_sequence(const std::string& text, std::uint32_t reference_id = 0) {
        SubscriptionItem item;
        std::uint32_t lids[64];
        std::size_t count = 0;
        s7commplus_status status = s7commplus_parse_access_sequence(text.c_str(), &item.access_area, lids, 64, &count);
        if (status != S7COMMPLUS_OK) throw Error(status, "invalid access sequence: " + text);
        item.lids.assign(lids, lids + count);
        item.reference_id = reference_id;
        return item;
    }
};

struct SubscriptionOptions {
    std::uint32_t cycle_ms = 100;
    int credit_limit = 10;  ///< -1: unlimited
    unsigned credit_step = 5;
    std::size_t queue_size = 100;
};

class Client {
public:
    Client() : client_(s7commplus_client_new(), &s7commplus_client_free) {
        if (!client_) throw Error(S7COMMPLUS_ERR_NO_MEMORY, "out of memory");
    }

    void connect(const ConnectOptions& options) {
        s7commplus_connect_options c;
        s7commplus_connect_options_init(&c);
        c.host = options.host.c_str();
        c.port = options.port;
        c.timeout_ms = options.timeout_ms;
        c.request_timeout_ms = options.request_timeout_ms;
        c.remote_tsap = optional(options.remote_tsap);
        c.use_tls = options.use_tls ? 1 : 0;
        c.tls_ca_file = optional(options.tls_ca_file);
        c.tls_cert_file = optional(options.tls_cert_file);
        c.tls_key_file = optional(options.tls_key_file);
        c.tls_cert_fingerprint = optional(options.tls_cert_fingerprint);
        c.tls_allow_untrusted = options.tls_allow_untrusted ? 1 : 0;
        c.password = options.password ? options.password->c_str() : nullptr;
        c.username = optional(options.username);
        c.session_key_fingerprint = optional(options.session_key_fingerprint);
        c.session_key_renewal_ms = options.session_key_renewal_ms;
        c.auto_reconnect = options.auto_reconnect ? 1 : 0;
        c.session_role = options.session_role;
        check(s7commplus_client_connect(get(), &c));
    }
    /// A new session with the options of the last connect; see s7commplus_client_reconnect.
    void reconnect() { check(s7commplus_client_reconnect(get())); }
    std::uint64_t connection_generation() const noexcept {
        return s7commplus_client_connection_generation(client_.get());
    }
    bool auto_reconnect() const noexcept { return s7commplus_client_auto_reconnect(client_.get()) != 0; }
    void set_auto_reconnect(bool enabled) noexcept { s7commplus_client_set_auto_reconnect(get(), enabled ? 1 : 0); }
    /// Password legitimation (TLS or a V1 SessionKey session); throws Error with S7COMMPLUS_ERR_AUTH when the PLC
    /// refuses the password.
    void authenticate(const std::string& password, const std::string& username = {}) {
        check(s7commplus_client_authenticate(get(), password.c_str(), username.c_str()));
    }
    /// The effective protection level (S7COMMPLUS_ACCESS_*), or -1 when unknown.
    long protection_level() const noexcept { return s7commplus_client_protection_level(client_.get()); }
    void disconnect() noexcept { s7commplus_client_disconnect(get()); }

    bool connected() const noexcept { return s7commplus_client_connected(client_.get()) != 0; }
    int protocol_version() const noexcept { return s7commplus_client_protocol_version(client_.get()); }
    std::uint32_t session_id() const noexcept { return s7commplus_client_session_id(client_.get()); }
    bool tls_active() const noexcept { return s7commplus_client_tls_active(client_.get()) != 0; }
    std::string device_string() const { return s7commplus_client_device_string(client_.get()); }
    /// Order number, firmware and module name from the device string; nothing when there is none.
    std::optional<DeviceInfo> device_info() const {
        s7commplus_device_info c;
        if (s7commplus_client_device_info(client_.get(), &c) != S7COMMPLUS_OK) return std::nullopt;
        return DeviceInfo::from(c);
    }
    std::optional<OmsVersion> session_oms_version() const {
        OmsVersion v;
        std::uint32_t project = 0;
        int has_project = 0;
        if (!s7commplus_client_session_oms_version(client_.get(), &v.system_oms, &project, &has_project)) return std::nullopt;
        if (has_project) v.project_oms = project;
        return v;
    }
    std::optional<std::uint32_t> server_session_role() const {
        std::uint32_t role = 0;
        if (!s7commplus_client_server_session_role(client_.get(), &role)) return std::nullopt;
        return role;
    }
    std::optional<std::uint32_t> server_session_roles() const {
        std::uint32_t roles = 0;
        if (!s7commplus_client_server_session_roles(client_.get(), &roles)) return std::nullopt;
        return roles;
    }
    bool secured_session() const noexcept { return s7commplus_client_secured_session(client_.get()) != 0; }
    /// The public key of the V1 SessionKey in use, empty without one.
    std::string session_key_fingerprint() const {
        const char* fingerprint = s7commplus_client_session_key_fingerprint(client_.get());
        return fingerprint != nullptr ? fingerprint : "";
    }
    void renew_session_key() { check(s7commplus_client_renew_session_key(get())); }
    void set_batch_limits(std::size_t max_items, std::size_t max_request_bytes) noexcept {
        s7commplus_client_set_batch_limits(get(), max_items, max_request_bytes);
    }
    void set_max_parallel(std::size_t requests) noexcept { s7commplus_client_set_max_parallel(get(), requests); }

    std::array<std::uint8_t, 32> peer_certificate_fingerprint() {
        std::array<std::uint8_t, 32> out{};
        check(s7commplus_client_peer_certificate_fingerprint(get(), out.data()));
        return out;
    }
    std::array<std::uint8_t, 32> oms_secret() {
        std::array<std::uint8_t, 32> out{};
        check(s7commplus_client_oms_secret(get(), out.data()));
        return out;
    }

    std::vector<std::uint8_t> db_read(std::uint16_t db, std::uint32_t start, std::size_t size) {
        std::vector<std::uint8_t> out(size);
        check(s7commplus_db_read(get(), db, start, out.data(), size));
        return out;
    }
    void db_write(std::uint16_t db, std::uint32_t start, const std::vector<std::uint8_t>& data) {
        check(s7commplus_db_write(get(), db, start, data.data(), data.size()));
    }

    /// Read or write every item; returns false when the PLC refused any (see each `error`).
    bool db_read_multi(std::vector<DbItem>& items) { return multi(items, false); }
    bool db_write_multi(std::vector<DbItem>& items) { return multi(items, true); }

    std::vector<std::uint8_t> area_read(std::uint32_t area, std::uint32_t start, std::size_t size) {
        std::vector<std::uint8_t> out(size);
        check(s7commplus_area_read(get(), area, start, out.data(), size));
        return out;
    }
    void area_write(std::uint32_t area, std::uint32_t start, const std::vector<std::uint8_t>& data) {
        check(s7commplus_area_write(get(), area, start, data.data(), data.size()));
    }

    std::vector<std::uint8_t> read_symbolic(const SymbolAddress& address) {
        s7commplus_symbol_address c = native(address);
        std::uint8_t* value = nullptr;
        std::size_t size = 0;
        check(s7commplus_read_symbolic(get(), &c, &value, &size));
        std::vector<std::uint8_t> out(value, value + size);
        s7commplus_free(value);
        return out;
    }
    /// Write an encoded PValue, e.g. from encode_number().
    void write_symbolic(const SymbolAddress& address, const std::vector<std::uint8_t>& pvalue) {
        s7commplus_symbol_address c = native(address);
        check(s7commplus_write_symbolic(get(), &c, pvalue.data(), pvalue.size()));
    }

    std::vector<std::uint8_t> explore(std::uint32_t explore_id = 0, const std::vector<std::uint32_t>& attributes = {}) {
        std::uint8_t* reply = nullptr;
        std::size_t size = 0;
        check(s7commplus_explore(get(), explore_id, attributes.empty() ? nullptr : attributes.data(), attributes.size(),
                                 &reply, &size));
        std::vector<std::uint8_t> out(reply, reply + size);
        s7commplus_free(reply);
        return out;
    }

    /// The XML of the first zlib stream in an EXPLORE reply, if any (experimental).
    std::optional<std::string> explore_xml(std::uint32_t explore_id = 0, const std::vector<std::uint32_t>& attributes = {}) {
        char* xml = nullptr;
        check(s7commplus_explore_xml(get(), explore_id, attributes.empty() ? nullptr : attributes.data(),
                                     attributes.size(), &xml));
        if (xml == nullptr) return std::nullopt;
        std::string out(xml);
        s7commplus_free(xml);
        return out;
    }

    /// A block's properties by number (experimental): see s7commplus_block_properties_by_number.
    BlockProperties block_properties(std::uint32_t number, s7commplus_block_type type = S7COMMPLUS_BLOCK_DB) {
        s7commplus_block_properties c;
        check(s7commplus_block_properties_by_number(get(), type, number, &c));
        return BlockProperties::take(c);
    }
    /// A block's properties by name (experimental).
    BlockProperties block_properties(const std::string& name, s7commplus_block_type type = S7COMMPLUS_BLOCK_DB) {
        s7commplus_block_properties c;
        check(s7commplus_block_properties_by_name(get(), type, name.c_str(), &c));
        return BlockProperties::take(c);
    }

    /// The comments typed in TIA Portal (experimental; needs the zlib dictionaries loaded):
    /// see s7commplus_get_comments.
    Comments get_comments(std::size_t max_comments = S7COMMPLUS_COMMENTS_MAX_COMMENTS,
                          std::size_t max_depth = S7COMMPLUS_COMMENTS_MAX_DEPTH) {
        s7commplus_comments c;
        check(s7commplus_get_comments(get(), max_comments, max_depth, &c));
        return Comments(c);
    }

    std::vector<ProgramObject> program_objects() { return objects(false); }
    std::vector<ProgramObject> list_datablocks() { return objects(true); }

    std::vector<Variable> browse() {
        s7commplus_variable* variables = nullptr;
        std::size_t count = 0;
        check(s7commplus_browse(get(), &variables, &count));
        std::vector<Variable> out;
        out.reserve(count);
        for (std::size_t i = 0; i < count; i++) out.push_back(Variable::from(variables[i]));
        s7commplus_variables_free(variables, count);
        return out;
    }

    /// Browse again and replace the tag catalog that the named reads and writes use.
    void refresh_tag_catalog() { check(s7commplus_refresh_tag_catalog(get())); }
    /// Forget the tag catalog; the next name lookup browses again.
    void invalidate_tag_catalog() noexcept { s7commplus_invalidate_tag_catalog(get()); }
    /// Browse again when the PLC program changed; whether it did (see the C function).
    bool refresh_caches_if_program_changed() {
        int changed = 0;
        check(s7commplus_refresh_caches_if_program_changed(get(), &changed));
        return changed != 0;
    }
    /// The catalog's tag named `name`.
    Variable resolve_tag(const std::string& name) {
        const s7commplus_variable* v = nullptr;
        check(s7commplus_resolve_tag(get(), name.c_str(), &v));
        return Variable::from(*v);
    }
    /// The names of the leaves of a struct or array, in catalog order.
    std::vector<std::string> tag_members(const std::string& name) {
        const s7commplus_variable* tags = nullptr;
        std::size_t count = 0;
        check(s7commplus_tag_catalog(get(), &tags, &count));
        std::vector<std::string> out;
        for (std::size_t i = 0; i < count; i++) {
            if (s7commplus_tag_is_member(name.c_str(), tags[i].name)) out.emplace_back(tags[i].name);
        }
        return out;
    }
    /// One tag's raw bytes by name; throws Error (status S7COMMPLUS_ERR_PLC) when refused.
    std::vector<std::uint8_t> read_tag(const std::string& name) {
        std::uint8_t* data = nullptr;
        std::size_t size = 0;
        check(s7commplus_read_tag(get(), name.c_str(), &data, &size));
        std::vector<std::uint8_t> out(data, data + size);
        s7commplus_free(data);
        return out;
    }
    /// Raw bytes by name; an empty optional for a tag the PLC refused.
    std::vector<std::optional<std::vector<std::uint8_t>>> read_tags(const std::vector<std::string>& names) {
        std::vector<const char*> c_names;
        for (const auto& name : names) c_names.push_back(name.c_str());
        std::vector<s7commplus_tag_result> results(names.size());
        s7commplus_status status = s7commplus_read_tags(get(), c_names.data(), c_names.size(), results.data());
        if (status != S7COMMPLUS_OK && status != S7COMMPLUS_ERR_PLC) check(status);
        std::vector<std::optional<std::vector<std::uint8_t>>> out;
        for (const auto& result : results) {
            if (result.error == 0 && result.data != nullptr) out.emplace_back(std::vector<std::uint8_t>(result.data, result.data + result.size));
            else out.emplace_back(std::nullopt);
        }
        s7commplus_tag_results_clear(results.data(), results.size());
        return out;
    }
    /// Write one tag's raw bytes by name.
    void write_tag(const std::string& name, const std::vector<std::uint8_t>& data) {
        check(s7commplus_write_tag(get(), name.c_str(), data.data(), data.size()));
    }
    /// One tag as a typed value.
    Value read_value(const std::string& name) {
        s7commplus_value value{};
        check(s7commplus_read_value(get(), name.c_str(), &value));
        return Value::adopt(value);
    }
    /// Write a typed value to one tag.
    void write_value(const std::string& name, const Value& value) {
        check(s7commplus_write_value(get(), name.c_str(), &value.c()));
    }

    /// Data subscriptions (experimental, as in the reference).
    std::uint32_t create_subscription(const std::vector<SubscriptionItem>& items, const SubscriptionOptions& options = {}) {
        std::vector<s7commplus_subscription_item> c(items.size());
        for (std::size_t i = 0; i < items.size(); i++) {
            c[i].access_area = items[i].access_area;
            c[i].lids = items[i].lids.data();
            c[i].lid_count = items[i].lids.size();
            c[i].has_access_sub_area = items[i].access_sub_area.has_value() ? 1 : 0;
            c[i].access_sub_area = items[i].access_sub_area.value_or(0);
            c[i].symbol_crc = items[i].symbol_crc;
            c[i].reference_id = items[i].reference_id;
        }
        s7commplus_subscription_options o{options.cycle_ms, options.credit_limit, options.credit_step, options.queue_size};
        std::uint32_t id = 0;
        check(s7commplus_client_create_subscription(get(), c.data(), c.size(), &o, &id));
        return id;
    }
    void delete_subscription(std::uint32_t subscription_id) {
        check(s7commplus_client_delete_subscription(get(), subscription_id));
    }
    /// The next notification of `subscription_id` (0: any); throws Error with
    /// S7COMMPLUS_ERR_TIMEOUT when none came in time (negative: the connect timeout).
    Notification receive_notification(std::uint32_t subscription_id = 0, int timeout_ms = -1) {
        s7commplus_notification* n = nullptr;
        s7commplus_status status = s7commplus_client_receive_notification(get(), subscription_id, timeout_ms, &n);
        rethrow_callback_error(n);
        check(status);
        Notification out = Notification::from(*n);
        s7commplus_notification_free(n);
        return out;
    }
    /// Call `callback` with every notification of `subscription_id` as the client dispatches
    /// it (inside receive_notification); it stays with the subscription across resubscribe().
    /// Returns a token for remove_subscription_callback(). An exception a callback throws
    /// comes out of receive_notification(). Do not call the client from a callback.
    std::uint64_t add_subscription_callback(std::uint32_t subscription_id,
                                            std::function<void(const Notification&)> callback) {
        auto owned = std::make_unique<Callback>(Callback{callback_error_.get(), std::move(callback)});
        check(s7commplus_client_add_subscription_callback(get(), subscription_id, &Client::dispatch, owned.get()));
        std::uint64_t token = ++last_callback_token_;
        callbacks_.emplace(token, std::move(owned));
        return token;
    }
    void remove_subscription_callback(std::uint32_t subscription_id, std::uint64_t token) {
        auto found = callbacks_.find(token);
        if (found == callbacks_.end()) return;
        check(s7commplus_client_remove_subscription_callback(get(), subscription_id, &Client::dispatch, found->second.get()));
        callbacks_.erase(found);
    }
    s7commplus_subscription_diagnostics subscription_diagnostics(std::uint32_t subscription_id) {
        s7commplus_subscription_diagnostics d{};
        check(s7commplus_client_subscription_diagnostics(get(), subscription_id, &d));
        return d;
    }
    /// The ids of the data subscriptions lost with an earlier session and not yet restored.
    std::vector<std::uint32_t> lost_subscriptions() const {
        std::vector<std::uint32_t> ids(s7commplus_client_lost_subscriptions(client_.get(), nullptr, 0));
        s7commplus_client_lost_subscriptions(client_.get(), ids.data(), ids.size());
        return ids;
    }
    void forget_lost_subscriptions() noexcept { s7commplus_client_forget_lost_subscriptions(get()); }
    /// Create the lost subscriptions again: one entry per subscription, with its new id or the
    /// status of its failure (a failed one stays lost). Throws only when nothing could be tried.
    std::vector<s7commplus_restored_subscription> resubscribe() {
        s7commplus_restored_subscription* results = nullptr;
        std::size_t count = 0;
        s7commplus_status status = s7commplus_client_resubscribe(get(), &results, &count);
        if (results == nullptr) {
            if (status != S7COMMPLUS_OK) check(status);
            return {};
        }
        std::vector<s7commplus_restored_subscription> out(results, results + count);
        std::free(results);
        return out;
    }

    /// Alarms. Empty language or domain lists mean every language or domain.
    std::uint32_t create_alarm_subscription(const std::vector<std::uint32_t>& language_ids = {},
                                            const std::vector<std::uint16_t>& domains = {}, int credit_limit = 10) {
        std::uint32_t id = 0;
        check(s7commplus_client_create_alarm_subscription(
            get(), language_ids.empty() ? nullptr : language_ids.data(), language_ids.size(),
            domains.empty() ? nullptr : domains.data(), domains.size(), credit_limit, &id));
        return id;
    }
    void delete_alarm_subscription(std::uint32_t subscription_id) {
        check(s7commplus_client_delete_alarm_subscription(get(), subscription_id));
    }
    /// With `lists` (from read_text_lists()) the texts of text lists are filled in too.
    AlarmNotification receive_alarm_notification(const std::vector<std::uint32_t>& language_ids = {}, int timeout_ms = -1,
                                                 const TextLists* lists = nullptr) {
        s7commplus_alarm_notification* n = nullptr;
        check(s7commplus_client_receive_alarm_notification_with(
            get(), language_ids.empty() ? nullptr : language_ids.data(), language_ids.size(),
            lists != nullptr ? &lists->c() : nullptr, timeout_ms, &n));
        AlarmNotification out = AlarmNotification::from(*n);
        s7commplus_alarm_notification_free(n);
        return out;
    }
    /// With `lists` (from read_text_lists()) the texts of text lists are filled in too.
    std::vector<Alarm> read_alarms(const std::vector<std::uint32_t>& language_ids = {}, const TextLists* lists = nullptr) {
        s7commplus_alarms* alarms = nullptr;
        check(s7commplus_client_read_alarms_with(get(), language_ids.empty() ? nullptr : language_ids.data(),
                                                 language_ids.size(), lists != nullptr ? &lists->c() : nullptr, &alarms));
        std::vector<Alarm> out;
        for (std::size_t i = 0; i < alarms->count; i++) out.push_back(Alarm::from(alarms->alarms[i]));
        s7commplus_alarms_free(alarms);
        return out;
    }

    /// What the PLC holds about its program and its own use (experimental, as in the
    /// reference); see s7commplus/program.h for each.

    /// The Windows LCIDs of the project languages.
    std::vector<std::uint32_t> read_languages() {
        std::uint32_t* languages = nullptr;
        std::size_t count = 0;
        check(s7commplus_read_languages(get(), &languages, &count));
        std::vector<std::uint32_t> out;
        for (std::size_t i = 0; i < count; i++) out.push_back(languages[i]);
        s7commplus_free(languages);
        return out;
    }
    /// The text lists in the given languages (empty: every project language).
    TextLists read_text_lists(const std::vector<std::uint32_t>& language_ids = {}) {
        s7commplus_text_lists lists;
        check(s7commplus_read_text_lists(get(), language_ids.empty() ? nullptr : language_ids.data(), language_ids.size(),
                                         &lists));
        return TextLists(lists);
    }
    /// The texts of every alarm the PLC can raise (empty: in every project language).
    std::vector<ConfiguredAlarm> read_alarm_texts(const std::vector<std::uint32_t>& language_ids = {}) {
        s7commplus_configured_alarm* alarms = nullptr;
        std::size_t count = 0;
        check(s7commplus_read_alarm_texts(get(), language_ids.empty() ? nullptr : language_ids.data(), language_ids.size(),
                                          &alarms, &count));
        std::vector<ConfiguredAlarm> out;
        for (std::size_t i = 0; i < count; i++) out.push_back({alarms[i].cpu_alarm_id, AlarmText::from(alarms[i].texts)});
        s7commplus_configured_alarms_free(alarms, count);
        return out;
    }
    std::vector<AlarmClass> read_alarm_classes() {
        s7commplus_alarm_class* classes = nullptr;
        std::size_t count = 0;
        check(s7commplus_read_alarm_classes(get(), &classes, &count));
        std::vector<AlarmClass> out;
        for (std::size_t i = 0; i < count; i++) out.push_back(AlarmClass::from(classes[i]));
        s7commplus_alarm_classes_free(classes, count);
        return out;
    }
    /// The blocks, data types and tag tables with their TIA Portal folders.
    ProgramStructure read_program_structure() {
        s7commplus_program_structure c;
        check(s7commplus_read_program_structure(get(), &c));
        ProgramStructure out = ProgramStructure::from(c);
        s7commplus_program_structure_clear(&c);
        return out;
    }
    /// The CPU's name in the TIA project; empty when the PLC does not send one.
    std::optional<std::string> read_station_name() {
        char* name = nullptr;
        check(s7commplus_read_station_name(get(), &name));
        if (name == nullptr) return std::nullopt;
        std::string out = name;
        s7commplus_free(name);
        return out;
    }
    /// The IP address, subnet mask, router and PROFINET device name of the interface X1.
    NetworkParameters read_network_parameters() {
        s7commplus_network_parameters c;
        check(s7commplus_read_network_parameters(get(), &c));
        NetworkParameters out{c.address, c.subnet_mask, c.router, std::nullopt};
        if (c.device_name != nullptr) out.device_name = c.device_name;
        s7commplus_network_parameters_clear(&c);
        return out;
    }
    CycleTime read_cycle_time() {
        s7commplus_cycle_time c;
        check(s7commplus_read_cycle_time(get(), &c));
        return {detail::number(c.current_ns), detail::number(c.shortest_ns), detail::number(c.longest_ns),
                detail::number(c.minimum_ns), detail::number(c.monitoring_ns)};
    }
    MemoryUsage read_memory_usage() {
        s7commplus_memory_usage c;
        check(s7commplus_read_memory_usage(get(), &c));
        auto area = [](const s7commplus_memory_area& a) {
            return a.known ? std::optional<MemoryArea>({a.total, a.used}) : std::nullopt;
        };
        return {area(c.load), area(c.work), area(c.code), area(c.data), area(c.retain)};
    }
    CommunicationLimits read_communication_limits() {
        s7commplus_communication_limits c;
        check(s7commplus_read_communication_limits(get(), &c));
        return {detail::number(c.tags_per_read),       detail::number(c.tags_per_write),
                detail::number(c.subscriptions),       detail::number(c.subscriptions_free),
                detail::number(c.subscribed_tags),     detail::number(c.subscribed_tags_free),
                detail::number(c.subscription_memory), detail::number(c.subscription_memory_free)};
    }

    /// Read every value of a data block at once.
    Snapshot take_snapshot(std::uint16_t db) {
        s7commplus_snapshot c;
        check(s7commplus_take_snapshot(get(), db, &c));
        Snapshot out{c.number, c.type_info_rid, c.layout_stamp, detail::bytes(c.classic), detail::bytes(c.retain),
                     detail::bytes(c.volatile_)};
        s7commplus_snapshot_clear(&c);
        return out;
    }
    /// Write a snapshot back over every value of its data block (needs session_role 1).
    void load_snapshot(const Snapshot& snapshot) {
        s7commplus_snapshot c;
        c.number = snapshot.number;
        c.type_info_rid = snapshot.type_info_rid;
        c.layout_stamp = snapshot.layout_stamp;
        c.classic = detail::view(snapshot.classic);
        c.retain = detail::view(snapshot.retain);
        c.volatile_ = detail::view(snapshot.volatile_values);
        check(s7commplus_load_snapshot(get(), &c));
    }
    /// Write the start values over every value of a data block (needs session_role 1).
    void reset_to_start_values(std::uint16_t db) { check(s7commplus_reset_to_start_values(get(), db)); }

    /// The trace jobs in the PLC, with their recordings when asked for.
    std::vector<Trace> read_traces(bool with_results = false) {
        s7commplus_trace* traces = nullptr;
        std::size_t count = 0;
        check(s7commplus_read_traces(get(), with_results ? 1 : 0, &traces, &count));
        std::vector<Trace> out;
        for (std::size_t i = 0; i < count; i++) out.push_back(Trace::from(traces[i]));
        s7commplus_traces_free(traces, count);
        return out;
    }
    /// The trace measurements on the PLC's memory card.
    std::vector<StoredTrace> read_stored_traces(bool with_results = false) {
        s7commplus_stored_trace* traces = nullptr;
        std::size_t count = 0;
        check(s7commplus_read_stored_traces(get(), with_results ? 1 : 0, &traces, &count));
        std::vector<StoredTrace> out;
        for (std::size_t i = 0; i < count; i++) out.push_back(StoredTrace::from(traces[i]));
        s7commplus_stored_traces_free(traces, count);
        return out;
    }
    /// Install a trace job in the PLC and return its id. It changes the PLC, and was never run on one.
    std::uint32_t create_trace(const TraceJob& job) {
        s7commplus_trace_job c{};
        c.name = job.name.c_str();
        c.request = detail::view(job.request);
        c.trigger = detail::view(job.trigger);
        c.interpretation = detail::view(job.interpretation);
        c.buffer_size = job.buffer_size;
        c.has_client_data = job.client_data.has_value() ? 1 : 0;
        if (job.client_data) c.client_data = detail::view(*job.client_data);
        c.temporary = job.permanent ? 0 : 1;
        c.disabled = job.enabled ? 0 : 1;
        std::uint32_t id = 0;
        check(s7commplus_create_trace(get(), &c, &id));
        return id;
    }
    void set_trace_enabled(std::uint32_t object_id, bool enabled) {
        check(s7commplus_set_trace_enabled(get(), object_id, enabled ? 1 : 0));
    }
    void delete_trace(std::uint32_t object_id) { check(s7commplus_delete_trace(get(), object_id)); }
    void delete_stored_trace(std::uint32_t object_id) { check(s7commplus_delete_stored_trace(get(), object_id)); }

    /// Have the PLC report the values inside a running block. It changes the PLC, and was never run on one.
    std::uint32_t create_block_watch(const std::string& name, const std::vector<std::uint8_t>& request,
                                     const std::vector<std::uint8_t>& trigger) {
        s7commplus_bytes request_view = detail::view(request), trigger_view = detail::view(trigger);
        std::uint32_t id = 0;
        check(s7commplus_create_block_watch(get(), name.c_str(), &request_view, &trigger_view, &id));
        return id;
    }
    /// The next report of a block watch (timeout_ms < 0: the connect timeout).
    BlockWatchResult receive_block_watch_result(std::uint32_t watch_id, int timeout_ms = -1) {
        s7commplus_block_watch_result c;
        check(s7commplus_receive_block_watch_result(get(), watch_id, timeout_ms, &c));
        BlockWatchResult out{c.watch_id, c.sequence_number, detail::flag(c.enabled), detail::bytes(c.data)};
        s7commplus_block_watch_result_clear(&c);
        return out;
    }
    void delete_block_watch(std::uint32_t watch_id) { check(s7commplus_delete_block_watch(get(), watch_id)); }

    /// The CPU's operating state (experimental, as in the reference).
    s7commplus_cpu_state cpu_state() {
        s7commplus_cpu_state state = S7COMMPLUS_CPU_UNKNOWN;
        check(s7commplus_get_cpu_state(get(), &state));
        return state;
    }
    /// Put the CPU in STOP or RUN and wait until it reports it (timeout_ms < 0: do not wait).
    /// This stops or starts the PLC program: use it only where that is safe.
    void set_operating_state(std::int32_t state, int timeout_ms = 20000) {
        check(s7commplus_set_operating_state(get(), state, timeout_ms));
    }
    /// Send an operating-state request and return the PLC's return value, unjudged.
    std::uint64_t request_operating_state(std::int32_t state) {
        std::uint64_t return_value = 0;
        check(s7commplus_request_operating_state(get(), state, &return_value));
        return return_value;
    }
    /// The PLC clock in nanoseconds since 1970-01-01 UTC.
    std::uint64_t plc_time_ns() {
        std::uint64_t nanoseconds = 0;
        check(s7commplus_get_plc_time(get(), &nanoseconds));
        return nanoseconds;
    }
    /// Set the PLC clock, in nanoseconds since 1970-01-01 UTC.
    void set_plc_time_ns(std::uint64_t nanoseconds) { check(s7commplus_set_plc_time(get(), nanoseconds)); }
    /// The CPU's I&M records and module name; a field is empty when the PLC refused its read or left the record empty.
    Identification read_identification() {
        s7commplus_identification id;
        check(s7commplus_read_identification(get(), &id));
        Identification out;
        if (id.has_im0) {
            out.order_number = id.order_number;
            out.serial_number = id.serial_number;
            out.hardware_revision = id.hardware_revision;
            out.firmware = id.firmware;
        }
        if (id.has_im1) {
            out.plant_designation = id.plant_designation;
            out.location = id.location;
        }
        if (id.has_im2) out.installation_date = id.installation_date;
        if (id.has_im3) out.additional_information = id.additional_information;
        if (id.module_name != nullptr) out.module_name = id.module_name;
        s7commplus_identification_clear(&id);
        return out;
    }

    s7commplus_client* get() noexcept { return client_.get(); }

private:
    struct Callback {
        std::exception_ptr* error;  // the Client's, heap-held so that it survives a move
        std::function<void(const Notification&)> function;
    };

    static void dispatch(void* user_data, const s7commplus_notification* notification) {
        auto* callback = static_cast<Callback*>(user_data);
        if (*callback->error) return;  // the first error stops the others
        try {
            callback->function(Notification::from(*notification));
        } catch (...) {
            *callback->error = std::current_exception();
        }
    }

    void rethrow_callback_error(s7commplus_notification* notification) {
        if (!*callback_error_) return;
        std::exception_ptr error = *callback_error_;
        *callback_error_ = nullptr;
        s7commplus_notification_free(notification);
        std::rethrow_exception(error);
    }

    std::vector<ProgramObject> objects(bool datablocks) {
        s7commplus_program_object* objects = nullptr;
        std::size_t count = 0;
        check(datablocks ? s7commplus_list_datablocks(get(), &objects, &count)
                         : s7commplus_program_objects(get(), &objects, &count));
        std::vector<ProgramObject> out;
        out.reserve(count);
        for (std::size_t i = 0; i < count; i++) {
            const s7commplus_program_object& o = objects[i];
            ProgramObject object;
            object.rid = o.rid;
            object.class_id = o.class_id;
            object.name = o.name;
            object.block_number = s7commplus_program_object_number(&o);
            object.is_datablock = s7commplus_program_object_is_datablock(&o) != 0;
            if (o.has_language) object.language = o.language;
            object.knowhow_protected = o.knowhow_protected != 0;
            object.unlinked = o.unlinked != 0;
            object.class_flags = o.class_flags;
            object.is_failsafe = s7commplus_program_object_is_failsafe(&o) != 0;
            if (const char* type = s7commplus_program_object_block_type(&o)) object.block_type = type;
            out.push_back(std::move(object));
        }
        s7commplus_program_objects_free(objects, count);
        return out;
    }

    static const char* optional(const std::string& text) { return text.empty() ? nullptr : text.c_str(); }

    static s7commplus_symbol_address native(const SymbolAddress& address) {
        s7commplus_symbol_address c;
        c.access_area = address.access_area;
        c.lids = address.lids.data();
        c.lid_count = address.lids.size();
        c.symbol_crc = address.symbol_crc;
        return c;
    }

    void check(s7commplus_status status) {
        if (status != S7COMMPLUS_OK) {
            throw Error(status, s7commplus_client_last_error(get()), s7commplus_client_last_return_value(get()));
        }
    }

    bool multi(std::vector<DbItem>& items, bool writing) {
        std::vector<s7commplus_db_item> c(items.size());
        for (std::size_t i = 0; i < items.size(); i++) {
            c[i].db = items[i].db;
            c[i].start = items[i].start;
            c[i].data = items[i].data.data();
            c[i].size = items[i].data.size();
            c[i].length = 0;
            c[i].error = 0;
        }
        s7commplus_status status = writing ? s7commplus_db_write_multi(get(), c.data(), c.size())
                                           : s7commplus_db_read_multi(get(), c.data(), c.size());
        if (status != S7COMMPLUS_OK && status != S7COMMPLUS_ERR_PLC) check(status);
        for (std::size_t i = 0; i < items.size(); i++) {
            items[i].error = c[i].error;
            if (!writing) items[i].data.resize(c[i].error == 0 ? (c[i].length < c[i].size ? c[i].length : c[i].size) : 0);
        }
        return status == S7COMMPLUS_OK;
    }

    std::unique_ptr<s7commplus_client, void (*)(s7commplus_client*)> client_;
    // Heap-held, so their addresses (the C callbacks' user data) survive a move of the Client.
    std::map<std::uint64_t, std::unique_ptr<Callback>> callbacks_;
    std::uint64_t last_callback_token_ = 0;
    std::unique_ptr<std::exception_ptr> callback_error_ = std::make_unique<std::exception_ptr>();
};

}  // namespace s7commplus
