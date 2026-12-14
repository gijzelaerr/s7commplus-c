// C++17 wrapper over the C client: RAII ownership and exceptions instead of status codes.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "s7commplus/client.h"
#include "s7commplus/pvalue.hpp"

namespace s7commplus {

// A failed client call: the status, the client's message and, for a PLC refusal, its
// return value.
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
    int request_timeout_ms = 0;  // 0: timeout_ms
    std::string remote_tsap;     // empty: "SIMATIC-ROOT-HMI"
    bool use_tls = false;
    std::string tls_ca_file;
    std::string tls_cert_file;
    std::string tls_key_file;
    std::string tls_cert_fingerprint;  // hex SHA-256 of the PLC certificate
    std::optional<std::string> password;  // over TLS: legitimate with it after connecting
    std::string username;                 // with password: a UMAC user (new exchange only)
};

// One region of a multi-item read or write: for a read, size `data` to the bytes to read;
// `error` is the PLC's error for the item, 0 when it succeeded.
struct DbItem {
    std::uint16_t db = 0;
    std::uint32_t start = 0;
    std::vector<std::uint8_t> data;
    std::uint64_t error = 0;
};

// An object of the PLC program; `block_number` is 0 for an object that is not a block.
struct ProgramObject {
    std::uint32_t rid = 0;
    std::uint32_t class_id = 0;
    std::string name;
    std::uint32_t block_number = 0;
    bool is_datablock = false;
};

// A readable tag, as browse() lists it.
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
};

struct SymbolAddress {
    std::uint32_t access_area = 0;
    std::vector<std::uint32_t> lids;
    std::uint32_t symbol_crc = 0;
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
        c.password = options.password ? options.password->c_str() : nullptr;
        c.username = optional(options.username);
        check(s7commplus_client_connect(get(), &c));
    }
    // Password legitimation (TLS only); throws Error with S7COMMPLUS_ERR_AUTH when the PLC
    // refuses the password.
    void authenticate(const std::string& password, const std::string& username = {}) {
        check(s7commplus_client_authenticate(get(), password.c_str(), username.c_str()));
    }
    // The effective protection level (S7COMMPLUS_ACCESS_*), or -1 when unknown.
    long protection_level() const noexcept { return s7commplus_client_protection_level(client_.get()); }
    void disconnect() noexcept { s7commplus_client_disconnect(get()); }

    bool connected() const noexcept { return s7commplus_client_connected(client_.get()) != 0; }
    int protocol_version() const noexcept { return s7commplus_client_protocol_version(client_.get()); }
    std::uint32_t session_id() const noexcept { return s7commplus_client_session_id(client_.get()); }
    bool tls_active() const noexcept { return s7commplus_client_tls_active(client_.get()) != 0; }
    std::string device_string() const { return s7commplus_client_device_string(client_.get()); }
    void set_batch_limits(std::size_t max_items, std::size_t max_request_bytes) noexcept {
        s7commplus_client_set_batch_limits(get(), max_items, max_request_bytes);
    }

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

    // Read or write every item; returns false when the PLC refused any (see each `error`).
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
    // Write an encoded PValue, e.g. from encode_number().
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

    std::vector<ProgramObject> program_objects() { return objects(false); }
    std::vector<ProgramObject> list_datablocks() { return objects(true); }

    std::vector<Variable> browse() {
        s7commplus_variable* variables = nullptr;
        std::size_t count = 0;
        check(s7commplus_browse(get(), &variables, &count));
        std::vector<Variable> out;
        out.reserve(count);
        for (std::size_t i = 0; i < count; i++) {
            const s7commplus_variable& v = variables[i];
            out.push_back({v.name, v.access_sequence, v.softdatatype, v.opt_address, v.opt_bitoffset, v.nonopt_address,
                           v.nonopt_bitoffset, v.symbol_crc, v.string_length,
                           std::vector<s7commplus_dimension>(v.dimensions, v.dimensions + v.dimension_count)});
        }
        s7commplus_variables_free(variables, count);
        return out;
    }

    s7commplus_client* get() noexcept { return client_.get(); }

private:
    std::vector<ProgramObject> objects(bool datablocks) {
        s7commplus_program_object* objects = nullptr;
        std::size_t count = 0;
        check(datablocks ? s7commplus_list_datablocks(get(), &objects, &count)
                         : s7commplus_program_objects(get(), &objects, &count));
        std::vector<ProgramObject> out;
        out.reserve(count);
        for (std::size_t i = 0; i < count; i++) {
            const s7commplus_program_object& o = objects[i];
            out.push_back({o.rid, o.class_id, o.name, s7commplus_program_object_number(&o),
                           s7commplus_program_object_is_datablock(&o) != 0});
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
};

}  // namespace s7commplus
