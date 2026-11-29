// SPDX-License-Identifier: MIT OR Apache-2.0
#include "vn_host.hpp"

#include <array>
#include <new>

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace vn::host {
namespace {

void* open_library(const std::string& path) noexcept {
#if defined(_WIN32)
    return static_cast<void*>(LoadLibraryA(path.c_str()));
#else
    return dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
#endif
}

void close_library(void* lib) noexcept {
    if (lib == nullptr) {
        return;
    }
#if defined(_WIN32)
    FreeLibrary(static_cast<HMODULE>(lib));
#else
    dlclose(lib);
#endif
}

vn_adapter_query_fn find_query(void* lib) noexcept {
#if defined(_WIN32)
    return reinterpret_cast<vn_adapter_query_fn>(GetProcAddress(static_cast<HMODULE>(lib), VN_ADAPTER_QUERY_SYMBOL));
#else
    return reinterpret_cast<vn_adapter_query_fn>(dlsym(lib, VN_ADAPTER_QUERY_SYMBOL));
#endif
}

Error err(vn_status s, std::string msg) { return Error{s, std::move(msg)}; }

} // namespace

std::string Host::last_error() {
    std::array<char, 512> buf{};
    size_t len = 0;
    if (vn_core_last_error(buf.data(), buf.size(), &len) != VN_OK) {
        return {};
    }
    return std::string(buf.data());
}

Result<std::unique_ptr<Host>> Host::create(const Options& o) noexcept {
    if (VN_ADAPTER_ABI_MAJOR_OF(vn_core_abi_version()) != VN_CORE_ABI_MAJOR) {
        return std::unexpected(err(VN_E_VERSION, "vn-client-core ABI major mismatch"));
    }
    std::unique_ptr<Host> h(new (std::nothrow) Host());
    if (!h) {
        return std::unexpected(err(VN_E_LIMIT, "out of memory"));
    }
    h->library_ = open_library(o.adapter_path);
    if (h->library_ == nullptr) {
        return std::unexpected(err(VN_E_NOT_FOUND, "cannot load adapter " + o.adapter_path));
    }
    vn_adapter_query_fn query = find_query(h->library_);
    if (query == nullptr) {
        return std::unexpected(err(VN_E_NOT_FOUND, "adapter does not export vn_adapter_query"));
    }
    if (vn_status s = query(VN_ADAPTER_ABI_VERSION, &h->api_); s != VN_OK) {
        return std::unexpected(err(s, "vn_adapter_query refused the host ABI"));
    }
    vn_adapter_info info{};
    info.struct_size = sizeof info;
    if (h->api_->get_info(&info) == VN_OK && info.id.ptr != nullptr) {
        h->adapter_id_.assign(info.id.ptr, info.id.len);
    }
    vn_adapter_create_info ci{};
    ci.struct_size = sizeof ci;
    ci.host_abi_version = VN_ADAPTER_ABI_VERSION;
    ci.seed = o.seed;
    ci.config = vn_str{o.adapter_config.data(), o.adapter_config.size()};
    if (vn_status s = h->api_->create(&ci, &h->instance_); s != VN_OK) {
        return std::unexpected(err(s, "adapter create failed"));
    }
    vn_core_config cfg{};
    cfg.struct_size = sizeof cfg;
    cfg.flags = o.core_flags;
    cfg.client_build = vn_str{o.client_build.data(), o.client_build.size()};
    if (vn_status s = vn_core_create(&cfg, h->api_, h->instance_, &h->core_); s != VN_OK) {
        return std::unexpected(err(s, "vn_core_create: " + last_error()));
    }
    if (vn_status s = h->api_->set_frame_callback(h->instance_, &Host::on_frame, h.get()); s != VN_OK) {
        return std::unexpected(err(s, "set_frame_callback failed"));
    }
    return h;
}

Host::~Host() {
    if (api_ != nullptr && instance_ != nullptr) {
        api_->set_frame_callback(instance_, nullptr, nullptr);
    }
    vn_core_destroy(core_); // the core borrows the instance: destroy it first (ADR-0005 sec. 10)
    if (api_ != nullptr) {
        api_->destroy(instance_);
    }
    close_library(library_);
}

void Host::on_frame(void* user, const vn_adapter_frame* frame) noexcept {
    auto* h = static_cast<Host*>(user);
    vn_core_pump_in in{};
    in.struct_size = sizeof in;
    in.frame_flags = frame->flags;
    in.frame_index = frame->frame_index;
    in.time_us = frame->time_us;
    in.dt_us = frame->dt_us;
    h->last_out_ = vn_core_pump_out{};
    h->last_out_.struct_size = sizeof h->last_out_;
    h->last_pump_ = vn_core_pump(h->core_, &in, &h->last_out_);
    ++h->pumps_;
}

vn_status Host::step(uint32_t dt_us) noexcept { return api_->step(instance_, dt_us); }

vn_status Host::connect_token(std::span<const uint8_t> token, uint64_t session_id) noexcept {
    return vn_core_connect_token(core_, token.data(), token.size(), session_id);
}

Result<vn_core_stats> Host::stats() const noexcept {
    vn_core_stats s{};
    s.struct_size = sizeof s;
    if (vn_status st = vn_core_get_stats(core_, &s); st != VN_OK) {
        return std::unexpected(err(st, last_error()));
    }
    return s;
}

} // namespace vn::host
