// Read metadata and descriptors only. No tensor context or inference.
#include "bytes.hpp"
#include <gguf.h>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>

using Json = nlohmann::json;

static Json inspect(const char* path) {
    std::unique_ptr<gguf_context, decltype(&gguf_free)> ptr(
        gguf_init_from_file(path, {true, nullptr}), gguf_free);
    auto* ctx = ptr.get();
    if (!ctx) throw std::runtime_error("ggml rejected fixture");
    const auto tensors = gguf_get_n_tensors(ctx);
    const auto keys = gguf_get_n_kv(ctx);
    const auto file_type = gguf_find_key(ctx, "general.file_type");
    const auto align = gguf_get_alignment(ctx);
    const auto data = gguf_get_data_offset(ctx);
    size_t end = data;
    std::map<int, std::pair<size_t, size_t>> types;
    Json templates = Json::array();
    for (int64_t i = 0; i < tensors; ++i) {
        size_t size = gguf_get_tensor_size(ctx, i);
        auto& type = types[gguf_get_tensor_type(ctx, i)];
        ++type.first;
        type.second += size;
        auto at = data + gguf_get_tensor_offset(ctx, i);
        if (at != end) throw std::runtime_error("unexpected layout in reference data");
        end = at + ((size + align - 1) / align) * align;
    }
    for (int64_t i = 0; i < keys; ++i) {
        std::string key = gguf_get_key(ctx, i);
        if (key == "tokenizer.chat_template" || key.rfind("tokenizer.chat_template.", 0) == 0) {
            if (gguf_get_kv_type(ctx, i) != GGUF_TYPE_STRING)
                throw std::runtime_error("non-string template");
            std::string value = gguf_get_val_str(ctx, i);
            templates.push_back({{"key", key}, {"bytes", value.size()},
                                 {"sha256", sha256(value.data(), value.size())}});
        }
    }
    if (std::filesystem::file_size(path) != end) throw std::runtime_error("file extent mismatch");
    Json histogram = Json::array();
    for (auto& [tag, totals] : types) {
        histogram.push_back({{"type", tag}, {"count", totals.first}, {"bytes", totals.second}});
    }
    return {{"version", gguf_get_version(ctx)}, {"metadata_count", keys}, {"tensor_count", tensors},
            {"alignment", align}, {"data_offset", data}, {"expected_size", end},
            {"file_type", file_type < 0 ? Json(nullptr) : Json(gguf_get_val_u32(ctx, file_type))},
            {"templates", templates}, {"tensor_types", histogram}};
}

int main(int argc, char **argv) {
    try {
        if (argc == 4 && std::string(argv[1]) == "--diff") {
            auto a = inspect(argv[2]), b = inspect(argv[3]);
            Json changed;
            for (const auto& [key, val] : a.items())
                if (b.at(key) != val) changed[key] = {val, b.at(key)};
            std::cout << changed.dump() << '\n';
            return 0;
        }
        if (argc != 2) return 2;
        std::cout << inspect(argv[1]).dump() << '\n';
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 2;
    }
}
