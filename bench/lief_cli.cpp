// Narrow, optimized LIEF comparator for the fixed, verified benchmark corpus.
#include "bytes.hpp"
#include <LIEF/LIEF.hpp>
#include <nlohmann/json.hpp>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <vector>

using Json = nlohmann::json;
using Bytes = std::vector<uint8_t>;
using Strings = std::vector<std::string>;
namespace fs = std::filesystem;

struct Image {
    Strings libraries, imports;
    Json sections = Json::array();
    void section(const Bytes& data, std::string name, uint64_t base,
                 uint64_t off, uint64_t n) {
        if (n && (base > data.size() || off > data.size()-base || n > data.size()-base-off))
            throw std::runtime_error("bad benchmark section range");
        auto h = n ? entropy(data.data()+base+off, n) : 0.;
        sections.push_back(Json::array({std::move(name), off, n, h}));
    }
    Json finish() {
        for (auto v : {&libraries, &imports}) {
            std::sort(v->begin(), v->end());
            v->erase(std::unique(v->begin(), v->end()), v->end());
        }
        Json obj;
        obj["libraries"] = std::move(libraries);
        obj["imports"] = std::move(imports);
        obj["sections"] = std::move(sections);
        return obj;
    }
};

static Json inspect(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in || in.tellg() < 4) throw std::runtime_error("cannot read " + path);
    Bytes data(static_cast<size_t>(in.tellg()));
    if (!in.seekg(0).read(reinterpret_cast<char*>(data.data()), data.size()))
        throw std::runtime_error("short read");
    Json result;
    result["size"] = data.size();
    result["sha256"] = sha256(data.data(), data.size());
    auto& images = result["images"] = Json::array();
    if (data[0] == 0x7f) {
        namespace E = LIEF::ELF;
        E::ParserConfig c;
        c.parse_relocations = c.parse_symtab_symbols = c.parse_notes = false;
        c.parse_symbol_versions = c.parse_overlay = false;
        auto obj = E::Parser::parse(data, c);
        if (!obj) throw std::runtime_error("ELF parse");
        Image img;
        img.libraries = obj->imported_libraries();
        for (const auto& s : obj->dynamic_symbols())
            if (!s.shndx() && !s.is_local() && !s.name().empty())
                img.imports.push_back(s.name());
        for (const auto& s : obj->sections()) {
            const auto t = static_cast<unsigned>(s.type());
            if (t != 0) img.section(data, s.name(), 0, s.offset(), t == 8 ? 0 : s.size());
        }
        images.push_back(img.finish());
    } else if (data[0] == 'M') {
        namespace P = LIEF::PE;
        P::ParserConfig c;
        c.parse_signature = c.parse_exports = c.parse_rsrc = c.parse_reloc = false;
        auto obj = P::Parser::parse(data.data(), data.size(), c);
        if (!obj) throw std::runtime_error("PE parse");
        Image img;
        for (const auto& lib : obj->imports()) {
            img.libraries.push_back(lib.name());
            for (const auto& s : lib.entries()) {
                auto name = s.is_ordinal() ? "#" + std::to_string(s.ordinal()) : s.name();
                img.imports.push_back(lib.name() + "!" + name);
            }
        }
        for (const auto& s : obj->sections())
            img.section(data, s.name(), 0, s.offset(), s.sizeof_raw_data());
        images.push_back(img.finish());
    } else {
        namespace M = LIEF::MachO;
        auto fat = M::Parser::parse(data, M::ParserConfig::quick());
        if (!fat || !fat->size()) throw std::runtime_error("Mach-O parse");
        for (const auto& obj : *fat) {
            Image img;
            for (const auto& lib : obj.libraries()) img.libraries.push_back(lib.name());
            for (const auto& s : obj.symbols())
                if ((s.raw_type() & 0xef) == 1 && !s.name().empty())
                    img.imports.push_back(s.name());
            for (const auto& s : obj.sections()) {
                auto t = static_cast<unsigned>(s.type());
                auto n = t == 1 || t == 12 || t == 18 ? 0 : s.size();
                img.section(data, s.segment_name() + "," + s.name(), obj.fat_offset(), s.offset(), n);
            }
            images.push_back(img.finish());
        }
    }
    return result;
}

// Compare the single-slice release pairs on the fields shared by both readers.
static Json changes(const Json& a, const Json& b) {
    Json delta = Json::array();
    for (auto k : {"sha256", "size"}) {
        if (a.at(k) != b.at(k)) delta.push_back({k, "file", a.at(k), b.at(k)});
    }
    if (a.at("images").size() != 1 || b.at("images").size() != 1)
        throw std::runtime_error("expected single-slice release pair");
    const auto& left = a.at("images").at(0);
    const auto& right = b.at("images").at(0);
    for (const std::string kind : {"import", "library"}) {
        auto field = kind == "import" ? "imports" : "libraries";
        const auto& old = left.at(field);
        const auto& now = right.at(field);
        for (const auto& n : old)
            if (!std::binary_search(now.begin(), now.end(), n))
                delta.push_back({kind + ".removed", "", n, nullptr});
        for (const auto& n : now)
            if (!std::binary_search(old.begin(), old.end(), n))
                delta.push_back({kind + ".added", "", nullptr, n});
    }
    using Index = std::map<std::string, const Json*>;
    auto sections = [](const Json& image) {
        Index by_name;
        for (const auto& s : image.at("sections"))
            if (!by_name.emplace(s[0].get<std::string>(), &s).second)
                throw std::runtime_error("duplicate benchmark section");
        return by_name;
    };
    auto first = sections(left), second = sections(right);
    for (const auto& [name, s] : first) {
        auto match = second.find(name);
        if (match == second.end()) {
            delta.push_back({"section.removed","",name,nullptr});
            continue;
        }
        for (int i : {2,3}) {
            const auto& x = s->at(i);
            const auto& y = match->second->at(i);
            if (x != y) delta.push_back({i == 2 ? "section.file_size" : "section.entropy", name, x, y});
        }
    }
    for (const auto& [name, s] : second)
        if (!first.count(name)) delta.push_back({"section.added", "", nullptr, name});
    return delta;
}

int main(int argc, char **argv) {
    try {
        std::ios::sync_with_stdio(false);
        LIEF::logging::disable();
        if (argc < 2) return 2;
        if (argc == 4 && std::string(argv[1]) == "--diff") {
            std::cout << changes(inspect(argv[2]), inspect(argv[3])).dump() << '\n';
            return 0;
        }
        for (int i = 1; i < argc; ++i) {
            Strings files;
            if (fs::is_directory(argv[i])) {
                for (auto& f : fs::directory_iterator(argv[i]))
                    if (f.is_regular_file()) files.push_back(f.path().string());
                std::sort(files.begin(), files.end());
            } else files.emplace_back(argv[i]);
            for (const auto& path : files) std::cout << inspect(path).dump() << '\n';
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 2;
    }
}
