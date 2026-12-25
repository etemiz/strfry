#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

// Tracks live websocket connections by key. Unauthenticated and low-WoT
// connections stay keyed by source IP. A high-WoT AUTHed connection is
// re-keyed from its IP bucket to its npub bucket so the limit follows the
// pubkey across IPs.
class ConnLimiter {
public:
    struct Result {
        bool allowed = true;
        bool found = true;
        size_t count = 0;
    };

    static std::string ipKey(std::string_view ip) {
        std::string out;
        out.reserve(3 + ip.size());
        out += "ip:";
        out += ip;
        return out;
    }

    Result add(uint64_t connId, std::string key, uint64_t limit) {
        std::lock_guard<std::mutex> lock(mtx);
        auto [it, inserted] = connKeys.emplace(connId, std::move(key));
        Result res;
        if (!inserted) {
            res.count = perKey[it->second];
        } else {
            res.count = ++perKey[it->second];
        }
        res.allowed = limit == 0 || res.count <= limit;
        return res;
    }

    Result moveToPubkey(uint64_t connId, const std::string &newKey, uint64_t limit) {
        std::lock_guard<std::mutex> lock(mtx);
        Result res;
        auto it = connKeys.find(connId);
        if (it == connKeys.end()) {
            res.found = false;
            return res;
        }
        if (it->second != newKey) {
            auto oldIt = perKey.find(it->second);
            if (oldIt != perKey.end()) {
                if (oldIt->second <= 1) perKey.erase(oldIt);
                else --oldIt->second;
            }
            it->second = newKey;
            res.count = ++perKey[newKey];
        } else {
            res.count = perKey[newKey];
        }
        res.allowed = limit == 0 || res.count <= limit;
        return res;
    }

    void remove(uint64_t connId) {
        std::lock_guard<std::mutex> lock(mtx);
        auto it = connKeys.find(connId);
        if (it == connKeys.end()) return;
        auto countIt = perKey.find(it->second);
        if (countIt != perKey.end()) {
            if (countIt->second <= 1) perKey.erase(countIt);
            else --countIt->second;
        }
        connKeys.erase(it);
    }

    size_t countForKey(const std::string &key) {
        std::lock_guard<std::mutex> lock(mtx);
        auto it = perKey.find(key);
        return it == perKey.end() ? 0 : it->second;
    }

private:
    std::mutex mtx;
    std::unordered_map<uint64_t, std::string> connKeys;
    std::unordered_map<std::string, size_t> perKey;
};
