#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

// Shared read-side fairness identity. Read-side queues key by IP (or
// "local:<ip>" for loopback) so all messages for a connection stay ordered
// even if AUTH upgrades it mid-session. High-WoT AUTH only raises priority;
// it cannot change the bucket key. Higher priorities are burstable, but the
// weighted scheduler prevents starvation.
inline bool fairIsLoopbackIP(const std::string &ip) {
    if (ip.size() == 4) return (unsigned char)ip[0] == 127;
    if (ip.size() == 16) {
        bool zeroPrefix = true;
        for (int i = 0; i < 15; i++) if (ip[i] != 0) { zeroPrefix = false; break; }
        if (zeroPrefix && ip[15] == 1) return true; // ::1
        static const unsigned char pre[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        if (memcmp(ip.data(), pre, 12) == 0 && (unsigned char)ip[12] == 127) return true;
    }
    return false;
}

struct FairIdentity {
    std::string key;
    uint8_t priority = 1;
};

inline uint8_t fairPriorityFor(const std::string &ip, bool highWot) {
    if (fairIsLoopbackIP(ip)) return 3;
    return highWot ? 2 : 1;
}

inline FairIdentity fairIdentityFor(const std::string &ip, bool highWot, std::string_view = {}) {
    FairIdentity id;
    if (fairIsLoopbackIP(ip)) {
        id.key = "local:" + ip;
        id.priority = 3;
    } else {
        id.key = ip.empty() ? "unknown" : ip;
        id.priority = highWot ? 2 : 1;
    }
    return id;
}
