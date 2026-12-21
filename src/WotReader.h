#pragma once

#include "golpe.h"

#include <cstring>
#include <ctime>
#include <mutex>
#include <string>
#include <string_view>

// Read-only lookup into comp3 wot-db (sub-db "tru": 32-byte pubkey ->
// float32 score). Called only on AUTH success, never on REQ/EVENT hot path.
class WotReader {
    lmdb::env wotEnv = lmdb::env::create();
    lmdb::dbi truDb;
    bool opened = false;
    time_t lastWarn = 0;
    std::mutex mtx;

public:
    bool isHigh(std::string_view pkHex, const std::string &dbPath, float threshold) {
        if (dbPath.empty() || pkHex.size() != 64) return false;
        std::string raw;
        try {
            raw = from_hex(pkHex);
        } catch (...) {
            return false;
        }
        if (raw.size() != 32) return false;
        std::lock_guard<std::mutex> lock(mtx);
        try {
            if (!opened) {
                wotEnv = lmdb::env::create();
                wotEnv.set_max_dbs(4);
                wotEnv.set_max_readers(64);
                wotEnv.open(dbPath.c_str(), MDB_RDONLY);
                auto txn = lmdb::txn::begin(wotEnv, nullptr, MDB_RDONLY);
                truDb = lmdb::dbi::open(txn, "tru");
                txn.commit();
                opened = true;
            }
            auto txn = lmdb::txn::begin(wotEnv, nullptr, MDB_RDONLY);
            std::string_view val;
            if (!truDb.get(txn, std::string_view(raw), val) || val.size() != 4) return false;
            float score = 0.0f;
            std::memcpy(&score, val.data(), sizeof(score));
            return score > threshold;
        } catch (const std::exception &e) {
            time_t now = ::time(nullptr);
            if (now - lastWarn >= 60) {
                lastWarn = now;
                LW << "wot-db lookup failed (" << dbPath << "): " << e.what();
            }
            opened = false;
            return false;
        }
    }
};
