#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>

// Counts events from admission in the ingester until the writer finishes with
// them, including ingester batches, the inbox, the fair queue and DB batches.
class WriterAdmission {
public:
    struct Limits {
        std::size_t totalEvents = 50000;
        std::size_t totalBytes = 512 * 1024 * 1024;
        std::size_t normalEvents = 1024;
        std::size_t normalBytes = 64 * 1024 * 1024;
        std::size_t highWotEvents = 4096;
        std::size_t highWotBytes = 256 * 1024 * 1024;
        std::size_t localEvents = 128;
        std::size_t localBytes = 8 * 1024 * 1024;
    };

    enum class Result { Accepted, KeyFull, TotalFull };

    class Reservation {
        friend class WriterAdmission;
        WriterAdmission *owner = nullptr;
        std::string key;
        std::size_t bytes = 0;

    public:
        Reservation() = default;
        Reservation(const Reservation &) = delete;
        Reservation &operator=(const Reservation &) = delete;
        Reservation(Reservation &&other) noexcept
            : owner(std::exchange(other.owner, nullptr)), key(std::move(other.key)), bytes(other.bytes) {}
        Reservation &operator=(Reservation &&other) noexcept {
            if (this != &other) {
                reset();
                owner = std::exchange(other.owner, nullptr);
                key = std::move(other.key);
                bytes = other.bytes;
            }
            return *this;
        }
        ~Reservation() { reset(); }

        void reset() {
            if (owner) {
                owner->release(key, bytes);
                owner = nullptr;
            }
        }
    };

    WriterAdmission() = default;
    explicit WriterAdmission(Limits limits_) : limits(limits_) {}

    Result acquire(const std::string &key, uint8_t priority, std::size_t bytes, Reservation &reservation) {
        if (reservation.owner) throw std::logic_error("writer reservation already in use");
        // Construct the token's key before changing accounting, so allocation
        // failure cannot leave an unowned reservation behind.
        std::string tokenKey(key);
        std::lock_guard lock(mutex);
        if (totalEvents >= limits.totalEvents || bytes > limits.totalBytes || totalBytes > limits.totalBytes - bytes)
            return Result::TotalFull;

        const auto maxEvents = priority >= 3 ? limits.localEvents : priority == 2 ? limits.highWotEvents : limits.normalEvents;
        const auto maxBytes = priority >= 3 ? limits.localBytes : priority == 2 ? limits.highWotBytes : limits.normalBytes;
        auto it = keys.find(key);
        if (bytes > maxBytes || (it != keys.end() &&
                (it->second.events >= maxEvents || it->second.bytes > maxBytes - bytes)) || maxEvents == 0)
            return Result::KeyFull;

        if (it == keys.end()) it = keys.try_emplace(key).first;
        ++it->second.events;
        it->second.bytes += bytes;
        ++totalEvents;
        totalBytes += bytes;
        reservation.key = std::move(tokenKey);
        reservation.bytes = bytes;
        reservation.owner = this;
        return Result::Accepted;
    }

private:
    struct Usage { std::size_t events = 0; std::size_t bytes = 0; };
    Limits limits;
    std::mutex mutex;
    std::unordered_map<std::string, Usage> keys;
    std::size_t totalEvents = 0;
    std::size_t totalBytes = 0;

    void release(const std::string &key, std::size_t bytes) {
        std::lock_guard lock(mutex);
        auto it = keys.find(key);
        --it->second.events;
        it->second.bytes -= bytes;
        --totalEvents;
        totalBytes -= bytes;
        if (it->second.events == 0) keys.erase(it);
    }
};
