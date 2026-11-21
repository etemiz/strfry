#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "golpe.h"

#include "PackedEvent.h"
#include "PrometheusMetrics.h"
#include "filters.h"


class EphemeralStore {
  public:
    struct Entry {
        const uint64_t seq;
        const std::string packedStr;
        const std::string jsonStr;
        const uint64_t createdAt;

        // sizeof(Entry) plus the sizes of the two owned strings. Index, control-block,
        // allocator, and string-capacity overhead are deliberately not charged.
        const uint64_t chargedBytes;

        PackedEventView packed() const {
            return PackedEventView(packedStr);
        }

      private:
        Entry(uint64_t seq, std::string packedStr, std::string jsonStr, uint64_t createdAt)
            : seq(seq), packedStr(std::move(packedStr)), jsonStr(std::move(jsonStr)), createdAt(createdAt),
              chargedBytes(sizeof(Entry) + this->packedStr.size() + this->jsonStr.size()) {}

        friend class EphemeralStore;
    };

    using EntryPtr = std::shared_ptr<const Entry>;

    // The store must outlive its pins. Snapshot, journal, and in-flight work are
    // bounded separately from resident charged bytes; size() and bytes() describe
    // residents only.
    class QueryPin {
      public:
        const uint64_t cutoffSeq;

        // Legacy pin(): complete resident snapshot. Filter-group pins leave this empty
        // and instead capture one bounded vector per filter.
        const std::vector<EntryPtr> snapshot;
        const std::vector<std::vector<EntryPtr>> filterSnapshots;

        QueryPin(const QueryPin &) = delete;
        QueryPin &operator=(const QueryPin &) = delete;
        QueryPin(QueryPin &&) = delete;
        QueryPin &operator=(QueryPin &&) = delete;
        ~QueryPin();

        std::vector<EntryPtr> query(const NostrFilter &filter, uint64_t limit) const {
            if (filterAware) throw herr("filter-aware EphemeralStore pin requires an indexed query");

            std::vector<EntryPtr> output;
            limit = std::min(limit, filter.limit);
            if (limit == 0 || filter.neverMatch) return output;

            if (filter.ids) {
                for (size_t i = 0; i < filter.ids->size(); i++) {
                    auto it = snapshotById.find(filter.ids->at(i));
                    if (it != snapshotById.end() && filter.doesMatch(it->second->packed())) output.push_back(it->second);
                }

                std::sort(output.begin(), output.end(), [](const EntryPtr &a, const EntryPtr &b) {
                    return a->createdAt == b->createdAt ? a->seq > b->seq : a->createdAt > b->createdAt;
                });
                if (output.size() > limit) output.resize(limit);
            } else {
                for (const auto &entry : snapshot) {
                    if (output.size() >= limit) break;
                    if (filter.doesMatch(entry->packed())) output.push_back(entry);
                }
            }

            return output;
        }

        std::vector<EntryPtr> query(size_t filterIndex, const NostrFilter &filter, uint64_t limit) const {
            if (!filterAware) throw herr("legacy EphemeralStore pin has no indexed filter snapshots");
            if (filterIndex >= filterSnapshots.size()) throw herr("EphemeralStore filter snapshot index out of range");

            std::vector<EntryPtr> output;
            limit = std::min(limit, filter.limit);
            if (limit == 0 || filter.neverMatch) return output;

            for (const auto &entry : filterSnapshots[filterIndex]) {
                if (output.size() >= limit) break;
                if (filter.doesMatch(entry->packed())) output.push_back(entry);
            }
            return output;
        }

        size_t capturedEntryCount() const {
            return capturedEntries;
        }

      private:
        QueryPin(EphemeralStore *owner, uint64_t cutoffSeq, std::vector<EntryPtr> snapshot, size_t capturedEntries)
            : cutoffSeq(cutoffSeq), snapshot(std::move(snapshot)), owner(owner), filterAware(false), capturedEntries(capturedEntries) {
            for (const auto &entry : this->snapshot) snapshotById.emplace(std::string(entry->packed().id()), entry);
        }

        QueryPin(EphemeralStore *owner, uint64_t cutoffSeq, std::vector<std::vector<EntryPtr>> filterSnapshots, size_t capturedEntries)
            : cutoffSeq(cutoffSeq), filterSnapshots(std::move(filterSnapshots)), owner(owner), filterAware(true),
              capturedEntries(capturedEntries) {}

        std::map<std::string, EntryPtr, std::less<>> snapshotById;
        EphemeralStore *owner;
        const bool filterAware;
        const size_t capturedEntries;

        friend class EphemeralStore;
    };

    enum class InsertStatus {
        Inserted,
        Duplicate,
        TooLarge,
        JournalFull,
        Backpressure,
    };

    struct InsertResult {
        InsertStatus status;
        EntryPtr entry;
        size_t evictedCount = 0;
    };

    std::shared_ptr<QueryPin> pin(const NostrFilterGroup *filterGroup = nullptr,
                                  uint64_t maxCapturedEntries = std::numeric_limits<uint64_t>::max(),
                                  uint64_t maxTotalCapturedEntries = std::numeric_limits<uint64_t>::max()) {
        std::unique_lock lock(mutex);
        if (pinnedEntries > maxTotalCapturedEntries) throw herr("EphemeralStore global pinned entry limit exceeded");

        uint64_t remainingGlobal = maxTotalCapturedEntries - pinnedEntries;
        size_t capturedEntries = 0;
        std::shared_ptr<QueryPin> queryPin;

        if (filterGroup) {
            std::vector<std::vector<EntryPtr>> filterSnapshots;
            for (const auto &filter : filterGroup->filters) {
                const uint64_t remainingQuery = maxCapturedEntries - capturedEntries;
                const uint64_t allowed = std::min(remainingQuery, remainingGlobal);
                const uint64_t captureLimit = allowed == std::numeric_limits<uint64_t>::max() ? allowed : allowed + 1;
                auto entries = captureFilterLocked(filter, captureLimit);

                if (entries.size() > remainingQuery) throw herr("EphemeralStore per-query captured entry limit exceeded");
                if (entries.size() > remainingGlobal) throw herr("EphemeralStore global pinned entry limit exceeded");

                capturedEntries += entries.size();
                remainingGlobal -= entries.size();
                filterSnapshots.push_back(std::move(entries));
            }
            queryPin = std::shared_ptr<QueryPin>(new QueryPin(this, highWater, std::move(filterSnapshots), capturedEntries));
        } else {
            if (bySeq.size() > maxCapturedEntries) throw herr("EphemeralStore per-query captured entry limit exceeded");
            if (bySeq.size() > remainingGlobal) throw herr("EphemeralStore global pinned entry limit exceeded");

            std::vector<EntryPtr> snapshot;
            snapshot.reserve(bySeq.size());
            for (auto it = byCreated.rbegin(); it != byCreated.rend(); ++it) snapshot.push_back(bySeq.at(it->second));
            capturedEntries = snapshot.size();
            queryPin = std::shared_ptr<QueryPin>(new QueryPin(this, highWater, std::move(snapshot), capturedEntries));
        }

        pinCounts[highWater]++;
        pinnedEntries += capturedEntries;
        updateMetrics();
        return queryPin;
    }

    InsertResult insert(std::string packedStr, std::string jsonStr, uint64_t maxEvents, uint64_t maxBytes,
                        uint64_t maxJournalEntries = std::numeric_limits<uint64_t>::max(),
                        uint64_t maxInFlight = std::numeric_limits<uint64_t>::max(),
                        uint64_t maxJournalBytes = std::numeric_limits<uint64_t>::max(),
                        uint64_t inFlightCost = 1) {
        PackedEventView newEvent(packedStr);
        const uint64_t kind = newEvent.kind();
        if (kind < 20'000 || kind >= 30'000) throw herr("non-ephemeral kind for EphemeralStore");

        const std::string id(newEvent.id());
        const uint64_t createdAt = newEvent.created_at();
        const uint64_t chargedBytes = sizeof(Entry) + packedStr.size() + jsonStr.size();

        std::unique_lock lock(mutex);

        // A duplicate returns the original entry and cannot alter eviction, expiry,
        // sequence numbers, or the stored JSON, even if the supplied limits changed.
        auto existing = byId.find(id);
        if (existing != byId.end()) return {InsertStatus::Duplicate, bySeq.at(existing->second), 0};

        if (maxEvents == 0 || maxBytes == 0 || chargedBytes > maxBytes) {
            return {InsertStatus::TooLarge, nullptr, 0};
        }

        if (inFlightCost == 0) inFlightCost = 1;

        if (!pinCounts.empty()) {
            if (journal.size() >= maxJournalEntries) return {InsertStatus::JournalFull, nullptr, 0};
            if (chargedBytes > maxJournalBytes || journalBytes > maxJournalBytes - chargedBytes) {
                return {InsertStatus::JournalFull, nullptr, 0};
            }
        }
        if (inFlight > maxInFlight || inFlightCost > maxInFlight - inFlight) {
            return {InsertStatus::Backpressure, nullptr, 0};
        }

        if (highWater == std::numeric_limits<uint64_t>::max()) throw herr("EphemeralStore sequence exhausted");
        const uint64_t seq = highWater + 1;
        EntryPtr entry(new Entry(seq, std::move(packedStr), std::move(jsonStr), createdAt));

        size_t evictedCount = 0;
        while (!bySeq.empty() && (bySeq.size() >= maxEvents || totalBytes > maxBytes - entry->chargedBytes)) {
            removeSeqLocked(bySeq.begin()->first);
            evictedCount++;
        }

        bySeq.emplace(seq, entry);
        byId.emplace(std::move(id), seq);
        byCreated.emplace(std::make_pair(createdAt, seq), seq);
        byKind[kind].emplace(std::make_pair(createdAt, seq), seq);
        totalBytes += entry->chargedBytes;
        highWater = seq;
        if (!pinCounts.empty()) {
            journal.emplace(seq, entry);
            journalBytes += entry->chargedBytes;
        }
        inFlight += inFlightCost;
        updateMetrics();

        return {InsertStatus::Inserted, std::move(entry), evictedCount};
    }

    EntryPtr lookup(std::string_view id) const {
        std::shared_lock lock(mutex);
        auto it = byId.find(id);
        return it == byId.end() ? nullptr : bySeq.at(it->second);
    }

    bool contains(std::string_view id) const {
        std::shared_lock lock(mutex);
        return byId.find(id) != byId.end();
    }

    bool remove(std::string_view id) {
        std::unique_lock lock(mutex);
        auto it = byId.find(id);
        if (it == byId.end()) return false;
        removeSeqLocked(it->second);
        return true;
    }

    size_t expire(uint64_t now, uint64_t lifetime) {
        std::unique_lock lock(mutex);

        if (now < lifetime) return 0;
        const uint64_t cutoff = now - lifetime;
        size_t expiredCount = 0;

        while (!byCreated.empty() && byCreated.begin()->first.first <= cutoff) {
            removeSeqLocked(byCreated.begin()->second);
            expiredCount++;
        }

        return expiredCount;
    }

    size_t enforceLimits(uint64_t maxEvents, uint64_t maxBytes) {
        std::unique_lock lock(mutex);
        size_t evictedCount = 0;

        while (!bySeq.empty() && (bySeq.size() > maxEvents || totalBytes > maxBytes)) {
            removeSeqLocked(bySeq.begin()->first);
            evictedCount++;
        }

        return evictedCount;
    }

    void completeInFlight() {
        std::unique_lock lock(mutex);
        if (inFlight > 0) inFlight--;
        updateMetrics();
    }

    uint64_t highWaterMark() const {
        std::shared_lock lock(mutex);
        return highWater;
    }

    size_t size() const {
        std::shared_lock lock(mutex);
        return bySeq.size();
    }

    uint64_t bytes() const {
        std::shared_lock lock(mutex);
        return totalBytes;
    }

    size_t journalSize() const {
        std::shared_lock lock(mutex);
        return journal.size();
    }

    uint64_t journalByteSize() const {
        std::shared_lock lock(mutex);
        return journalBytes;
    }

    uint64_t inFlightCount() const {
        std::shared_lock lock(mutex);
        return inFlight;
    }

    uint64_t totalPinnedEntries() const {
        std::shared_lock lock(mutex);
        return pinnedEntries;
    }

    size_t totalPinCount() const {
        std::shared_lock lock(mutex);
        size_t total = 0;
        for (const auto &[cutoff, count] : pinCounts) total += count;
        return total;
    }

    std::vector<EntryPtr> query(const NostrFilter &filter, uint64_t cutoffSeq, uint64_t limit) const {
        std::shared_lock lock(mutex);
        std::vector<EntryPtr> output;

        // The explicit batch limit and the filter's own limit both apply.
        limit = std::min(limit, filter.limit);
        if (limit == 0 || cutoffSeq == 0 || filter.neverMatch) return output;

        if (filter.ids) {
            for (size_t i = 0; i < filter.ids->size(); i++) {
                auto idIt = byId.find(filter.ids->at(i));
                if (idIt == byId.end() || idIt->second > cutoffSeq) continue;

                const auto &entry = bySeq.at(idIt->second);
                if (filter.doesMatch(entry->packed())) output.push_back(entry);
            }

            std::sort(output.begin(), output.end(), [](const EntryPtr &a, const EntryPtr &b) {
                return a->createdAt == b->createdAt ? a->seq > b->seq : a->createdAt > b->createdAt;
            });
            if (output.size() > limit) output.resize(limit);
        } else {
            for (auto it = byCreated.rbegin(); it != byCreated.rend() && output.size() < limit; ++it) {
                const uint64_t seq = it->second;
                if (seq > cutoffSeq) continue;

                const auto &entry = bySeq.at(seq);
                if (filter.doesMatch(entry->packed())) output.push_back(entry);
            }
        }

        return output;
    }

    std::vector<EntryPtr> replay(uint64_t afterSeq, uint64_t throughSeq) const {
        std::shared_lock lock(mutex);
        std::vector<EntryPtr> output;

        auto residentIt = bySeq.upper_bound(afterSeq);
        auto journalIt = journal.upper_bound(afterSeq);
        bool residentValid = residentIt != bySeq.end() && residentIt->first <= throughSeq;
        bool journalValid = journalIt != journal.end() && journalIt->first <= throughSeq;

        while (residentValid || journalValid) {
            if (journalValid && (!residentValid || journalIt->first <= residentIt->first)) {
                output.push_back(journalIt->second);
                if (residentValid && residentIt->first == journalIt->first) {
                    ++residentIt;
                    residentValid = residentIt != bySeq.end() && residentIt->first <= throughSeq;
                }
                ++journalIt;
                journalValid = journalIt != journal.end() && journalIt->first <= throughSeq;
            } else {
                output.push_back(residentIt->second);
                ++residentIt;
                residentValid = residentIt != bySeq.end() && residentIt->first <= throughSeq;
            }
        }

        return output;
    }

    std::vector<EntryPtr> replay(const std::shared_ptr<QueryPin> &queryPin, uint64_t throughSeq) const {
        if (!queryPin || queryPin->owner != this) throw herr("invalid EphemeralStore query pin");
        return replay(queryPin->cutoffSeq, throughSeq);
    }

    bool validateInvariants() const {
        std::shared_lock lock(mutex);

        if (bySeq.size() != byId.size() || bySeq.size() != byCreated.size()) return false;
        if (inFlight > highWater) return false;

        uint64_t expectedBytes = 0;
        uint64_t previousSeq = 0;
        for (const auto &[seq, entry] : bySeq) {
            if (seq == 0 || seq <= previousSeq || seq > highWater || !entry) return false;
            if (entry->seq != seq || entry->createdAt != entry->packed().created_at()) return false;
            if (entry->chargedBytes != sizeof(Entry) + entry->packedStr.size() + entry->jsonStr.size()) return false;
            if (std::numeric_limits<uint64_t>::max() - expectedBytes < entry->chargedBytes) return false;
            expectedBytes += entry->chargedBytes;

            auto idIt = byId.find(entry->packed().id());
            if (idIt == byId.end() || idIt->second != seq) return false;

            auto createdIt = byCreated.find({entry->createdAt, seq});
            if (createdIt == byCreated.end() || createdIt->second != seq) return false;

            auto kindIt = byKind.find(entry->packed().kind());
            if (kindIt == byKind.end()) return false;
            auto kindEntryIt = kindIt->second.find({entry->createdAt, seq});
            if (kindEntryIt == kindIt->second.end() || kindEntryIt->second != seq) return false;
            previousSeq = seq;
        }

        if (expectedBytes != totalBytes) return false;

        for (const auto &[id, seq] : byId) {
            auto seqIt = bySeq.find(seq);
            if (id.size() != 32 || seqIt == bySeq.end() || !seqIt->second || seqIt->second->packed().id() != id) return false;
        }

        for (const auto &[key, seq] : byCreated) {
            if (key.second != seq) return false;
            auto seqIt = bySeq.find(seq);
            if (seqIt == bySeq.end() || !seqIt->second || seqIt->second->createdAt != key.first) return false;
        }

        size_t kindEntryCount = 0;
        for (const auto &[kind, entries] : byKind) {
            if (entries.empty()) return false;
            for (const auto &[key, seq] : entries) {
                if (key.second != seq) return false;
                auto seqIt = bySeq.find(seq);
                if (seqIt == bySeq.end() || !seqIt->second || seqIt->second->createdAt != key.first ||
                    seqIt->second->packed().kind() != kind) return false;
                kindEntryCount++;
            }
        }
        if (kindEntryCount != bySeq.size()) return false;

        for (const auto &[cutoff, count] : pinCounts) {
            if (count == 0 || cutoff > highWater) return false;
        }

        if (pinCounts.empty()) {
            if (!journal.empty() || journalBytes != 0 || pinnedEntries != 0) return false;
        } else {
            // Every publication after the earliest live cutoff must be retained,
            // including publications that have already been evicted from residents.
            uint64_t expectedSeq = pinCounts.begin()->first;
            uint64_t expectedJournalBytes = 0;
            for (const auto &[seq, entry] : journal) {
                if (seq != expectedSeq + 1 || !entry || entry->seq != seq) return false;
                if (entry->createdAt != entry->packed().created_at() || entry->packed().id().size() != 32) return false;
                auto residentIt = bySeq.find(seq);
                if (residentIt != bySeq.end() && residentIt->second != entry) return false;
                expectedSeq = seq;
                expectedJournalBytes += entry->chargedBytes;
            }
            if (expectedSeq != highWater) return false;
            if (expectedJournalBytes != journalBytes) return false;
        }

        return true;
    }

  private:
    void updateMetrics() const {
        auto &metrics = PrometheusMetrics::getInstance();
        metrics.ephemeralStoreEvents.store(bySeq.size(), std::memory_order_relaxed);
        metrics.ephemeralStoreBytes.store(totalBytes, std::memory_order_relaxed);
        size_t pinCount = 0;
        for (const auto &[cutoff, count] : pinCounts) pinCount += count;
        metrics.ephemeralStorePins.store(pinCount, std::memory_order_relaxed);
        metrics.ephemeralStorePinnedEntries.store(pinnedEntries, std::memory_order_relaxed);
        metrics.ephemeralStoreJournalEntries.store(journal.size(), std::memory_order_relaxed);
        metrics.ephemeralStoreJournalBytes.store(journalBytes, std::memory_order_relaxed);
        metrics.ephemeralStoreInFlight.store(inFlight, std::memory_order_relaxed);
    }

    std::vector<EntryPtr> captureFilterLocked(const NostrFilter &filter, uint64_t maxCapture) const {
        std::vector<EntryPtr> output;
        const uint64_t limit = std::min(filter.limit, maxCapture);
        if (limit == 0 || filter.neverMatch) return output;

        if (filter.ids) {
            output.reserve(static_cast<size_t>(std::min<uint64_t>(limit, filter.ids->size())));
            auto newer = [](const EntryPtr &a, const EntryPtr &b) {
                return a->createdAt == b->createdAt ? a->seq > b->seq : a->createdAt > b->createdAt;
            };

            for (size_t i = 0; i < filter.ids->size(); i++) {
                auto idIt = byId.find(filter.ids->at(i));
                if (idIt == byId.end()) continue;

                const auto &entry = bySeq.at(idIt->second);
                if (!filter.doesMatch(entry->packed())) continue;

                // Maintain only the best limit IDs instead of collecting and sorting
                // an unbounded intermediate result.
                auto position = std::lower_bound(output.begin(), output.end(), entry,
                                                 [&](const EntryPtr &candidate, const EntryPtr &value) {
                                                     return newer(candidate, value);
                                                 });
                if (position == output.end() && output.size() >= limit) continue;
                output.insert(position, entry);
                if (output.size() > limit) output.pop_back();
            }
        } else if (filter.kinds && filter.kinds->size() <= 16) {
            std::vector<std::vector<EntryPtr>> perKind;
            perKind.reserve(filter.kinds->size());

            for (size_t i = 0; i < filter.kinds->size(); i++) {
                auto kindIt = byKind.find(filter.kinds->at(i));
                perKind.emplace_back();
                if (kindIt == byKind.end()) continue;

                auto &matches = perKind.back();
                for (auto it = kindIt->second.rbegin(); it != kindIt->second.rend() && matches.size() < limit; ++it) {
                    const auto &entry = bySeq.at(it->second);
                    if (filter.doesMatch(entry->packed())) matches.push_back(entry);
                }
            }

            // Each per-kind vector is already newest-first. Merge their cursors so
            // interleaved kinds retain the global created_at/sequence ordering.
            std::vector<size_t> offsets(perKind.size(), 0);
            while (output.size() < limit) {
                size_t best = perKind.size();
                for (size_t i = 0; i < perKind.size(); i++) {
                    if (offsets[i] >= perKind[i].size()) continue;
                    const auto &candidate = perKind[i][offsets[i]];
                    if (best == perKind.size()) {
                        best = i;
                    } else {
                        const auto &current = perKind[best][offsets[best]];
                        if (candidate->createdAt > current->createdAt ||
                            (candidate->createdAt == current->createdAt && candidate->seq > current->seq)) best = i;
                    }
                }

                if (best == perKind.size()) break;
                output.push_back(perKind[best][offsets[best]++]);
            }
        } else {
            for (auto it = byCreated.rbegin(); it != byCreated.rend() && output.size() < limit; ++it) {
                const auto &entry = bySeq.at(it->second);
                if (filter.doesMatch(entry->packed())) output.push_back(entry);
            }
        }

        return output;
    }

    void releasePin(uint64_t cutoffSeq, size_t capturedEntries) {
        std::unique_lock lock(mutex);
        auto it = pinCounts.find(cutoffSeq);
        if (it == pinCounts.end()) return;

        pinnedEntries -= capturedEntries;
        if (--it->second == 0) pinCounts.erase(it);
        pruneJournalLocked();
        updateMetrics();
    }

    void pruneJournalLocked() {
        if (pinCounts.empty()) {
            journal.clear();
            journalBytes = 0;
            return;
        }

        const uint64_t earliestCutoff = pinCounts.begin()->first;
        auto end = journal.upper_bound(earliestCutoff);
        for (auto it = journal.begin(); it != end; ++it) journalBytes -= it->second->chargedBytes;
        journal.erase(journal.begin(), end);
    }

    void removeSeqLocked(uint64_t seq) {
        auto seqIt = bySeq.find(seq);
        if (seqIt == bySeq.end()) return;

        const auto &entry = seqIt->second;
        auto packed = entry->packed();
        auto idIt = byId.find(packed.id());
        if (idIt != byId.end()) byId.erase(idIt);
        byCreated.erase({entry->createdAt, seq});

        auto kindIt = byKind.find(packed.kind());
        if (kindIt != byKind.end()) {
            kindIt->second.erase({entry->createdAt, seq});
            if (kindIt->second.empty()) byKind.erase(kindIt);
        }

        totalBytes -= entry->chargedBytes;
        bySeq.erase(seqIt);
        updateMetrics();
    }

    mutable std::shared_mutex mutex;
    std::map<std::string, uint64_t, std::less<>> byId;
    std::map<std::pair<uint64_t, uint64_t>, uint64_t> byCreated;
    std::map<uint64_t, std::map<std::pair<uint64_t, uint64_t>, uint64_t>> byKind;
    std::map<uint64_t, EntryPtr> bySeq;
    std::map<uint64_t, size_t> pinCounts;
    std::map<uint64_t, EntryPtr> journal;
    uint64_t highWater = 0;
    uint64_t totalBytes = 0;
    uint64_t journalBytes = 0;
    uint64_t pinnedEntries = 0;
    uint64_t inFlight = 0;
};

inline EphemeralStore::QueryPin::~QueryPin() {
    owner->releasePin(cutoffSeq, capturedEntries);
}
