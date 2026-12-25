#pragma once

#include "golpe.h"

#include "Subscription.h"
#include "EphemeralStore.h"
#include "filters.h"
#include "events.h"

#include <cstring>
#include <optional>


struct DBScan : NonCopyable {
    struct CandidateEvent {
      private:
        uint64_t packed;
        uint64_t levIdStorage;

      public:
        CandidateEvent(uint64_t levId, uint64_t created, uint64_t scanIndex) : packed(scanIndex << 40 | created), levIdStorage(levId) {}

        uint64_t levId() { return levIdStorage; }
        uint64_t created() { return packed & 0xFF'FFFFFFFF; }
        uint64_t scanIndex() { return packed >> 40; }
    };

    enum class KeyMatchResult {
        Yes,
        No,
    };

    struct ScanCursor {
        std::string resumeKey;
        uint64_t resumeVal;
        std::function<KeyMatchResult(std::string_view)> keyMatch;
        uint64_t outstanding = 0; // number of records remaining in eventQueue, decremented in DBScan::scan

        bool active() {
            return resumeKey.size() > 0;
        }

        uint64_t collect(lmdb::txn &txn, DBScan &s, uint64_t scanIndex, uint64_t limit, std::deque<CandidateEvent> &output) {
            uint64_t added = 0;

            while (active() && limit > 0) {
                bool finished = env.generic_foreachFull(txn, s.indexDbi, resumeKey, lmdb::to_sv<uint64_t>(resumeVal), [&](auto k, auto v) {
                    if (limit == 0) {
                        resumeKey = std::string(k);
                        resumeVal = lmdb::from_sv<uint64_t>(v);
                        return false;
                    }

                    auto matched = keyMatch(k);
                    if (matched == KeyMatchResult::No) {
                        resumeKey = "";
                        return false;
                    }

                    uint64_t created;

                    {
                        ParsedKey_StringUint64 parsedKey(k);
                        created = parsedKey.n;

                        if (s.f.since && created < s.f.since) {
                            resumeKey = makeKey_StringUint64(parsedKey.s, 0);
                            resumeVal = 0;
                            return false;
                        }

                        if (s.f.until && created > s.f.until) {
                            resumeKey = makeKey_StringUint64(parsedKey.s, s.f.until);
                            resumeVal = MAX_U64;
                            return false;
                        }
                    }

                    if (matched == KeyMatchResult::Yes) {
                        uint64_t levId = lmdb::from_sv<uint64_t>(v);
                        output.emplace_back(levId, created, scanIndex);
                        added++;
                        limit--;
                    }

                    return true;
                }, true);

                if (finished) resumeKey = "";
            }

            outstanding += added;
            return added;
        }
    };

    const NostrFilter &f;
    bool indexOnly;
    lmdb::dbi indexDbi;
    const char *desc = "?";
    std::vector<ScanCursor> cursors;
    std::deque<CandidateEvent> eventQueue; // sorted descending by created
    uint64_t initialScanDepth;
    uint64_t refillScanDepth;
    uint64_t nextInitIndex = 0;
    uint64_t approxWork = 0;

    DBScan(const NostrFilter &f) : f(f) {
        indexOnly = f.indexOnlyScans;

        if (f.ids) {
            indexDbi = env.dbi_Event__id;
            desc = "ID";

            cursors.reserve(f.ids->size());
            for (uint64_t i = 0; i < f.ids->size(); i++) {
                std::string search = f.ids->at(i);

                cursors.emplace_back(
                    search + std::string(8, '\xFF'),
                    MAX_U64,
                    [search](std::string_view k){
                        return k.starts_with(search) ? KeyMatchResult::Yes : KeyMatchResult::No;
                    }
                );
            }
        } else if (f.tags.size()) {
            indexDbi = env.dbi_Event__tag;
            desc = "Tag";

            char tagName = '\0';
            {
                uint64_t numTags = MAX_U64;
                for (const auto &[tn, filterSet] : f.tags) {
                    if (filterSet.size() < numTags) {
                        numTags = filterSet.size();
                        tagName = tn;
                    }
                }
            }

            const auto &filterSet = f.tags.at(tagName);

            cursors.reserve(filterSet.size());
            for (uint64_t i = 0; i < filterSet.size(); i++) {
                std::string search;
                search += tagName;
                search += filterSet.at(i);

                cursors.emplace_back(
                    search + std::string(8, '\xFF'),
                    MAX_U64,
                    [search](std::string_view k){
                        return k.size() == search.size() + 8 && k.starts_with(search) ? KeyMatchResult::Yes : KeyMatchResult::No;
                    }
                );
            }
        } else if (f.authors && f.kinds && f.authors->size() * f.kinds->size() < 1'000) {
            indexDbi = env.dbi_Event__pubkeyKind;
            desc = "PubkeyKind";

            cursors.reserve(f.authors->size() * f.kinds->size());
            for (uint64_t i = 0; i < f.authors->size(); i++) {
                for (uint64_t j = 0; j < f.kinds->size(); j++) {
                    uint64_t kind = f.kinds->at(j);

                    std::string search = f.authors->at(i);
                    search += lmdb::to_sv<uint64_t>(kind);

                    cursors.emplace_back(
                        search + std::string(8, '\xFF'),
                        MAX_U64,
                        [search, kind](std::string_view k){
                            if (!k.starts_with(search)) return KeyMatchResult::No;
                            return KeyMatchResult::Yes;
                        }
                    );
                }
            }
        } else if (f.authors) {
            if (f.kinds) indexOnly = false; // because of the size limit in previous test

            indexDbi = env.dbi_Event__pubkey;
            desc = "Pubkey";

            cursors.reserve(f.authors->size());
            for (uint64_t i = 0; i < f.authors->size(); i++) {
                std::string search = f.authors->at(i);

                cursors.emplace_back(
                    search + std::string(8, '\xFF'),
                    MAX_U64,
                    [search](std::string_view k){
                        return k.starts_with(search) ? KeyMatchResult::Yes : KeyMatchResult::No;
                    }
                );
            }
        } else if (f.kinds) {
            indexDbi = env.dbi_Event__kind;
            desc = "Kind";

            cursors.reserve(f.kinds->size());
            for (uint64_t i = 0; i < f.kinds->size(); i++) {
                uint64_t kind = f.kinds->at(i);

                cursors.emplace_back(
                    std::string(lmdb::to_sv<uint64_t>(kind)) + std::string(8, '\xFF'),
                    MAX_U64,
                    [kind](std::string_view k){
                        ParsedKey_Uint64Uint64 parsedKey(k);
                        return parsedKey.n1 == kind ? KeyMatchResult::Yes : KeyMatchResult::No;
                    }
                );
            }
        } else {
            indexDbi = env.dbi_Event__created_at;
            desc = "CreatedAt";

            cursors.reserve(1);
            cursors.emplace_back(
                std::string(8, '\xFF'),
                MAX_U64,
                [](std::string_view){
                    return KeyMatchResult::Yes;
                }
            );
        }

        initialScanDepth = std::clamp(f.limit / cursors.size(), uint64_t(5), uint64_t(50));
        refillScanDepth = 10 * initialScanDepth;
    }

    bool scan(lmdb::txn &txn, const std::function<bool(uint64_t, std::string_view)> &handleEvent, const std::function<bool(uint64_t)> &doPause) {
        auto cmp = [](auto &a, auto &b){
            return a.created() == b.created() ? a.levId() > b.levId() : a.created() > b.created();
        };

        while (1) {
            approxWork++;
            if (doPause(approxWork)) return false;

            if (nextInitIndex < cursors.size()) {
                approxWork += cursors[nextInitIndex].collect(txn, *this, nextInitIndex, initialScanDepth, eventQueue);
                nextInitIndex++;

                if (nextInitIndex == cursors.size()) {
                    std::sort(eventQueue.begin(), eventQueue.end(), cmp);
                }

                continue;
            } else if (eventQueue.size() == 0) {
                return true;
            }

            auto ev = eventQueue.front();
            eventQueue.pop_front();
            bool doSend = false;
            uint64_t levId = ev.levId();
            std::string_view packedBuf;

            if (indexOnly) {
                if (f.doesMatchTimes(ev.created())) doSend = true;
            } else {
                approxWork += 10;
                auto view = env.lookup_Event(txn, levId);
                if (view) {
                    packedBuf = view->buf;
                    if (f.doesMatch(PackedEventView(packedBuf))) doSend = true;
                }
            }

            if (doSend) {
                if (handleEvent(levId, packedBuf)) return true;
            }

            cursors[ev.scanIndex()].outstanding--;

            if (cursors[ev.scanIndex()].outstanding == 0) {
                std::deque<CandidateEvent> moreEvents;
                std::deque<CandidateEvent> newEventQueue;
                approxWork += cursors[ev.scanIndex()].collect(txn, *this, ev.scanIndex(), refillScanDepth, moreEvents);

                std::merge(eventQueue.begin(), eventQueue.end(), moreEvents.begin(), moreEvents.end(), std::back_inserter(newEventQueue), cmp);
                eventQueue.swap(newEventQueue);
            }
        }
    }
};


struct EventIdKey {
    uint64_t a;
    uint64_t b;

    bool operator==(const EventIdKey &other) const {
        return a == other.a && b == other.b;
    }
};

struct EventIdKeyHash {
    size_t operator()(const EventIdKey &key) const {
        return key.a ^ (key.b + 0x9e3779b97f4a7c15ULL + (key.a << 6) + (key.a >> 2));
    }
};

inline EventIdKey eventIdKey(const PackedEventView &packed) {
    // Event IDs are SHA256 outputs. The first 128 bits are effectively unique
    // and avoid storing 64-byte strings for every result in a large query.
    auto id = packed.id();
    EventIdKey key{};
    std::memcpy(&key.a, id.data(), sizeof(key.a));
    std::memcpy(&key.b, id.data() + sizeof(key.a), sizeof(key.b));
    return key;
}

struct DBQuery : NonCopyable {
    using EventCallback = std::function<void(const Subscription &, uint64_t)>;
    using EphemeralEventCallback = std::function<void(const Subscription &, const EphemeralStore::EntryPtr &)>;

    struct PersistentCandidate {
        uint64_t levId;
        uint64_t createdAt;
        EventIdKey id;
    };

    Subscription sub;

    std::unique_ptr<DBScan> scanner;
    size_t filterGroupIndex = 0;
    bool dead = false; // external flag
    bool fairLight = false;
    flat_hash_set<uint64_t> sentEventsFull;
    flat_hash_set<uint64_t> sentEventsCurr;
    flat_hash_set<EventIdKey, EventIdKeyHash> sentEventIdsFull;
    flat_hash_set<EventIdKey, EventIdKeyHash> sentEventIdsCurr;
    std::vector<PersistentCandidate> persistentCandidates;
    flat_hash_set<EventIdKey, EventIdKeyHash> persistentCandidateIds;
    uint64_t lastWorkChecked = 0;

    uint64_t currScanTime = 0;
    uint64_t currScanSaveRestores = 0;
    uint64_t totalTime = 0;
    uint64_t totalWork = 0;

    DBQuery(Subscription &sub) : sub(std::move(sub)) {}
    DBQuery(const tao::json::value &filter, uint64_t maxLimit = MAX_U64) : sub(Subscription(1, ".", NostrFilterGroup::unwrapped(filter, maxLimit))) {}

    uint64_t sentCount() const {
        return sentEventsFull.size() + sentEventIdsFull.size();
    }

    // If scan is complete, returns true
    bool process(lmdb::txn &txn, const EventCallback &cb, uint64_t timeBudgetMicroseconds = MAX_U64, bool logMetrics = false) {
        return processImpl<false>(txn, cb, timeBudgetMicroseconds, logMetrics, nullptr, {});
    }

    bool processEphemeral(lmdb::txn &txn, const EventCallback &cb, EphemeralStore &store, const EphemeralEventCallback &ephemeralCb,
                          uint64_t timeBudgetMicroseconds = MAX_U64, bool logMetrics = false) {
        return processImpl<true>(txn, cb, timeBudgetMicroseconds, logMetrics, &store, ephemeralCb);
    }

  private:
    template<bool ephemeral>
    bool processImpl(lmdb::txn &txn, const EventCallback &cb, uint64_t timeBudgetMicroseconds, bool logMetrics,
                     EphemeralStore *ephemeralStore, const EphemeralEventCallback &ephemeralCb) {
        (void)ephemeralStore; // QueryPin owns the RAM snapshot used by this path.
        if constexpr (ephemeral) {
            if (!sub.ephemeralPin) throw herr("missing ephemeral query pin");
        }

        while (filterGroupIndex < sub.filterGroup.size()) {
            const auto &f = sub.filterGroup.filters[filterGroupIndex];

            if (!scanner) scanner = std::make_unique<DBScan>(f);

            uint64_t startTime = hoytech::curr_time_us();
            bool complete;
            bool prunedStale;

            do {
                complete = scanner->scan(txn, [&](uint64_t levId, std::string_view packedBuf){
                    if (f.limit == 0) return true;

                    // If this event came in after our query began, don't send it. It will be sent after the EOSE.
                    if (levId > sub.latestEventId) return false;

                    if constexpr (ephemeral) {
                        std::optional<PackedEventView> packed;
                        if (!packedBuf.empty()) {
                            packed.emplace(packedBuf);
                        } else {
                            auto view = env.lookup_Event(txn, levId);
                            if (!view) return false;
                            packed.emplace(view->buf);
                        }

                        const EventIdKey id = eventIdKey(*packed);
                        if (!persistentCandidateIds.insert(id).second) return false;

                        persistentCandidates.push_back({levId, packed->created_at(), id});
                        return persistentCandidates.size() >= f.limit;
                    } else {
                        if (sentEventsFull.find(levId) == sentEventsFull.end()) {
                            sentEventsFull.insert(levId);
                            cb(sub, levId);
                        }

                        sentEventsCurr.insert(levId);
                        return sentEventsCurr.size() >= f.limit;
                    }
                }, [&](uint64_t approxWork){
                    if (approxWork > lastWorkChecked + 2'000) {
                        lastWorkChecked = approxWork;
                        return hoytech::curr_time_us() - startTime > timeBudgetMicroseconds;
                    }
                    return false;
                });

                prunedStale = false;
                if constexpr (ephemeral) {
                    if (complete) {
                        const size_t before = persistentCandidates.size();
                        persistentCandidates.erase(std::remove_if(persistentCandidates.begin(), persistentCandidates.end(), [&](const auto &candidate){
                            std::string_view payload;
                            return !env.dbi_EventPayload.get(txn, lmdb::to_sv<uint64_t>(candidate.levId), payload);
                        }), persistentCandidates.end());

                        if (persistentCandidates.size() != before) {
                            persistentCandidateIds.clear();
                            for (const auto &candidate : persistentCandidates) persistentCandidateIds.insert(candidate.id);
                            prunedStale = persistentCandidates.size() < f.limit;
                            if (prunedStale) complete = false; // resume scan to backfill valid candidates
                        }
                    }
                }
            } while (prunedStale);

            if (complete) {
                if constexpr (ephemeral) {
                    auto ramCandidates = sub.ephemeralPin->query(filterGroupIndex, f, f.limit);
                    size_t persistentIndex = 0;
                    size_t ramIndex = 0;

                    auto deliverCandidate = [&](const EventIdKey &id, const auto &deliver){
                        if (!sentEventIdsCurr.insert(id).second) return;
                        if (sentEventIdsFull.insert(id).second) deliver();
                    };

                    while (sentEventIdsCurr.size() < f.limit &&
                           (persistentIndex < persistentCandidates.size() || ramIndex < ramCandidates.size())) {
                        bool useRam;
                        if (persistentIndex == persistentCandidates.size()) useRam = true;
                        else if (ramIndex == ramCandidates.size()) useRam = false;
                        else useRam = ramCandidates[ramIndex]->createdAt >= persistentCandidates[persistentIndex].createdAt;

                        if (useRam) {
                            const auto &entry = ramCandidates[ramIndex++];
                            if (hasEventDeletionTombstone(txn, entry->packed())) continue;
                            deliverCandidate(eventIdKey(entry->packed()), [&]{
                                ephemeralCb(sub, entry);
                            });
                        } else {
                            const auto &candidate = persistentCandidates[persistentIndex++];
                            deliverCandidate(candidate.id, [&]{
                                cb(sub, candidate.levId);
                            });
                        }
                    }
                }
            }

            currScanTime += hoytech::curr_time_us() - startTime;

            if (!complete) {
                currScanSaveRestores++;
                return false;
            }

            totalTime += currScanTime;
            totalWork += scanner->approxWork;

            if (logMetrics) {
                LI << "[" << sub.connId << "] REQ='" << sub.subId.sv() << "'"
                   << " scan=" << scanner->desc
                   << " indexOnly=" << scanner->indexOnly
                   << " time=" << currScanTime << "us"
                   << " saveRestores=" << currScanSaveRestores
                   << " recsFound=" << (ephemeral ? sentEventIdsCurr.size() : sentEventsCurr.size())
                   << " work=" << scanner->approxWork;
                ;
            }

            scanner.reset();
            filterGroupIndex++;
            if constexpr (ephemeral) {
                sentEventIdsCurr.clear();
                persistentCandidates.clear();
                persistentCandidateIds.clear();
            } else {
                sentEventsCurr.clear();
            }

            currScanTime = 0;
            currScanSaveRestores = 0;
        }

        if (logMetrics) {
            LI << "[" << sub.connId << "] REQ='" << sub.subId.sv() << "'"
               << " totalTime=" << totalTime << "us"
               << " totalWork=" << totalWork
               << " recsSent=" << sentCount()
            ;
        }

        return true;
    }
};


inline void foreachByFilter(lmdb::txn &txn, const tao::json::value &filter, const std::function<void(uint64_t)> &cb) {
    DBQuery query(filter);

    query.process(txn, [&](const auto &, uint64_t levId){
        cb(levId);
    });
}
