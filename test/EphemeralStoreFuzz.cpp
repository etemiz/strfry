#include "EphemeralStore.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <exception>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <tao/json.hpp>

namespace {

constexpr uint64_t unlimited = std::numeric_limits<uint64_t>::max();
constexpr size_t historyLimit = 96;
constexpr size_t maxLivePins = 3;
constexpr uint64_t maxPinAge = 48;
constexpr size_t maxJournalRecords = 96;

struct Tag {
    char name;
    std::string value;
};

struct TestRecord {
    uint64_t seq = 0;
    std::string id;
    std::string pubkey;
    uint64_t createdAt = 0;
    uint64_t kind = 0;
    std::vector<Tag> tags;
    std::string packed;
    std::string json;
    uint64_t chargedBytes = 0;
};

using RecordPtr = std::shared_ptr<const TestRecord>;
using Records = std::vector<RecordPtr>;

void rebuildPacked(TestRecord &record) {
    PackedEventTagBuilder tags;
    for (const auto &tag : record.tags) tags.add(tag.name, tag.value);
    PackedEventBuilder builder(record.id, record.pubkey, record.createdAt, record.kind, 0, tags);
    record.packed = builder.buf;
    record.chargedBytes = sizeof(EphemeralStore::Entry) + record.packed.size() + record.json.size();
}

std::string makeId(uint64_t serial) {
    std::string id(32, '\0');
    for (size_t i = 0; i < 8; i++) id[i] = static_cast<char>((serial >> (i * 8)) & 0xff);
    uint64_t x = serial ^ 0x9e3779b97f4a7c15ULL;
    for (size_t i = 8; i < id.size(); i++) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        id[i] = static_cast<char>(x & 0xff);
    }
    return id;
}

std::string makeTagHash(uint64_t serial, uint64_t salt) {
    return makeId(serial ^ (0xd1b54a32d192ed03ULL * (salt + 1)));
}

bool newestFirst(const RecordPtr &a, const RecordPtr &b) {
    return a->createdAt == b->createdAt ? a->seq > b->seq : a->createdAt > b->createdAt;
}

Records sortedNewest(Records records) {
    std::sort(records.begin(), records.end(), newestFirst);
    return records;
}

struct FilterSpec {
    std::string json;
    NostrFilter filter;

    explicit FilterSpec(std::string json)
        : json(std::move(json)), filter(tao::json::from_string(this->json), unlimited) {}
};

// Matching is delegated to NostrFilter, but candidate selection, cutoffs, ordering,
// limits, and the ID-query special case are all computed by this reference code.
Records referenceQuery(const Records &candidates, const NostrFilter &filter,
                       uint64_t cutoffSeq, uint64_t limit) {
    Records output;
    limit = std::min(limit, filter.limit);
    if (limit == 0 || cutoffSeq == 0 || filter.neverMatch) return output;

    if (filter.ids) {
        for (size_t i = 0; i < filter.ids->size(); i++) {
            const std::string wanted = filter.ids->at(i);
            for (const auto &record : candidates) {
                if (record->seq <= cutoffSeq && record->id == wanted &&
                    filter.doesMatch(PackedEventView(record->packed))) {
                    output.push_back(record);
                    break;
                }
            }
        }
        std::sort(output.begin(), output.end(), newestFirst);
        if (output.size() > limit) output.resize(limit);
        return output;
    }

    for (const auto &record : sortedNewest(candidates)) {
        if (output.size() >= limit) break;
        if (record->seq > cutoffSeq) continue;
        if (filter.doesMatch(PackedEventView(record->packed))) output.push_back(record);
    }
    return output;
}

struct ModelInsert {
    EphemeralStore::InsertStatus status;
    RecordPtr entry;
    Records evicted;
};

struct ReferenceModel {
    // Deliberately no ID, created_at, sequence, or pin-count indexes. Residents
    // are searched linearly and sorted afresh whenever ordered output is needed.
    Records residents;
    std::map<uint64_t, RecordPtr> publicationJournal;
    std::vector<uint64_t> pinCutoffs;
    uint64_t highWater = 0;
    uint64_t totalBytes = 0;

    RecordPtr findId(std::string_view id) const {
        for (const auto &record : residents) {
            if (record->id == id) return record;
        }
        return nullptr;
    }

    RecordPtr eraseSeq(uint64_t seq) {
        for (auto it = residents.begin(); it != residents.end(); ++it) {
            if ((*it)->seq == seq) {
                RecordPtr removed = *it;
                totalBytes -= removed->chargedBytes;
                residents.erase(it);
                return removed;
            }
        }
        throw std::runtime_error("reference model internal error: missing seq");
    }

    RecordPtr eraseOldestSeq() {
        auto oldest = std::min_element(residents.begin(), residents.end(), [](const auto &a, const auto &b) {
            return a->seq < b->seq;
        });
        return eraseSeq((*oldest)->seq);
    }

    ModelInsert insert(const TestRecord &event, uint64_t maxEvents, uint64_t maxBytes) {
        if (auto existing = findId(event.id)) return {EphemeralStore::InsertStatus::Duplicate, existing, {}};

        if (maxEvents == 0 || maxBytes == 0 || event.chargedBytes > maxBytes) {
            return {EphemeralStore::InsertStatus::TooLarge, nullptr, {}};
        }

        ModelInsert expected{EphemeralStore::InsertStatus::Inserted, nullptr, {}};
        while (!residents.empty() &&
               (residents.size() >= maxEvents || totalBytes > maxBytes - event.chargedBytes)) {
            expected.evicted.push_back(eraseOldestSeq());
        }

        auto record = std::make_shared<TestRecord>(event);
        record->seq = ++highWater;
        totalBytes += record->chargedBytes;
        residents.push_back(record);
        if (!pinCutoffs.empty()) publicationJournal[record->seq] = record;
        expected.entry = std::move(record);
        return expected;
    }

    RecordPtr remove(std::string_view id) {
        for (const auto &record : residents) {
            if (record->id == id) return eraseSeq(record->seq);
        }
        return nullptr;
    }

    Records expire(uint64_t now, uint64_t lifetime) {
        Records removed;
        if (now < lifetime) return removed;
        const uint64_t cutoff = now - lifetime;

        while (true) {
            auto oldest = residents.end();
            for (auto it = residents.begin(); it != residents.end(); ++it) {
                if ((*it)->createdAt > cutoff) continue;
                if (oldest == residents.end() || (*it)->createdAt < (*oldest)->createdAt ||
                    ((*it)->createdAt == (*oldest)->createdAt && (*it)->seq < (*oldest)->seq)) {
                    oldest = it;
                }
            }
            if (oldest == residents.end()) break;
            removed.push_back(eraseSeq((*oldest)->seq));
        }
        return removed;
    }

    Records enforceLimits(uint64_t maxEvents, uint64_t maxBytes) {
        Records removed;
        while (!residents.empty() && (residents.size() > maxEvents || totalBytes > maxBytes)) {
            removed.push_back(eraseOldestSeq());
        }
        return removed;
    }

    void addPin(uint64_t cutoff) {
        pinCutoffs.push_back(cutoff);
    }

    void releasePin(uint64_t cutoff) {
        auto it = std::find(pinCutoffs.begin(), pinCutoffs.end(), cutoff);
        if (it == pinCutoffs.end()) throw std::runtime_error("reference model internal error: missing pin");
        pinCutoffs.erase(it);

        if (pinCutoffs.empty()) {
            publicationJournal.clear();
            return;
        }

        const uint64_t earliest = *std::min_element(pinCutoffs.begin(), pinCutoffs.end());
        publicationJournal.erase(publicationJournal.begin(), publicationJournal.upper_bound(earliest));
    }

    Records replay(uint64_t afterSeq, uint64_t throughSeq) const {
        // A fresh sequence map merges the two independent model collections and
        // deduplicates records that are both resident and journaled.
        std::map<uint64_t, RecordPtr> ordered;
        auto add = [&](const RecordPtr &record) {
            if (record->seq > afterSeq && record->seq <= throughSeq) ordered[record->seq] = record;
        };
        for (const auto &record : residents) add(record);
        for (const auto &[seq, record] : publicationJournal) {
            (void)seq;
            add(record);
        }

        Records output;
        for (const auto &[seq, record] : ordered) {
            (void)seq;
            output.push_back(record);
        }
        return output;
    }
};

std::string recordDescription(const TestRecord &record) {
    std::ostringstream out;
    out << "{seq=" << record.seq << ",id=" << to_hex(record.id)
        << ",author=" << to_hex(record.pubkey) << ",created_at=" << record.createdAt
        << ",kind=" << record.kind << ",charged=" << record.chargedBytes
        << ",json=" << record.json << ",tags=[";
    for (const auto &tag : record.tags) {
        out << tag.name << ":" << to_hex(tag.value) << ";";
    }
    out << "]}";
    return out.str();
}

std::string expectedDescriptions(const Records &records) {
    std::ostringstream out;
    out << "[";
    for (const auto &record : records) out << recordDescription(*record) << ";";
    out << "]";
    return out.str();
}

std::string actualDescriptions(const std::vector<EphemeralStore::EntryPtr> &entries) {
    std::ostringstream out;
    out << "[";
    for (const auto &entry : entries) {
        if (!entry) {
            out << "null;";
            continue;
        }
        out << "{seq=" << entry->seq << ",id=" << to_hex(entry->packed().id())
            << ",author=" << to_hex(entry->packed().pubkey())
            << ",created_at=" << entry->createdAt << ",kind=" << entry->packed().kind()
            << ",charged=" << entry->chargedBytes << ",json=" << entry->jsonStr << "};";
    }
    out << "]";
    return out.str();
}

void require(bool condition, const std::string &message) {
    if (!condition) throw std::runtime_error(message);
}

void compareEntries(const Records &expected, const std::vector<EphemeralStore::EntryPtr> &actual,
                    const std::string &what) {
    bool equal = expected.size() == actual.size();
    if (equal) {
        for (size_t i = 0; i < expected.size(); i++) {
            const auto &e = expected[i];
            const auto &a = actual[i];
            if (!a || a->seq != e->seq || a->packedStr != e->packed || a->jsonStr != e->json ||
                a->createdAt != e->createdAt || a->chargedBytes != e->chargedBytes ||
                a->packed().id() != e->id || a->packed().pubkey() != e->pubkey ||
                a->packed().kind() != e->kind) {
                equal = false;
                break;
            }
        }
    }

    if (!equal) {
        throw std::runtime_error(what + "\nexpected IDs/seqs/full records=" + expectedDescriptions(expected) +
                                 "\nactual IDs/seqs/full records=" + actualDescriptions(actual));
    }
}

const char *statusName(EphemeralStore::InsertStatus status) {
    switch (status) {
        case EphemeralStore::InsertStatus::Inserted: return "Inserted";
        case EphemeralStore::InsertStatus::Duplicate: return "Duplicate";
        case EphemeralStore::InsertStatus::TooLarge: return "TooLarge";
        case EphemeralStore::InsertStatus::JournalFull: return "JournalFull";
        case EphemeralStore::InsertStatus::Backpressure: return "Backpressure";
    }
    return "unknown";
}

uint64_t envUint(const char *name, uint64_t defaultValue) {
    const char *value = std::getenv(name);
    if (!value || !*value) return defaultValue;
    std::string text(value);
    size_t consumed = 0;
    try {
        const unsigned long long parsed = std::stoull(text, &consumed, 10);
        if (consumed != text.size()) throw std::invalid_argument("trailing characters");
        return static_cast<uint64_t>(parsed);
    } catch (const std::exception &) {
        throw std::runtime_error(std::string("invalid ") + name + "=" + text);
    }
}

class Fuzzer {
  public:
    Fuzzer(uint64_t seed, uint64_t operations, uint64_t maxResident)
        : seed(seed), operations(operations), maxResident(maxResident), rng(seed),
          allFilter(tao::json::from_string("{}"), unlimited) {
        require(maxResident > 0 && maxResident <= 4096,
                "RAM_FUZZ_MAX_RESIDENT must be in the range 1..4096");
        fallback = makeEventForSerial(unlimited - 1);
        currentDescription = "initial state";
        verifyState();
        checkInvariants();
    }

    void run() {
        const auto started = std::chrono::steady_clock::now();
        for (currentOp = 1; currentOp <= operations; currentOp++) {
            executeRandomOperation();
            if (currentOp % 257 == 0) checkInvariants();
        }

        currentOp = operations + 1;
        while (!livePins.empty()) releasePin(livePins.size() - 1, true);

        currentDescription = "final drain: enforceLimits(maxEvents=0,maxBytes=0), then replay entire journal";
        auto expectedRemoved = model.enforceLimits(0, 0);
        const size_t actualRemoved = store.enforceLimits(0, 0);
        require(actualRemoved == expectedRemoved.size(),
                "final drain eviction count: expected=" + std::to_string(expectedRemoved.size()) +
                ",actual=" + std::to_string(actualRemoved));
        checkAbsent(expectedRemoved);
        require(model.publicationJournal.empty(), "reference journal not empty after final pin release");
        const auto actualReplay = store.replay(0, model.highWater);
        compareEntries({}, actualReplay, "journal was not drained after last pin and final resident drain");
        verifyState();
        checkInvariants();

        const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
        std::cout << "EphemeralStore fuzz PASS seed=" << seed << " ops=" << operations
                  << " maxResident=" << maxResident << " highWater=" << model.highWater
                  << " acceptedInserts=" << acceptedInserts << " residentDuplicates=" << residentDuplicates
                  << " evictedDuplicates=" << evictedDuplicates << " rejectedInserts=" << rejectedInserts
                  << " pinsCreated=" << pinsCreated << " pinReplays=" << pinReplays
                  << " elapsedSec=" << seconds << "\n";
    }

    uint64_t currentOp = 0;
    std::string currentDescription;

  private:
    struct LivePin {
        uint64_t id;
        uint64_t createdOp;
        uint64_t cutoff;
        std::shared_ptr<EphemeralStore::QueryPin> pin;
        Records snapshot;
    };

    uint64_t seed;
    uint64_t operations;
    uint64_t maxResident;
    std::mt19937_64 rng;
    EphemeralStore store;
    ReferenceModel model;
    NostrFilter allFilter;
    std::deque<TestRecord> history;
    std::vector<LivePin> livePins;
    TestRecord fallback;
    uint64_t eventSerial = 0;
    uint64_t nextPinId = 1;

    uint64_t acceptedInserts = 0;
    uint64_t residentDuplicates = 0;
    uint64_t evictedDuplicates = 0;
    uint64_t rejectedInserts = 0;
    uint64_t pinsCreated = 0;
    uint64_t pinReplays = 0;

    uint64_t random(uint64_t bound) {
        require(bound > 0, "internal fuzzer error: zero random bound");
        return rng() % bound;
    }

    TestRecord makeEventForSerial(uint64_t serial) {
        TestRecord event;
        event.id = makeId(serial);
        static const uint8_t authors[] = {0x00, 0x11, 0x22, 0x7f, 0xe1};
        event.pubkey = std::string(32, static_cast<char>(authors[random(sizeof(authors) / sizeof(authors[0]))]));

        switch (serial % 13) {
            case 0: event.createdAt = 0; break;
            case 1: event.createdAt = 1; break;
            case 2: event.createdAt = 1000; break;
            case 3: event.createdAt = 1; break;
            case 4: event.createdAt = 500; break;
            case 5:
            case 6:
            case 7: event.createdAt = 100; break;
            default: event.createdAt = (serial * 37) % 263; break;
        }

        event.kind = 20000 + (serial % 9);
        if (serial % 17 == 0) event.kind = 29999;
        if (serial % 19 == 0) event.kind = 20000;

        if (random(5) != 0) event.tags.push_back({'t', random(2) ? "news" : "tech"});
        if (random(2) == 0) event.tags.push_back({'e', makeTagHash(serial, 1)});
        if (random(2) == 0) event.tags.push_back({'p', makeTagHash(serial, 2)});
        if (random(7) == 0) event.tags.push_back({'t', random(2) ? "odd" : "even"});
        event.json = "{\"event\":" + std::to_string(serial) + ",\"pad\":\"" +
                     std::string(random(73), 'x') + "\"}";
        rebuildPacked(event);
        return event;
    }

    TestRecord makeUniqueEvent() {
        return makeEventForSerial(++eventSerial);
    }

    TestRecord makeDuplicateEvent(const TestRecord &original, bool changed) {
        if (!changed) {
            TestRecord copy = original;
            copy.seq = 0;
            return copy;
        }

        TestRecord duplicate = original;
        duplicate.seq = 0;
        duplicate.createdAt = (original.createdAt + 1 + random(251)) % 2049;
        if (duplicate.createdAt == original.createdAt) duplicate.createdAt++;
        duplicate.pubkey = std::string(32, static_cast<char>(original.pubkey[0] ^ 0x5a));
        duplicate.kind = original.kind == 20000 ? 29999 : original.kind - 1;
        duplicate.tags = {{'t', "replacement"}, {'e', makeTagHash(++eventSerial, 3)}};
        duplicate.json = "{\"replacement\":" + std::to_string(eventSerial) + ",\"pad\":\"" +
                         std::string(random(41), 'y') + "\"}";
        rebuildPacked(duplicate);
        return duplicate;
    }

    std::optional<TestRecord> pickEvictedEvent() {
        std::vector<const TestRecord *> candidates;
        for (const auto &event : history) {
            if (!model.findId(event.id)) candidates.push_back(&event);
        }
        if (candidates.empty()) return std::nullopt;
        return *candidates[random(candidates.size())];
    }

    void remember(const TestRecord &event) {
        history.push_back(event);
        while (history.size() > historyLimit) history.pop_front();
    }

    std::pair<uint64_t, uint64_t> insertionLimits(const TestRecord &event) {
        uint64_t countCap = maxResident;
        switch (random(5)) {
            case 0: countCap = 0; break;
            case 1: countCap = 1; break;
            case 2: countCap = 1 + random(maxResident); break;
            default: break;
        }

        const uint64_t eventBytes = event.chargedBytes;
        switch (random(11)) {
            case 0: return {countCap, 0};
            case 1: return {countCap, eventBytes - 1};
            case 2: return {countCap, eventBytes};
            case 3: return {countCap, model.totalBytes + eventBytes};
            case 4: return {countCap, model.totalBytes + eventBytes - 1};
            case 5: return {1, eventBytes};
            case 6: return {countCap, random(model.totalBytes + eventBytes + 1)};
            case 7: {
                auto byNewestSeq = model.residents;
                std::sort(byNewestSeq.begin(), byNewestSeq.end(), [](const auto &a, const auto &b) {
                    return a->seq > b->seq;
                });
                const size_t keep = random(byNewestSeq.size() + 1);
                uint64_t bytes = eventBytes;
                for (size_t i = 0; i < keep; i++) bytes += byNewestSeq[i]->chargedBytes;
                return {countCap, bytes};
            }
            default: return {countCap, unlimited};
        }
    }

    uint64_t chooseLimit() {
        switch (random(6)) {
            case 0: return 0;
            case 1: return 1;
            case 2: return 2;
            case 3: return unlimited;
            default: return random(18);
        }
    }

    uint64_t chooseCutoff() {
        switch (random(6)) {
            case 0: return 0;
            case 1: return 1;
            case 2: return model.highWater;
            case 3: return model.highWater + 1;
            default: return random(model.highWater + 2);
        }
    }

    uint64_t chooseThrough(uint64_t cutoff) {
        switch (random(6)) {
            case 0: return 0;
            case 1: return cutoff;
            case 2: return model.highWater;
            case 3: return model.highWater + 2;
            default: return random(model.highWater + 2);
        }
    }

    const TestRecord &pickRecord(const Records &records) {
        if (!records.empty()) return *records[random(records.size())];
        if (!history.empty()) return history[random(history.size())];
        return fallback;
    }

    static std::string joinFields(std::vector<std::string> fields) {
        std::string json = "{";
        for (size_t i = 0; i < fields.size(); i++) {
            if (i) json += ",";
            json += fields[i];
        }
        return json + "}";
    }

    FilterSpec makeQueryFilter(const Records &candidates) {
        std::vector<std::string> fields;
        const auto &sample = pickRecord(candidates);
        const uint64_t type = random(12);

        if (type == 1 || type == 2 || type == 9) {
            std::string ids = "\"ids\":[";
            const size_t count = type == 1 ? 1 : 2 + random(2);
            for (size_t i = 0; i < count; i++) {
                if (i) ids += ",";
                const auto &record = pickRecord(candidates);
                ids += "\"" + to_hex(record.id) + "\"";
            }
            if (type == 2) ids += ",\"" + to_hex(fallback.id) + "\"";
            ids += "]";
            fields.push_back(std::move(ids));
            if (type == 9) {
                fields.push_back("\"authors\":[\"" + to_hex(sample.pubkey) + "\"]");
                fields.push_back("\"kinds\":[" + std::to_string(sample.kind) + "]");
            }
        } else if (type == 3) {
            fields.push_back("\"authors\":[\"" + to_hex(sample.pubkey) + "\",\"" +
                             to_hex(fallback.pubkey) + "\"]");
        } else if (type == 4) {
            fields.push_back("\"kinds\":[" + std::to_string(sample.kind) + "," +
                             std::to_string(20000 + random(9)) + "]");
        } else if (type == 5) {
            fields.push_back(random(2) ? "\"#t\":[\"news\"]" : "\"#t\":[\"tech\",\"odd\"]");
        } else if (type == 6) {
            const char tagName = random(2) ? 'e' : 'p';
            const TestRecord *tagged = &sample;
            for (const auto &record : candidates) {
                for (const auto &tag : record->tags) {
                    if (tag.name == tagName) tagged = &*record;
                }
            }
            std::string value = makeTagHash(eventSerial + 1, 9);
            for (const auto &tag : tagged->tags) {
                if (tag.name == tagName) value = tag.value;
            }
            fields.push_back(std::string("\"#") + tagName + "\":[\"" + to_hex(value) + "\"]");
        } else if (type == 7) {
            fields.push_back("\"since\":" + std::to_string(sample.createdAt));
            fields.push_back("\"until\":" + std::to_string(sample.createdAt + random(2)));
        } else if (type == 8) {
            fields.push_back("\"authors\":[\"" + to_hex(sample.pubkey) + "\"]");
            fields.push_back("\"kinds\":[" + std::to_string(sample.kind) + "]");
            fields.push_back("\"#t\":[\"news\",\"tech\",\"odd\",\"even\"]");
            fields.push_back("\"since\":" + std::to_string(sample.createdAt ? sample.createdAt - 1 : 0));
            fields.push_back("\"until\":" + std::to_string(sample.createdAt + 1));
        } else if (type == 10) {
            fields.push_back(random(2) ? "\"ids\":[]" : "\"authors\":[]");
        } else if (type == 11) {
            fields.push_back("\"#t\":[]");
        }

        if (random(4) == 0) {
            const uint64_t filterLimit = random(3) == 0 ? random(4) : random(2);
            fields.push_back("\"limit\":" + std::to_string(filterLimit));
        }
        return FilterSpec(joinFields(std::move(fields)));
    }

    void checkAbsent(const Records &removed) {
        for (const auto &record : removed) {
            require(!store.contains(record->id), "evicted/removed ID is still contained: id=" + to_hex(record->id) +
                    ",expected seq=" + std::to_string(record->seq));
            auto found = store.lookup(record->id);
            require(!found, "evicted/removed lookup returned seq=" +
                    (found ? std::to_string(found->seq) : std::string("null")) + ",expected=null,id=" + to_hex(record->id));
        }
    }

    void checkInvariants() {
        require(store.validateInvariants(), "validateInvariants returned false");
    }

    void verifyState() {
        require(store.highWaterMark() == model.highWater,
                "highwater mismatch: expected=" + std::to_string(model.highWater) +
                ",actual=" + std::to_string(store.highWaterMark()));
        require(store.size() == model.residents.size(),
                "resident count mismatch: expected=" + std::to_string(model.residents.size()) +
                ",actual=" + std::to_string(store.size()));
        require(store.bytes() == model.totalBytes,
                "resident bytes mismatch: expected=" + std::to_string(model.totalBytes) +
                ",actual=" + std::to_string(store.bytes()));

        const auto expectedResidents = referenceQuery(model.residents, allFilter, model.highWater, unlimited);
        compareEntries(expectedResidents, store.query(allFilter, model.highWater, unlimited),
                       "full resident query mismatch");
        compareEntries(model.replay(0, model.highWater), store.replay(0, model.highWater),
                       "full resident+journal replay mismatch");

        for (const auto &record : model.residents) {
            require(store.contains(record->id), "resident contains=false: id=" + to_hex(record->id));
            std::vector<EphemeralStore::EntryPtr> actual{store.lookup(record->id)};
            compareEntries({record}, actual, "resident lookup mismatch");
        }
    }

    void applyInsert(const TestRecord &event, uint64_t maxEvents, uint64_t maxBytes,
                     const std::string &operation) {
        currentDescription = operation + ",event=" + recordDescription(event) +
                             ",maxEvents=" + std::to_string(maxEvents) + ",maxBytes=" + std::to_string(maxBytes);
        auto expected = model.insert(event, maxEvents, maxBytes);
        auto actual = store.insert(event.packed, event.json, maxEvents, maxBytes);

        require(actual.status == expected.status,
                std::string("insert status mismatch: expected=") + statusName(expected.status) +
                ",actual=" + statusName(actual.status));
        require(actual.evictedCount == expected.evicted.size(),
                "insert eviction count mismatch: expected=" + std::to_string(expected.evicted.size()) +
                ",actual=" + std::to_string(actual.evictedCount));
        if (expected.entry) {
            compareEntries({expected.entry}, {actual.entry}, "insert returned entry mismatch");
        } else {
            require(!actual.entry, "rejected insert returned a non-null entry");
        }

        checkAbsent(expected.evicted);
        if (expected.status == EphemeralStore::InsertStatus::Inserted) {
            acceptedInserts++;
            remember(event);
        } else if (expected.status == EphemeralStore::InsertStatus::TooLarge) {
            rejectedInserts++;
        }
        verifyState();
    }

    void insertUnique() {
        auto event = makeUniqueEvent();
        const auto [countCap, byteCap] = insertionLimits(event);
        applyInsert(event, countCap, byteCap, "unique insert");
    }

    void insertResidentDuplicate() {
        if (model.residents.empty()) return insertUnique();
        const auto original = model.residents[random(model.residents.size())];
        auto event = makeDuplicateEvent(*original, random(2) == 0);
        residentDuplicates++;
        applyInsert(event, random(2) ? 0 : 1, random(2) ? 0 : event.chargedBytes - 1,
                    "resident duplicate insert (limits must be ignored),originalSeq=" + std::to_string(original->seq));
    }

    void insertEvictedDuplicate() {
        auto original = pickEvictedEvent();
        if (!original) return insertUnique();
        auto event = makeDuplicateEvent(*original, random(2) == 0);
        const auto [countCap, byteCap] = insertionLimits(event);
        evictedDuplicates++;
        applyInsert(event, countCap, byteCap, "evicted duplicate insert (must be new if accepted)");
    }

    void remove() {
        std::string id;
        std::string source;
        if (!model.residents.empty() && random(4) != 0) {
            const auto record = model.residents[random(model.residents.size())];
            id = record->id;
            source = "resident";
        } else if (auto event = pickEvictedEvent()) {
            id = event->id;
            source = "evicted";
        } else {
            id = fallback.id;
            source = "unknown";
        }

        currentDescription = "remove " + source + ",id=" + to_hex(id);
        auto expected = model.remove(id);
        const bool actual = store.remove(id);
        require(actual == static_cast<bool>(expected),
                std::string("remove result mismatch: expected=") + (expected ? "true" : "false") +
                ",actual=" + (actual ? "true" : "false"));
        if (expected) checkAbsent({expected});
        verifyState();
    }

    void expire() {
        uint64_t now = random(2) ? random(1200) : 0;
        uint64_t lifetime = random(5) == 0 ? 0 : random(100);
        if (!model.residents.empty() && random(2) == 0) {
            const auto record = model.residents[random(model.residents.size())];
            lifetime = random(3) == 0 ? 0 : random(30);
            now = record->createdAt + lifetime;
        }
        if (random(8) == 0) lifetime = now + 1 + random(10); // underflow guard

        currentDescription = "expire(now=" + std::to_string(now) + ",lifetime=" + std::to_string(lifetime) + ")";
        auto expected = model.expire(now, lifetime);
        const size_t actual = store.expire(now, lifetime);
        require(actual == expected.size(), "expire count mismatch: expected=" + std::to_string(expected.size()) +
                ",actual=" + std::to_string(actual));
        checkAbsent(expected);
        verifyState();
    }

    void enforceLimits() {
        uint64_t maxEvents = unlimited;
        switch (random(6)) {
            case 0: maxEvents = 0; break;
            case 1: maxEvents = 1; break;
            case 2: maxEvents = model.residents.size(); break;
            case 3: maxEvents = random(maxResident + 1); break;
            default: break;
        }

        uint64_t maxBytes = unlimited;
        switch (random(7)) {
            case 0: maxBytes = 0; break;
            case 1: maxBytes = model.totalBytes; break;
            case 2: maxBytes = model.totalBytes ? model.totalBytes - 1 : 0; break;
            case 3: maxBytes = random(model.totalBytes + 1); break;
            default: break;
        }

        currentDescription = "enforceLimits(maxEvents=" + std::to_string(maxEvents) +
                             ",maxBytes=" + std::to_string(maxBytes) + ")";
        auto expected = model.enforceLimits(maxEvents, maxBytes);
        const size_t actual = store.enforceLimits(maxEvents, maxBytes);
        require(actual == expected.size(), "enforceLimits eviction count mismatch: expected=" +
                std::to_string(expected.size()) + ",actual=" + std::to_string(actual));
        checkAbsent(expected);
        verifyState();
    }

    void residentQuery() {
        auto filter = makeQueryFilter(model.residents);
        const uint64_t cutoff = chooseCutoff();
        const uint64_t limit = chooseLimit();
        currentDescription = "resident query(filter=" + filter.json + ",cutoffSeq=" + std::to_string(cutoff) +
                             ",limit=" + std::to_string(limit) + ")";
        auto expected = referenceQuery(model.residents, filter.filter, cutoff, limit);
        compareEntries(expected, store.query(filter.filter, cutoff, limit), "resident filtered query mismatch");
        verifyState();
    }

    void createPin() {
        if (livePins.size() >= maxLivePins) return releasePin(random(livePins.size()), false);
        const uint64_t id = nextPinId++;
        const uint64_t cutoff = model.highWater;
        currentDescription = "pin create,id=" + std::to_string(id) + ",expectedCutoff=" + std::to_string(cutoff);
        auto pin = store.pin();
        require(pin->cutoffSeq == cutoff, "pin cutoff mismatch: expected=" + std::to_string(cutoff) +
                ",actual=" + std::to_string(pin->cutoffSeq));
        auto expectedSnapshot = sortedNewest(model.residents);
        compareEntries(expectedSnapshot, pin->snapshot, "pin initial snapshot mismatch");

        model.addPin(cutoff);
        livePins.push_back({id, currentOp, cutoff, std::move(pin), std::move(expectedSnapshot)});
        pinsCreated++;
        verifyState();
    }

    void queryPin() {
        if (livePins.empty()) return createPin();
        const size_t index = random(livePins.size());
        auto &live = livePins[index];
        auto filter = makeQueryFilter(live.snapshot);
        const uint64_t limit = chooseLimit();
        currentDescription = "pin query,pinId=" + std::to_string(live.id) + ",cutoff=" + std::to_string(live.cutoff) +
                             ",filter=" + filter.json + ",limit=" + std::to_string(limit);
        auto expected = referenceQuery(live.snapshot, filter.filter, unlimited, limit);
        compareEntries(expected, live.pin->query(filter.filter, limit), "pinned snapshot query mismatch");
        verifyState();
    }

    void replayPin() {
        if (livePins.empty()) return createPin();
        const size_t index = random(livePins.size());
        auto &live = livePins[index];
        const uint64_t through = chooseThrough(live.cutoff);
        currentDescription = "pin replay,pinId=" + std::to_string(live.id) + ",afterSeq=" +
                             std::to_string(live.cutoff) + ",throughSeq=" + std::to_string(through);
        auto expected = model.replay(live.cutoff, through);
        compareEntries(expected, store.replay(live.pin, through), "pinned replay mismatch");
        pinReplays++;
        verifyState();
    }

    void replayRaw() {
        const uint64_t after = chooseCutoff();
        const uint64_t through = chooseThrough(after);
        currentDescription = "raw replay(afterSeq=" + std::to_string(after) + ",throughSeq=" +
                             std::to_string(through) + ")";
        auto expected = model.replay(after, through);
        compareEntries(expected, store.replay(after, through), "raw replay mismatch");
        verifyState();
    }

    void releasePin(size_t index, bool finalCleanup) {
        require(index < livePins.size(), "internal fuzzer error: bad pin index");
        const uint64_t id = livePins[index].id;
        const uint64_t cutoff = livePins[index].cutoff;
        currentDescription = std::string(finalCleanup ? "final " : "") + "pin release,pinId=" + std::to_string(id) +
                             ",cutoff=" + std::to_string(cutoff) + ",livePinsBefore=" + std::to_string(livePins.size());
        livePins[index].pin.reset();
        model.releasePin(cutoff);
        livePins.erase(livePins.begin() + index);
        verifyState();
        checkInvariants();
    }

    std::optional<size_t> forcedPinRelease() {
        if (livePins.empty()) return std::nullopt;
        if (model.publicationJournal.size() >= maxJournalRecords) {
            size_t selected = 0;
            for (size_t i = 1; i < livePins.size(); i++) {
                if (livePins[i].cutoff < livePins[selected].cutoff) selected = i;
            }
            return selected;
        }
        for (size_t i = 0; i < livePins.size(); i++) {
            if (currentOp - livePins[i].createdOp >= maxPinAge) return i;
        }
        return std::nullopt;
    }

    void reacceptABA() {
        auto a = makeUniqueEvent();
        auto b = makeUniqueEvent();
        const std::string operation = "A->B->A cap1 reaccept,A=" + recordDescription(a) + ",B=" + recordDescription(b);
        applyInsert(a, 1, unlimited, operation + ",step=insert-A");
        const uint64_t firstSeq = model.highWater;
        applyInsert(b, 1, unlimited, operation + ",step=insert-B-evicts-A");
        const uint64_t secondSeq = model.highWater;
        require(secondSeq == firstSeq + 1, "internal ABA sequence setup error");
        applyInsert(a, 1, unlimited, operation + ",step=reinsert-evicted-A");
        require(model.highWater == secondSeq + 1, "ABA reaccept did not receive a new sequence in reference model");
        require(!model.findId(b.id), "ABA reference still contains B");
        const auto newestA = model.findId(a.id);
        require(newestA && newestA->seq == model.highWater, "ABA reference did not retain newest A");
    }

    void executeRandomOperation() {
        if (auto forced = forcedPinRelease()) return releasePin(*forced, false);

        const uint64_t choice = random(100);
        if (choice < 25) insertUnique();
        else if (choice < 34) insertResidentDuplicate();
        else if (choice < 43) insertEvictedDuplicate();
        else if (choice < 50) remove();
        else if (choice < 57) expire();
        else if (choice < 65) enforceLimits();
        else if (choice < 75) residentQuery();
        else if (choice < 80) createPin();
        else if (choice < 85) queryPin();
        else if (choice < 90) replayPin();
        else if (choice < 95) replayRaw();
        else if (choice < 98) {
            if (livePins.empty()) createPin();
            else releasePin(random(livePins.size()), false);
        } else reacceptABA();
    }
};

} // namespace

int main() {
    uint64_t seed = 1;
    uint64_t operations = 100000;
    Fuzzer *fuzzer = nullptr;
    try {
        seed = envUint("RAM_FUZZ_SEED", 1);
        operations = envUint("RAM_FUZZ_OPS", 100000);
        const uint64_t maxResident = envUint("RAM_FUZZ_MAX_RESIDENT", 12);
        Fuzzer instance(seed, operations, maxResident);
        fuzzer = &instance;
        instance.run();
        return EXIT_SUCCESS;
    } catch (const std::exception &e) {
        std::cerr << "EphemeralStore fuzz FAILURE seed=" << seed;
        if (fuzzer) {
            std::cerr << ",op=" << fuzzer->currentOp << "\noperation=" << fuzzer->currentDescription;
        }
        std::cerr << "\n" << e.what() << "\n";
        return EXIT_FAILURE;
    } catch (...) {
        std::cerr << "EphemeralStore fuzz FAILURE seed=" << seed;
        if (fuzzer) std::cerr << ",op=" << fuzzer->currentOp << "\noperation=" << fuzzer->currentDescription;
        std::cerr << "\nunknown exception\n";
        return EXIT_FAILURE;
    }
}
