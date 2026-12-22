#include "EphemeralStore.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <limits>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <tao/json.hpp>

namespace {

constexpr uint64_t unlimited = std::numeric_limits<uint64_t>::max();

void check(bool condition, const char *expression, int line) {
    if (!condition) throw std::runtime_error("line " + std::to_string(line) + ": CHECK(" + expression + ") failed");
}

#define CHECK(condition) check(static_cast<bool>(condition), #condition, __LINE__)

struct TestEvent {
    std::string packed;
    std::string json;
    std::string id;
    std::string pubkey;
};

TestEvent makeEvent(uint64_t number, uint64_t createdAt, uint64_t kind = 20'000, uint8_t author = 0,
                    const std::vector<std::pair<char, std::string>> &tags = {}, std::string json = {}) {
    std::string id(32, '\0');
    for (size_t i = 0; i < 8; i++) id[i] = static_cast<char>((number >> (i * 8)) & 0xFF);
    std::string pubkey(32, static_cast<char>(author));

    PackedEventTagBuilder tagBuilder;
    for (const auto &[name, value] : tags) tagBuilder.add(name, value);

    PackedEventBuilder builder(id, pubkey, createdAt, kind, 0, tagBuilder);
    if (json.empty()) json = "{\"event\":" + std::to_string(number) + "}";
    return {builder.buf, std::move(json), std::move(id), std::move(pubkey)};
}

NostrFilter makeFilter(const std::string &json) {
    return NostrFilter(tao::json::from_string(json), unlimited);
}

NostrFilterGroup makeFilterGroup(const std::string &json) {
    return NostrFilterGroup::unwrapped(tao::json::from_string(json), unlimited);
}

std::string bytes32(uint8_t value) {
    return std::string(32, static_cast<char>(value));
}

uint64_t chargedBytes(const TestEvent &event) {
    return sizeof(EphemeralStore::Entry) + event.packed.size() + event.json.size();
}

EphemeralStore::EntryPtr add(EphemeralStore &store, const TestEvent &event,
                             uint64_t maxEvents = unlimited, uint64_t maxBytes = unlimited) {
    auto result = store.insert(event.packed, event.json, maxEvents, maxBytes);
    CHECK(result.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(result.entry != nullptr);
    return result.entry;
}

void expectSeqs(const std::vector<EphemeralStore::EntryPtr> &entries, std::initializer_list<uint64_t> expected) {
    CHECK(entries.size() == expected.size());
    size_t i = 0;
    for (const uint64_t seq : expected) {
        CHECK(entries[i]->seq == seq);
        i++;
    }
}

void testKindBoundaries() {
    EphemeralStore store;
    CHECK(store.highWaterMark() == 0);
    CHECK(store.size() == 0);
    CHECK(store.bytes() == 0);
    CHECK(store.validateInvariants());

    for (const uint64_t kind : {uint64_t(0), uint64_t(1), uint64_t(19'999), uint64_t(30'000), uint64_t(30'001)}) {
        auto event = makeEvent(100 + kind, 10, kind);
        bool threw = false;
        try {
            store.insert(event.packed, event.json, unlimited, unlimited);
        } catch (const std::exception &) {
            threw = true;
        }
        CHECK(threw);
    }
    CHECK(store.highWaterMark() == 0);
    CHECK(store.size() == 0);

    auto lower = makeEvent(1, 10, 20'000);
    auto upper = makeEvent(2, 20, 29'999);
    auto lowerResult = store.insert(lower.packed, lower.json, unlimited, unlimited);
    auto upperResult = store.insert(upper.packed, upper.json, unlimited, unlimited);
    CHECK(lowerResult.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(upperResult.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(lowerResult.entry->seq == 1);
    CHECK(upperResult.entry->seq == 2);
    CHECK(store.highWaterMark() == 2);
    CHECK(store.bytes() == chargedBytes(lower) + chargedBytes(upper));
    CHECK(store.validateInvariants());
}

void testDuplicateOwnershipAndNoRefresh() {
    static_assert(std::is_const_v<decltype(EphemeralStore::Entry::seq)>);
    static_assert(std::is_const_v<decltype(EphemeralStore::Entry::packedStr)>);
    static_assert(std::is_const_v<decltype(EphemeralStore::Entry::jsonStr)>);

    EphemeralStore store;
    auto event = makeEvent(1, 10, 20'000, 0x11);
    const std::string originalPacked = event.packed;
    const std::string originalJson = event.json;
    auto original = add(store, event, 1, chargedBytes(event));
    const uint64_t originalBytes = store.bytes();

    event.packed[0] ^= 1;
    event.json = "caller mutation";
    CHECK(store.contains(original->packed().id()));
    CHECK(original->packedStr == originalPacked);
    CHECK(original->jsonStr == originalJson);

    // Same ID, but different created_at and JSON: neither may replace the original.
    auto changed = makeEvent(1, 999, 20'000, 0x22, {}, "replacement JSON");
    auto duplicate = store.insert(changed.packed, changed.json, 1, originalBytes);
    CHECK(duplicate.status == EphemeralStore::InsertStatus::Duplicate);
    CHECK(duplicate.entry == original);
    CHECK(duplicate.evictedCount == 0);
    CHECK(duplicate.entry->createdAt == 10);
    CHECK(duplicate.entry->jsonStr == originalJson);
    CHECK(store.highWaterMark() == 1);
    CHECK(store.bytes() == originalBytes);
    CHECK(store.size() == 1);

    // Exact TTL boundary proves that the duplicate did not refresh created_at.
    CHECK(store.expire(20, 10) == 1);
    CHECK(store.size() == 0);
    CHECK(store.bytes() == 0);
    CHECK(store.highWaterMark() == 1);
    CHECK(original->createdAt == 10);
    CHECK(store.validateInvariants());
}

void testLookupRemoveAndSequenceReuse() {
    EphemeralStore store;
    auto event = makeEvent(7, 100);
    auto first = add(store, event);

    CHECK(store.contains(event.id));
    CHECK(store.lookup(event.id) == first);
    CHECK(!store.contains(bytes32(0x55)));
    CHECK(store.lookup(bytes32(0x55)) == nullptr);
    CHECK(store.remove(event.id));
    CHECK(!store.remove(event.id));
    CHECK(!store.contains(event.id));
    CHECK(store.lookup(event.id) == nullptr);
    CHECK(store.highWaterMark() == 1);
    CHECK(store.bytes() == 0);

    auto second = add(store, event);
    CHECK(second->seq == 2);
    CHECK(store.highWaterMark() == 2);
    CHECK(store.validateInvariants());
}

void testCreatedOrderingCutoffAndReplay() {
    EphemeralStore store;
    add(store, makeEvent(1, 100));
    add(store, makeEvent(2, 300));
    add(store, makeEvent(3, 200));
    add(store, makeEvent(4, 200));
    auto filter = makeFilter("{}");

    expectSeqs(store.query(filter, 4, unlimited), {2, 4, 3, 1});
    expectSeqs(store.query(filter, 3, unlimited), {2, 3, 1});
    expectSeqs(store.query(filter, 4, 2), {2, 4});
    CHECK(store.query(filter, 0, unlimited).empty());
    CHECK(store.query(filter, 4, 0).empty());

    expectSeqs(store.replay(0, 4), {1, 2, 3, 4});
    expectSeqs(store.replay(1, 3), {2, 3});
    expectSeqs(store.replay(2, 2), {});
    expectSeqs(store.replay(3, 2), {});
    expectSeqs(store.replay(4, unlimited), {});
    CHECK(store.validateInvariants());
}

void testFiltersAndLimits() {
    EphemeralStore store;
    const std::string ex = bytes32(0xE1);
    const std::string eq = bytes32(0xE2);
    const std::string py = bytes32(0xF1);
    const std::string pz = bytes32(0xF2);

    auto event1 = makeEvent(1, 100, 20'000, 0x11, {{'e', ex}, {'p', py}, {'t', "news"}});
    auto event2 = makeEvent(2, 200, 20'001, 0x22, {{'e', ex}, {'p', pz}, {'t', "tech"}});
    auto event3 = makeEvent(3, 300, 20'002, 0x11, {{'e', eq}, {'t', "news"}});
    add(store, event1);
    add(store, event2);
    add(store, event3);
    auto queryPin = store.pin();
    CHECK(queryPin->cutoffSeq == 3);
    expectSeqs(queryPin->snapshot, {3, 2, 1});

    const std::string id1 = to_hex(event1.id);
    const std::string id2 = to_hex(event2.id);
    const std::string id3 = to_hex(event3.id);
    const std::string author1 = to_hex(event1.pubkey);
    const std::string author2 = to_hex(event2.pubkey);
    const std::string exHex = to_hex(ex);
    const std::string pyHex = to_hex(py);

    auto ids = makeFilter("{\"ids\":[\"" + id1 + "\",\"" + id3 + "\"]}");
    expectSeqs(store.query(ids, 3, unlimited), {3, 1});
    expectSeqs(store.query(ids, 1, unlimited), {1});

    auto idsFullMatch = makeFilter("{\"ids\":[\"" + id1 + "\",\"" + id2 + "\"],\"authors\":[\"" + author1 + "\"]}");
    expectSeqs(store.query(idsFullMatch, 3, unlimited), {1});
    auto idsKindMismatch = makeFilter("{\"ids\":[\"" + id1 + "\"],\"kinds\":[20001]}");
    CHECK(store.query(idsKindMismatch, 3, unlimited).empty());

    auto authors = makeFilter("{\"authors\":[\"" + author1 + "\"]}");
    expectSeqs(store.query(authors, 3, unlimited), {3, 1});
    auto otherAuthor = makeFilter("{\"authors\":[\"" + author2 + "\"]}");
    expectSeqs(store.query(otherAuthor, 3, unlimited), {2});

    auto kinds = makeFilter("{\"kinds\":[20000,20002]}");
    expectSeqs(store.query(kinds, 3, unlimited), {3, 1});
    auto eTags = makeFilter("{\"#e\":[\"" + exHex + "\"]}");
    expectSeqs(store.query(eTags, 3, unlimited), {2, 1});
    auto pTags = makeFilter("{\"#p\":[\"" + pyHex + "\"]}");
    expectSeqs(store.query(pTags, 3, unlimited), {1});
    auto tTags = makeFilter("{\"#t\":[\"news\"]}");
    expectSeqs(store.query(tTags, 3, unlimited), {3, 1});

    auto combined = makeFilter("{\"authors\":[\"" + author1 + "\"],\"kinds\":[20000,20001,20002],"
                               "\"#t\":[\"news\"],\"since\":100,\"until\":250}");
    expectSeqs(store.query(combined, 3, unlimited), {1});

    auto inclusiveTimes = makeFilter("{\"since\":100,\"until\":200}");
    expectSeqs(store.query(inclusiveTimes, 3, unlimited), {2, 1});
    auto interiorTimes = makeFilter("{\"since\":101,\"until\":299}");
    expectSeqs(store.query(interiorTimes, 3, unlimited), {2});

    auto all = makeFilter("{}");
    expectSeqs(store.query(all, 3, 2), {3, 2});
    auto filterLimit = makeFilter("{\"limit\":1}");
    expectSeqs(store.query(filterLimit, 3, unlimited), {3});
    auto explicitSmallerLimit = makeFilter("{\"limit\":2}");
    expectSeqs(store.query(explicitSmallerLimit, 3, 1), {3});
    CHECK(store.query(all, 3, 0).empty());
    CHECK(store.query(makeFilter("{\"ids\":[]}"), 3, unlimited).empty());

    // QueryPin exposes the same filtering and newest-first semantics over its snapshot.
    expectSeqs(queryPin->query(ids, unlimited), {3, 1});
    expectSeqs(queryPin->query(idsFullMatch, unlimited), {1});
    CHECK(queryPin->query(idsKindMismatch, unlimited).empty());
    expectSeqs(queryPin->query(authors, unlimited), {3, 1});
    expectSeqs(queryPin->query(otherAuthor, unlimited), {2});
    expectSeqs(queryPin->query(kinds, unlimited), {3, 1});
    expectSeqs(queryPin->query(eTags, unlimited), {2, 1});
    expectSeqs(queryPin->query(pTags, unlimited), {1});
    expectSeqs(queryPin->query(tTags, unlimited), {3, 1});
    expectSeqs(queryPin->query(combined, unlimited), {1});
    expectSeqs(queryPin->query(inclusiveTimes, unlimited), {2, 1});
    expectSeqs(queryPin->query(interiorTimes, unlimited), {2});
    expectSeqs(queryPin->query(all, 2), {3, 2});
    expectSeqs(queryPin->query(filterLimit, unlimited), {3});
    expectSeqs(queryPin->query(explicitSmallerLimit, 1), {3});
    CHECK(queryPin->query(all, 0).empty());
    CHECK(queryPin->query(makeFilter("{\"ids\":[]}"), unlimited).empty());
    queryPin.reset();
    CHECK(store.validateInvariants());
}

void testExpiryBoundariesAndUnderflow() {
    EphemeralStore store;
    auto event50 = makeEvent(1, 50);
    auto event51 = makeEvent(2, 51);
    auto event100 = makeEvent(3, 100);
    add(store, event50);
    add(store, event51);
    add(store, event100);

    CHECK(store.expire(100, 50) == 1);
    CHECK(!store.contains(event50.id));
    CHECK(store.contains(event51.id));
    CHECK(store.bytes() == chargedBytes(event51) + chargedBytes(event100));
    CHECK(store.expire(100, 49) == 1);
    CHECK(!store.contains(event51.id));
    CHECK(store.expire(99, 0) == 0);
    CHECK(store.expire(100, 0) == 1);
    CHECK(store.size() == 0);
    CHECK(store.highWaterMark() == 3);

    auto old = makeEvent(4, 1);
    add(store, old);
    CHECK(store.expire(10, 20) == 0);
    CHECK(store.contains(old.id));

    EphemeralStore zeroStore;
    auto zero = makeEvent(5, 0);
    add(zeroStore, zero);
    CHECK(zeroStore.expire(10, 20) == 0);
    CHECK(zeroStore.contains(zero.id));
    CHECK(zeroStore.expire(20, 20) == 1);
    CHECK(!zeroStore.contains(zero.id));
    CHECK(store.validateInvariants());
    CHECK(zeroStore.validateInvariants());
}

void testOldestSequenceEviction() {
    EphemeralStore store;
    auto first = makeEvent(1, 1'000);
    auto second = makeEvent(2, 1);
    auto third = makeEvent(3, 500);
    add(store, first, 2);
    add(store, second, 2);

    auto result = store.insert(third.packed, third.json, 2, unlimited);
    CHECK(result.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(result.evictedCount == 1);
    CHECK(!store.contains(first.id));
    CHECK(store.contains(second.id));
    CHECK(store.contains(third.id));
    CHECK(store.highWaterMark() == 3);
    expectSeqs(store.query(makeFilter("{}"), 3, unlimited), {3, 2});
    CHECK(store.bytes() == chargedBytes(second) + chargedBytes(third));
    CHECK(store.validateInvariants());
}

void testCountCapAndMultipleEvictions() {
    EphemeralStore store;
    std::vector<TestEvent> events;
    for (uint64_t i = 1; i <= 4; i++) {
        events.push_back(makeEvent(i, i * 10));
        auto result = store.insert(events.back().packed, events.back().json, 5, unlimited);
        CHECK(result.status == EphemeralStore::InsertStatus::Inserted);
        CHECK(result.evictedCount == 0);
    }

    auto fifth = makeEvent(5, 50);
    auto result = store.insert(fifth.packed, fifth.json, 2, unlimited);
    CHECK(result.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(result.evictedCount == 3);
    CHECK(store.size() == 2);
    CHECK(store.highWaterMark() == 5);
    expectSeqs(store.replay(0, 5), {4, 5});
    CHECK(store.bytes() == chargedBytes(events[3]) + chargedBytes(fifth));
    CHECK(store.validateInvariants());
}

void testByteCapAndOversizedEntries() {
    EphemeralStore store;
    auto event1 = makeEvent(1, 10);
    auto event2 = makeEvent(2, 20);
    auto event3 = makeEvent(3, 30);
    const uint64_t unit = chargedBytes(event1);
    CHECK(chargedBytes(event2) == unit);
    CHECK(chargedBytes(event3) == unit);

    add(store, event1, unlimited, 3 * unit);
    add(store, event2, unlimited, 3 * unit);
    add(store, event3, unlimited, 3 * unit);
    CHECK(store.bytes() == 3 * unit);

    auto event4 = makeEvent(4, 40);
    CHECK(chargedBytes(event4) == unit);
    auto result = store.insert(event4.packed, event4.json, unlimited, unit);
    CHECK(result.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(result.evictedCount == 3);
    CHECK(store.size() == 1);
    CHECK(store.bytes() == unit);
    expectSeqs(store.replay(0, 4), {4});

    auto oversized = makeEvent(5, 50, 20'000, 0, {}, std::string(4096, 'x'));
    const uint64_t beforeBytes = store.bytes();
    auto tooLarge = store.insert(oversized.packed, oversized.json, 10, chargedBytes(oversized) - 1);
    CHECK(tooLarge.status == EphemeralStore::InsertStatus::TooLarge);
    CHECK(tooLarge.entry == nullptr);
    CHECK(tooLarge.evictedCount == 0);
    CHECK(store.bytes() == beforeBytes);
    CHECK(store.highWaterMark() == 4);
    CHECK(store.contains(event4.id));

    auto zeroEvents = store.insert(event1.packed, event1.json, 0, unlimited);
    CHECK(zeroEvents.status == EphemeralStore::InsertStatus::TooLarge);
    CHECK(zeroEvents.entry == nullptr);
    auto zeroBytes = store.insert(event1.packed, event1.json, unlimited, 0);
    CHECK(zeroBytes.status == EphemeralStore::InsertStatus::TooLarge);
    CHECK(zeroBytes.entry == nullptr);
    CHECK(store.highWaterMark() == 4);
    CHECK(store.bytes() == beforeBytes);
    CHECK(store.validateInvariants());
}

void testLimitShrink() {
    EphemeralStore store;
    std::vector<TestEvent> events;
    for (uint64_t i = 1; i <= 4; i++) {
        events.push_back(makeEvent(i, i * 10));
        add(store, events.back());
    }
    const uint64_t unit = chargedBytes(events[0]);

    CHECK(store.enforceLimits(2, unlimited) == 2);
    expectSeqs(store.replay(0, 4), {3, 4});
    CHECK(store.bytes() == 2 * unit);
    CHECK(store.enforceLimits(unlimited, unit) == 1);
    expectSeqs(store.replay(0, 4), {4});
    CHECK(store.bytes() == unit);

    auto fifth = makeEvent(5, 50);
    add(store, fifth);
    CHECK(store.enforceLimits(0, unlimited) == 2);
    CHECK(store.size() == 0);
    CHECK(store.bytes() == 0);
    CHECK(store.highWaterMark() == 5);
    CHECK(store.validateInvariants());
}

void testSharedPointerLifetimeAfterEviction() {
    EphemeralStore store;
    auto first = makeEvent(1, 100);
    auto second = makeEvent(2, 200);
    auto firstPtr = add(store, first, 1);
    auto historical = store.query(makeFilter("{}"), 1, unlimited);
    auto replayed = store.replay(0, 1);
    expectSeqs(historical, {1});
    expectSeqs(replayed, {1});

    auto result = store.insert(second.packed, second.json, 1, unlimited);
    CHECK(result.evictedCount == 1);
    CHECK(!store.contains(first.id));
    CHECK(store.size() == 1);
    CHECK(firstPtr->packed().id() == first.id);
    CHECK(firstPtr->jsonStr == first.json);
    CHECK(historical[0]->packedStr == first.packed);
    CHECK(replayed[0]->createdAt == 100);
    CHECK(store.validateInvariants());
}

void testPinSnapshotSurvivesEvictionAndExpiry() {
    EphemeralStore store;
    auto older = makeEvent(1, 100);
    auto newer = makeEvent(2, 200);
    add(store, older, 2);
    add(store, newer, 2);

    auto queryPin = store.pin();
    auto retainedSnapshot = queryPin->snapshot;
    CHECK(queryPin->cutoffSeq == 2);
    expectSeqs(queryPin->query(makeFilter("{}"), unlimited), {2, 1});

    auto third = makeEvent(3, 300);
    auto thirdResult = store.insert(third.packed, third.json, 1, unlimited);
    CHECK(thirdResult.evictedCount == 2);
    CHECK(store.size() == 1);
    CHECK(store.bytes() == chargedBytes(third));
    CHECK(!store.contains(older.id));
    CHECK(!store.contains(newer.id));

    auto all = makeFilter("{}");
    expectSeqs(queryPin->query(all, unlimited), {2, 1});
    auto oldId = makeFilter("{\"ids\":[\"" + to_hex(older.id) + "\"]}");
    expectSeqs(queryPin->query(oldId, unlimited), {1});
    expectSeqs(store.query(all, 3, unlimited), {3});

    CHECK(store.expire(300, 0) == 1);
    CHECK(store.size() == 0);
    CHECK(store.bytes() == 0);
    expectSeqs(queryPin->query(all, unlimited), {2, 1});
    expectSeqs(store.replay(queryPin, 3), {3});
    CHECK(store.validateInvariants());

    queryPin.reset();
    CHECK(store.validateInvariants());
    expectSeqs(retainedSnapshot, {2, 1});
    CHECK(retainedSnapshot[0]->jsonStr == newer.json);
    CHECK(retainedSnapshot[1]->packed().id() == older.id);

    EphemeralStore ttlStore;
    auto expiring = makeEvent(4, 50);
    add(ttlStore, expiring);
    auto ttlPin = ttlStore.pin();
    CHECK(ttlStore.expire(50, 0) == 1);
    CHECK(ttlStore.size() == 0);
    CHECK(ttlStore.bytes() == 0);
    expectSeqs(ttlPin->query(all, unlimited), {1});
    CHECK(ttlPin->snapshot[0]->packedStr == expiring.packed);
    CHECK(ttlStore.validateInvariants());
}

void testPinnedHandoffReplayWithCapOne() {
    EphemeralStore store;
    auto queryPin = store.pin();
    CHECK(queryPin->cutoffSeq == 0);
    CHECK(queryPin->snapshot.empty());

    auto eventA = makeEvent(1, 100);
    auto eventB = makeEvent(2, 200);
    add(store, eventA, 1);
    auto resultB = store.insert(eventB.packed, eventB.json, 1, unlimited);
    CHECK(resultB.evictedCount == 1);
    CHECK(!store.contains(eventA.id));
    CHECK(store.size() == 1);

    // Both publications remain available even though only B is resident.
    expectSeqs(store.replay(queryPin, 2), {1, 2});
    expectSeqs(store.replay(queryPin->cutoffSeq, 2), {1, 2});
    expectSeqs(store.replay(queryPin, 1), {1});
    CHECK(store.remove(eventB.id));
    expectSeqs(store.replay(queryPin, 2), {1, 2});
    CHECK(store.size() == 0);
    CHECK(store.bytes() == 0);
    CHECK(store.validateInvariants());
    queryPin.reset();
    CHECK(store.validateInvariants());

    // A RamEvent delivered after the historical pin but before monitor NewSub is
    // recovered by the same catch-up replay, while the initial snapshot retains A.
    EphemeralStore handoffStore;
    add(handoffStore, eventA, 1);
    auto requestPin = handoffStore.pin();
    auto ramResult = handoffStore.insert(eventB.packed, eventB.json, 1, unlimited);
    CHECK(ramResult.evictedCount == 1);
    CHECK(!handoffStore.contains(eventA.id));
    expectSeqs(requestPin->query(makeFilter("{}"), unlimited), {1});
    expectSeqs(handoffStore.replay(requestPin, 2), {2});
    CHECK(handoffStore.validateInvariants());
}

void testOverlappingPinsPruneAndRelease() {
    EphemeralStore store;
    auto firstEvent = makeEvent(1, 100);
    auto secondEvent = makeEvent(2, 200);
    auto thirdEvent = makeEvent(3, 300);
    add(store, firstEvent);

    auto firstPin = store.pin();
    expectSeqs(firstPin->snapshot, {1});
    add(store, secondEvent);
    auto secondPin = store.pin();
    expectSeqs(secondPin->snapshot, {2, 1});

    auto thirdResult = store.insert(thirdEvent.packed, thirdEvent.json, 1, unlimited);
    CHECK(thirdResult.evictedCount == 2);
    auto thirdPin = store.pin();
    CHECK(thirdPin->cutoffSeq == 3);
    expectSeqs(thirdPin->snapshot, {3}); // New pins never resurrect journaled evictions.
    expectSeqs(store.replay(firstPin, 3), {2, 3});
    CHECK(store.validateInvariants());

    // Release a newer pin first, then the oldest: pruning follows the earliest survivor.
    secondPin.reset();
    CHECK(store.validateInvariants());
    expectSeqs(store.replay(firstPin, 3), {2, 3});
    auto retainedSnapshot = thirdPin->snapshot;
    firstPin.reset();
    CHECK(store.validateInvariants());
    CHECK(store.replay(thirdPin, 3).empty());

    auto fourthEvent = makeEvent(4, 400);
    add(store, fourthEvent, 1);
    auto retainedReplay = store.replay(thirdPin, 4);
    expectSeqs(retainedReplay, {4});
    thirdPin.reset();
    CHECK(store.validateInvariants());

    // With no pins, neither normal inserts nor old journals retain publications.
    auto fifthEvent = makeEvent(5, 500);
    add(store, fifthEvent, 1);
    expectSeqs(store.replay(0, 5), {5});
    CHECK(store.size() == 1);
    CHECK(store.bytes() == chargedBytes(fifthEvent));
    CHECK(store.validateInvariants());

    // Previously returned snapshot/replay batches own their entries independently.
    expectSeqs(retainedSnapshot, {3});
    expectSeqs(retainedReplay, {4});
    CHECK(retainedSnapshot[0]->jsonStr == thirdEvent.json);
    CHECK(retainedReplay[0]->packed().id() == fourthEvent.id);
}

void testPinnedDuplicateDoesNotPublishTwice() {
    EphemeralStore store;
    auto queryPin = store.pin();
    auto originalEvent = makeEvent(1, 100, 20'000, 0x11);
    auto original = add(store, originalEvent, 1);

    auto changed = makeEvent(1, 999, 20'000, 0x22, {}, "duplicate replacement");
    auto duplicate = store.insert(changed.packed, changed.json, 1, unlimited);
    CHECK(duplicate.status == EphemeralStore::InsertStatus::Duplicate);
    CHECK(duplicate.entry == original);
    CHECK(duplicate.evictedCount == 0);
    CHECK(store.highWaterMark() == 1);
    CHECK(original->createdAt == 100);
    CHECK(original->jsonStr == originalEvent.json);

    auto secondEvent = makeEvent(2, 200);
    add(store, secondEvent, 1);
    CHECK(store.highWaterMark() == 2);
    expectSeqs(store.replay(queryPin, 2), {1, 2});
    expectSeqs(store.replay(queryPin, 2), {1, 2});
    CHECK(store.validateInvariants());
    queryPin.reset();
    expectSeqs(store.replay(0, 2), {2});
    CHECK(store.validateInvariants());
}

void testFilterAwarePinSnapshots() {
    EphemeralStore store;
    const std::string ex = bytes32(0xE1);
    const std::string py = bytes32(0xF1);
    auto event1 = makeEvent(1, 100, 20'000, 0x11, {{'e', ex}, {'t', "news"}});
    auto event2 = makeEvent(2, 500, 20'001, 0x11, {{'t', "tech"}});
    auto event3 = makeEvent(3, 300, 20'000, 0x22, {{'e', ex}, {'t', "news"}});
    auto event4 = makeEvent(4, 400, 20'000, 0x11, {{'t', "news"}});
    auto event5 = makeEvent(5, 200, 20'002, 0x11, {{'p', py}});
    for (const auto *event : {&event1, &event2, &event3, &event4, &event5}) add(store, *event);

    const std::string author1 = to_hex(event1.pubkey);
    auto group = makeFilterGroup(
        "[{\"kinds\":[20000],\"limit\":2},"
        "{\"authors\":[\"" + author1 + "\"],\"limit\":2},"
        "{\"#t\":[\"news\"],\"limit\":3},"
        "{\"ids\":[\"" + to_hex(event1.id) + "\",\"" + to_hex(event3.id) + "\"],\"limit\":2},"
        "{\"authors\":[\"" + author1 + "\"],\"kinds\":[20000],\"#t\":[\"news\"],"
        "\"since\":150,\"until\":450,\"limit\":5},"
        "{\"kinds\":[20001],\"limit\":0},"
        "{\"limit\":2}]"
    );

    auto queryPin = store.pin(&group);
    CHECK(queryPin->cutoffSeq == 5);
    CHECK(queryPin->snapshot.empty());
    CHECK(queryPin->filterSnapshots.size() == 7);
    CHECK(queryPin->capturedEntryCount() == 12);

    expectSeqs(queryPin->query(0, group.filters[0], unlimited), {4, 3});
    expectSeqs(queryPin->query(0, group.filters[0], 1), {4});
    expectSeqs(queryPin->query(1, group.filters[1], unlimited), {2, 4});
    expectSeqs(queryPin->query(2, group.filters[2], unlimited), {4, 3, 1});
    expectSeqs(queryPin->query(3, group.filters[3], unlimited), {3, 1});
    expectSeqs(queryPin->query(4, group.filters[4], unlimited), {4});
    CHECK(queryPin->query(5, group.filters[5], unlimited).empty());
    expectSeqs(queryPin->query(6, group.filters[6], unlimited), {2, 4});
    expectSeqs(queryPin->query(6, group.filters[6], 1), {2});

    // Selective snapshots exclude irrelevant residents and remain valid after eviction.
    CHECK(queryPin->filterSnapshots[0].size() == 2);
    CHECK(queryPin->filterSnapshots[1].size() == 2);
    CHECK(store.enforceLimits(0, unlimited) == 5);
    expectSeqs(queryPin->query(0, group.filters[0], unlimited), {4, 3});
    expectSeqs(queryPin->query(1, group.filters[1], unlimited), {2, 4});
    expectSeqs(queryPin->query(2, group.filters[2], unlimited), {4, 3, 1});
    expectSeqs(queryPin->query(3, group.filters[3], unlimited), {3, 1});
    expectSeqs(queryPin->query(4, group.filters[4], unlimited), {4});
    expectSeqs(queryPin->query(6, group.filters[6], unlimited), {2, 4});

    // A newer pin sees only the now-resident set, not the older pin or journal.
    auto newerPin = store.pin(&group);
    CHECK(newerPin->capturedEntryCount() == 0);
    CHECK(newerPin->snapshot.empty());
    for (const auto &entries : newerPin->filterSnapshots) CHECK(entries.empty());
    CHECK(store.validateInvariants());
}

void testKindIndexedFilterCapture() {
    EphemeralStore store;
    auto event1 = makeEvent(1, 100, 20'001, 0x11, {{'t', "news"}});
    auto event2 = makeEvent(2, 400, 20'002, 0x11, {{'t', "tech"}});
    auto event3 = makeEvent(3, 300, 20'003, 0x22, {{'t', "news"}});
    auto event4 = makeEvent(4, 400, 20'001, 0x22, {{'t', "news"}});
    auto event5 = makeEvent(5, 200, 20'002, 0x11, {{'t', "news"}});
    auto event6 = makeEvent(6, 400, 20'001, 0x11, {{'t', "news"}});
    auto event7 = makeEvent(7, 500, 20'004, 0x11, {{'t', "news"}});
    auto event8 = makeEvent(8, 50, 20'002, 0x11);
    for (const auto *event : {&event1, &event2, &event3, &event4, &event5, &event6, &event7, &event8}) {
        add(store, *event);
    }

    NostrFilterGroup group;
    group.filters.push_back(makeFilter("{\"kinds\":[20001,20002],\"limit\":5}"));
    group.filters.push_back(makeFilter("{\"authors\":[\"" + to_hex(event1.pubkey) +
                                       "\"],\"kinds\":[20001,20002],\"limit\":10}"));
    group.filters.push_back(makeFilter("{\"kinds\":[20001,20002],\"#t\":[\"news\"],\"limit\":10}"));
    group.filters.push_back(makeFilter("{\"kinds\":[20001,20002],\"since\":100,\"until\":200,\"limit\":10}"));
    group.filters.push_back(makeFilter("{\"kinds\":[20001,20002,20001,20002],\"limit\":10}"));
    CHECK(group.filters.back().kinds->size() == 2);

    std::string largeKinds = "[20001,20002";
    for (uint64_t kind = 21'000; kind < 21'015; kind++) largeKinds += "," + std::to_string(kind);
    largeKinds += "]";
    group.filters.push_back(makeFilter("{\"kinds\":" + largeKinds + ",\"limit\":10}"));
    CHECK(group.filters.back().kinds->size() == 17); // Forces the byCreated fallback.

    auto queryPin = store.pin(&group);
    CHECK(queryPin->filterSnapshots.size() == 6);
    expectSeqs(queryPin->query(0, group.filters[0], unlimited), {6, 4, 2, 5, 1});
    expectSeqs(queryPin->query(1, group.filters[1], unlimited), {6, 2, 5, 1, 8});
    expectSeqs(queryPin->query(2, group.filters[2], unlimited), {6, 4, 5, 1});
    expectSeqs(queryPin->query(3, group.filters[3], unlimited), {5, 1});
    expectSeqs(queryPin->query(4, group.filters[4], unlimited), {6, 4, 2, 5, 1, 8});
    expectSeqs(queryPin->query(4, group.filters[4], 1), {6});
    expectSeqs(queryPin->query(5, group.filters[5], unlimited), {6, 4, 2, 5, 1, 8});

    CHECK(queryPin->filterSnapshots[0].size() == 5);
    CHECK(queryPin->filterSnapshots[1].size() == 5);
    CHECK(queryPin->filterSnapshots[2].size() == 4);
    CHECK(queryPin->filterSnapshots[3].size() == 2);
    CHECK(queryPin->filterSnapshots[4].size() == 6);
    CHECK(queryPin->filterSnapshots[5].size() == 6);
    CHECK(store.validateInvariants());
}

void testKindIndexMaintenance() {
    EphemeralStore store;
    auto group = makeFilterGroup("[{\"kinds\":[20001],\"limit\":10},{\"kinds\":[20002],\"limit\":10}]");
    auto capture = [&](size_t filterIndex) {
        auto queryPin = store.pin(&group);
        return queryPin->query(filterIndex, group.filters[filterIndex], unlimited);
    };

    auto event1 = makeEvent(1, 100, 20'001);
    auto event2 = makeEvent(2, 200, 20'002);
    auto event3 = makeEvent(3, 300, 20'001);
    add(store, event1, 2);
    add(store, event2, 2);
    expectSeqs(capture(0), {1});
    expectSeqs(capture(1), {2});

    auto eviction = store.insert(event3.packed, event3.json, 2, unlimited);
    CHECK(eviction.evictedCount == 1);
    CHECK(!store.contains(event1.id));
    CHECK(store.validateInvariants());
    expectSeqs(capture(0), {3});
    expectSeqs(capture(1), {2});

    CHECK(store.remove(event2.id));
    CHECK(store.validateInvariants());
    CHECK(capture(1).empty());

    auto event4 = makeEvent(4, 400, 20'002);
    add(store, event4, 2);
    CHECK(store.expire(300, 0) == 1);
    CHECK(!store.contains(event3.id));
    CHECK(store.validateInvariants());
    CHECK(capture(0).empty());
    expectSeqs(capture(1), {4});

    CHECK(store.enforceLimits(0, unlimited) == 1);
    CHECK(store.validateInvariants());
    CHECK(capture(1).empty());

    // Reusing a kind after its empty index bucket was erased remains correct.
    auto event5 = makeEvent(5, 500, 20'001);
    add(store, event5);
    CHECK(store.validateInvariants());
    expectSeqs(capture(0), {5});
}

void testAuthorAndTagIndexedCapture() {
    EphemeralStore store;
    auto eventA = makeEvent(1, 100, 20'000, 0x11, {{'e', bytes32(0xAA)}});
    auto eventB = makeEvent(2, 200, 20'000, 0x22, {{'e', bytes32(0xBB)}});
    auto eventC = makeEvent(3, 300, 20'001, 0x11, {{'p', bytes32(0xCC)}});
    add(store, eventA);
    add(store, eventB);
    add(store, eventC);

    auto authorGroup = makeFilterGroup("[{\"authors\":[\"" + to_hex(eventA.pubkey) + "\"],\"limit\":10}]");
    auto authorPin = store.pin(&authorGroup);
    expectSeqs(authorPin->query(0, authorGroup.filters[0], 10), {3, 1});
    CHECK(authorPin->capturedEntryCount() == 2);

    auto tagGroup = makeFilterGroup("[{\"#e\":[\"" + to_hex(bytes32(0xBB)) + "\"],\"limit\":10}]");
    auto tagPin = store.pin(&tagGroup);
    expectSeqs(tagPin->query(0, tagGroup.filters[0], 10), {2});
    CHECK(tagPin->capturedEntryCount() == 1);

    auto nonEphemeralGroup = makeFilterGroup("[{\"kinds\":[1],\"limit\":10}]");
    auto nonEphemeralPin = store.pin(&nonEphemeralGroup);
    CHECK(nonEphemeralPin->query(0, nonEphemeralGroup.filters[0], 10).empty());
    CHECK(nonEphemeralPin->capturedEntryCount() == 0);

    auto eventD = makeEvent(4, 400, 20'002, 0x33,
                            {{'d', "profile"}, {'t', "news"}, {'q', "quote1"}, {'a', "addr1"}});
    auto eventE = makeEvent(5, 500, 20'003, 0x44, {{'x', "misc"}});
    add(store, eventD);
    add(store, eventE);
    CHECK(store.validateInvariants());

    auto checkTag = [&](const std::string &tag, const std::string &value, uint64_t expectedSeq) {
        auto group = makeFilterGroup("[{\"" + tag + "\":[\"" + value + "\"],\"limit\":10}]");
        auto pin = store.pin(&group);
        expectSeqs(pin->query(0, group.filters[0], 10), {expectedSeq});
        CHECK(pin->capturedEntryCount() == 1);
    };
    checkTag("#d", "profile", 4);
    checkTag("#t", "news", 4);
    checkTag("#q", "quote1", 4);
    checkTag("#a", "addr1", 4);
    checkTag("#x", "misc", 5);

    CHECK(store.remove(eventD.id));
    CHECK(store.validateInvariants());
    auto dAfterRemove = makeFilterGroup("[{\"#d\":[\"profile\"],\"limit\":10}]");
    auto dRemovePin = store.pin(&dAfterRemove);
    CHECK(dRemovePin->capturedEntryCount() == 0);
    CHECK(store.validateInvariants());
}

void testFilterAwarePinGlobalDedup() {
    EphemeralStore store;
    auto event1 = makeEvent(1, 100);
    auto event2 = makeEvent(2, 200);
    auto event3 = makeEvent(3, 300);
    add(store, event1);
    add(store, event2);
    add(store, event3);

    auto group = makeFilterGroup(
        "[{\"ids\":[\"" + to_hex(event1.id) + "\",\"" + to_hex(event3.id) + "\"],\"limit\":2},"
        "{\"kinds\":[20000],\"limit\":2}]"
    );
    auto queryPin = store.pin(&group);
    CHECK(queryPin->snapshot.empty());
    CHECK(queryPin->capturedEntryCount() == 4);

    auto idResults = queryPin->query(0, group.filters[0], unlimited);
    auto kindResults = queryPin->query(1, group.filters[1], unlimited);
    expectSeqs(idResults, {3, 1});
    expectSeqs(kindResults, {3, 2});

    // DBQuery can retain its global binary-ID dedup while consuming each independent
    // top-limit RAM result in filter order.
    std::set<std::string> sentIds;
    std::vector<EphemeralStore::EntryPtr> delivered;
    for (size_t filterIndex = 0; filterIndex < group.filters.size(); filterIndex++) {
        for (const auto &entry : queryPin->query(filterIndex, group.filters[filterIndex], unlimited)) {
            if (sentIds.insert(std::string(entry->packed().id())).second) delivered.push_back(entry);
        }
    }
    expectSeqs(delivered, {3, 1, 2});
    CHECK(store.validateInvariants());
}

void testFilterAwarePinEmptyAndHandoff() {
    EphemeralStore store;
    auto eventA = makeEvent(1, 100);
    auto eventB = makeEvent(2, 200);
    add(store, eventA, 1);

    NostrFilterGroup emptyMatches;
    emptyMatches.filters.push_back(makeFilter("{\"ids\":[]}"));
    emptyMatches.filters.push_back(makeFilter("{\"limit\":0}"));
    auto emptyMatchPin = store.pin(&emptyMatches);
    CHECK(emptyMatchPin->filterSnapshots.size() == 2);
    CHECK(emptyMatchPin->capturedEntryCount() == 0);
    CHECK(emptyMatchPin->query(0, emptyMatches.filters[0], unlimited).empty());
    CHECK(emptyMatchPin->query(1, emptyMatches.filters[1], unlimited).empty());

    NostrFilterGroup emptyGroup;
    auto emptyGroupPin = store.pin(&emptyGroup);
    CHECK(emptyGroupPin->snapshot.empty());
    CHECK(emptyGroupPin->filterSnapshots.empty());
    CHECK(emptyGroupPin->capturedEntryCount() == 0);

    auto handoffGroup = makeFilterGroup("[{\"limit\":1}]");
    auto handoffPin = store.pin(&handoffGroup);
    expectSeqs(handoffPin->query(0, handoffGroup.filters[0], unlimited), {1});
    CHECK(handoffPin->capturedEntryCount() == 1);

    auto resultB = store.insert(eventB.packed, eventB.json, 1, unlimited);
    CHECK(resultB.evictedCount == 1);
    CHECK(!store.contains(eventA.id));
    expectSeqs(handoffPin->query(0, handoffGroup.filters[0], unlimited), {1});
    expectSeqs(store.replay(handoffPin, 2), {2});
    expectSeqs(store.replay(emptyMatchPin, 2), {2});
    expectSeqs(store.replay(emptyGroupPin, 2), {2});
    CHECK(store.validateInvariants());
}

void testCapturedEntryBounds() {
    EphemeralStore store;
    for (uint64_t i = 1; i <= 4; i++) add(store, makeEvent(i, i * 100));
    CHECK(store.totalPinnedEntries() == 0);
    CHECK(store.totalPinCount() == 0);
    CHECK(store.journalSize() == 0);
    CHECK(store.inFlightCount() == 4);

    auto expectFailure = [&](const NostrFilterGroup *group, uint64_t perQuery, uint64_t global,
                             std::string_view message) {
        bool threw = false;
        try {
            auto queryPin = store.pin(group, perQuery, global);
        } catch (const std::exception &e) {
            threw = true;
            CHECK(std::string_view(e.what()).find(message) != std::string_view::npos);
        }
        CHECK(threw);
    };

    NostrFilterGroup manyFilters;
    for (size_t i = 0; i <= 200; i++) {
        manyFilters.filters.push_back(makeFilter("{\"kinds\":[20000],\"limit\":2}"));
    }
    expectFailure(&manyFilters, 3, unlimited, "per-query captured entry limit");
    CHECK(store.totalPinnedEntries() == 0);
    CHECK(store.totalPinCount() == 0);
    CHECK(store.journalSize() == 0);
    CHECK(store.inFlightCount() == 4);
    CHECK(store.highWaterMark() == 4);
    CHECK(store.size() == 4);
    CHECK(store.validateInvariants());

    // Legacy full snapshots are rejected before allocation/registration as well.
    expectFailure(nullptr, 3, unlimited, "per-query captured entry limit");
    CHECK(store.totalPinCount() == 0);
    CHECK(store.totalPinnedEntries() == 0);

    auto oneFilter = makeFilterGroup("{\"kinds\":[20000],\"limit\":2}");
    auto firstPin = store.pin(&oneFilter, 2, 4);
    auto secondPin = store.pin(&oneFilter, 2, 4);
    CHECK(firstPin->capturedEntryCount() == 2);
    CHECK(secondPin->capturedEntryCount() == 2);
    CHECK(store.totalPinnedEntries() == 4);
    CHECK(store.totalPinCount() == 2);

    expectFailure(&oneFilter, 2, 4, "global pinned entry limit");
    CHECK(store.totalPinnedEntries() == 4);
    CHECK(store.totalPinCount() == 2);
    CHECK(store.journalSize() == 0);
    CHECK(store.inFlightCount() == 4);
    CHECK(store.validateInvariants());

    // Releasing either overlapping pin makes exactly its captured allowance available.
    firstPin.reset();
    CHECK(store.totalPinnedEntries() == 2);
    CHECK(store.totalPinCount() == 1);
    auto thirdPin = store.pin(&oneFilter, 2, 4);
    CHECK(store.totalPinnedEntries() == 4);
    CHECK(store.totalPinCount() == 2);
    secondPin.reset();
    thirdPin.reset();
    CHECK(store.totalPinnedEntries() == 0);
    CHECK(store.totalPinCount() == 0);
    CHECK(store.journalSize() == 0);
    CHECK(store.inFlightCount() == 4);
    CHECK(store.validateInvariants());
}

void testJournalAdmissionBound() {
    EphemeralStore store;
    auto firstPin = store.pin();
    auto eventA = makeEvent(1, 100);
    auto eventB = makeEvent(2, 200);
    auto eventC = makeEvent(3, 300);

    auto resultA = store.insert(eventA.packed, eventA.json, 1, unlimited, 1, unlimited);
    CHECK(resultA.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(store.journalSize() == 1);
    CHECK(store.inFlightCount() == 1);
    auto secondPin = store.pin();
    auto preservedReplay = store.replay(firstPin, 1);
    expectSeqs(preservedReplay, {1});

    auto full = store.insert(eventB.packed, eventB.json, 1, unlimited, 1, unlimited);
    CHECK(full.status == EphemeralStore::InsertStatus::JournalFull);
    CHECK(full.entry == nullptr);
    CHECK(full.evictedCount == 0);
    CHECK(store.highWaterMark() == 1);
    CHECK(store.size() == 1);
    CHECK(store.journalSize() == 1);
    CHECK(store.inFlightCount() == 1);
    expectSeqs(store.replay(firstPin, 1), {1});
    CHECK(store.validateInvariants());

    // Duplicate admission remains a no-op even with every bound set to zero.
    auto duplicate = store.insert(eventA.packed, eventA.json, 0, 0, 0, 0);
    CHECK(duplicate.status == EphemeralStore::InsertStatus::Duplicate);
    CHECK(store.highWaterMark() == 1);
    CHECK(store.journalSize() == 1);
    CHECK(store.inFlightCount() == 1);

    // Releasing the oldest pin prunes its journal range but preserves the newer pin.
    firstPin.reset();
    CHECK(store.totalPinCount() == 1);
    CHECK(store.totalPinnedEntries() == 1);
    CHECK(store.journalSize() == 0);
    auto resultB = store.insert(eventB.packed, eventB.json, 1, unlimited, 1, unlimited);
    CHECK(resultB.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(resultB.evictedCount == 1);
    CHECK(store.highWaterMark() == 2);
    CHECK(store.journalSize() == 1);
    CHECK(store.inFlightCount() == 2);
    expectSeqs(secondPin->query(makeFilter("{}"), unlimited), {1});
    expectSeqs(store.replay(secondPin, 2), {2});
    expectSeqs(preservedReplay, {1});

    secondPin.reset();
    CHECK(store.journalSize() == 0);
    CHECK(store.totalPinnedEntries() == 0);
    auto resultC = store.insert(eventC.packed, eventC.json, 1, unlimited, 0, unlimited);
    CHECK(resultC.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(store.highWaterMark() == 3);
    CHECK(store.journalSize() == 0);
    CHECK(store.inFlightCount() == 3);
    CHECK(store.validateInvariants());
}

void testJournalByteBound() {
    EphemeralStore store;
    auto pin = store.pin();
    auto eventA = makeEvent(1, 100);
    auto eventB = makeEvent(2, 200);
    const uint64_t eventABytes = chargedBytes(eventA);

    auto resultA = store.insert(eventA.packed, eventA.json, 1, unlimited, unlimited, unlimited, eventABytes);
    CHECK(resultA.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(store.journalSize() == 1);
    CHECK(store.journalByteSize() == eventABytes);
    CHECK(store.validateInvariants());

    auto blocked = store.insert(eventB.packed, eventB.json, 1, unlimited, unlimited, unlimited, eventABytes);
    CHECK(blocked.status == EphemeralStore::InsertStatus::JournalFull);
    CHECK(store.journalSize() == 1);
    CHECK(store.journalByteSize() == eventABytes);
    CHECK(store.highWaterMark() == 1);
    CHECK(store.validateInvariants());

    pin.reset();
    CHECK(store.journalSize() == 0);
    CHECK(store.journalByteSize() == 0);
    auto resultB = store.insert(eventB.packed, eventB.json, 1, unlimited, unlimited, unlimited, 0);
    CHECK(resultB.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(store.validateInvariants());
}

void testPartialMonitorDispatch() {
    EphemeralStore store;
    try {
        EphemeralStore::PendingDeliveries pending(store);
        for (int i = 1; i <= 2; ++i) {
            auto event = makeEvent(i, 100);
            auto result = store.insert(event.packed, event.json, 2, unlimited, unlimited, 6, unlimited, 3);
            CHECK(result.status == EphemeralStore::InsertStatus::Inserted);
            pending.track(3);
        }
        pending.transferred();
        store.completeInFlight(); // First monitor already finished.
        pending.transferred();   // Second monitor still owns one delivery.
        throw std::bad_alloc();  // Third enqueue failed; second event never dispatched.
    } catch (const std::bad_alloc &) {}
    CHECK(store.inFlightCount() == 1);
    store.completeInFlight();
    CHECK(store.inFlightCount() == 0);
    CHECK(store.validateInvariants());
}

void testInFlightCost() {
    EphemeralStore store;
    auto eventA = makeEvent(1, 100);
    auto eventB = makeEvent(2, 200);

    auto resultA = store.insert(eventA.packed, eventA.json, 1, unlimited, unlimited, 2, unlimited, 2);
    CHECK(resultA.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(store.inFlightCount() == 2);

    auto blocked = store.insert(eventB.packed, eventB.json, 1, unlimited, unlimited, 2, unlimited, 1);
    CHECK(blocked.status == EphemeralStore::InsertStatus::Backpressure);
    CHECK(store.inFlightCount() == 2);

    store.completeInFlight();
    CHECK(store.inFlightCount() == 1);
    store.completeInFlight();
    CHECK(store.inFlightCount() == 0);

    auto resultB = store.insert(eventB.packed, eventB.json, 1, unlimited, unlimited, 2, unlimited, 1);
    CHECK(resultB.status == EphemeralStore::InsertStatus::Inserted);
    CHECK(store.inFlightCount() == 1);
    store.completeInFlight();
    CHECK(store.inFlightCount() == 0);
    CHECK(store.validateInvariants());
}

void testInFlightAdmissionBound() {
    EphemeralStore store;
    auto eventA = makeEvent(1, 100);
    auto eventB = makeEvent(2, 200);
    auto eventC = makeEvent(3, 300);
    auto eventD = makeEvent(4, 400);
    auto eventE = makeEvent(5, 500);
    auto insertBounded = [&](const TestEvent &event) {
        return store.insert(event.packed, event.json, 1, unlimited, unlimited, 1);
    };

    CHECK(insertBounded(eventA).status == EphemeralStore::InsertStatus::Inserted);
    CHECK(store.inFlightCount() == 1);
    auto blocked = insertBounded(eventB);
    CHECK(blocked.status == EphemeralStore::InsertStatus::Backpressure);
    CHECK(blocked.entry == nullptr);
    CHECK(blocked.evictedCount == 0);
    CHECK(store.highWaterMark() == 1);
    CHECK(store.size() == 1);
    CHECK(store.inFlightCount() == 1);

    store.completeInFlight();
    store.completeInFlight(); // Completion accounting floors at zero.
    CHECK(store.inFlightCount() == 0);
    CHECK(insertBounded(eventB).status == EphemeralStore::InsertStatus::Inserted);
    CHECK(!store.contains(eventA.id)); // Capacity eviction must not complete in-flight work.
    CHECK(store.inFlightCount() == 1);
    CHECK(insertBounded(eventC).status == EphemeralStore::InsertStatus::Backpressure);

    store.completeInFlight();
    CHECK(insertBounded(eventC).status == EphemeralStore::InsertStatus::Inserted);
    CHECK(store.remove(eventC.id)); // NIP-09/removal likewise does not complete work.
    CHECK(store.inFlightCount() == 1);
    CHECK(insertBounded(eventD).status == EphemeralStore::InsertStatus::Backpressure);

    store.completeInFlight();
    CHECK(insertBounded(eventD).status == EphemeralStore::InsertStatus::Inserted);
    CHECK(store.expire(400, 0) == 1); // TTL expiry is also independent of completion.
    CHECK(store.inFlightCount() == 1);
    CHECK(insertBounded(eventE).status == EphemeralStore::InsertStatus::Backpressure);

    store.completeInFlight();
    store.completeInFlight();
    CHECK(store.inFlightCount() == 0);
    CHECK(insertBounded(eventE).status == EphemeralStore::InsertStatus::Inserted);
    CHECK(store.inFlightCount() == 1);
    CHECK(store.highWaterMark() == 5);
    CHECK(store.validateInvariants());
}

void benchmarkFilterAwarePin100k() {
    constexpr uint64_t numEvents = 100'000;
    EphemeralStore store;
    std::string targetId;

    for (uint64_t i = 1; i <= numEvents; i++) {
        auto event = makeEvent(i, i, i % 1'000 == 0 ? 20'001 : 20'000);
        if (i == 50'000) targetId = to_hex(event.id);
        add(store, event, numEvents);
    }
    CHECK(store.size() == numEvents);

    auto idGroup = makeFilterGroup("[{\"ids\":[\"" + targetId + "\"],\"limit\":1}]");
    auto idPin = store.pin(&idGroup);
    auto idResults = idPin->query(0, idGroup.filters[0], 1);
    expectSeqs(idResults, {50'000});
    CHECK(idPin->snapshot.empty());
    CHECK(idPin->filterSnapshots.size() == 1);
    CHECK(idPin->filterSnapshots[0].size() == 1);
    CHECK(idPin->capturedEntryCount() == 1);

    std::cout << "BENCH EphemeralStore filtered pin+query: residents=" << store.size()
              << ", idCaptured=" << idPin->capturedEntryCount()
              << ", idLegacySnapshot=" << idPin->snapshot.size() << "\n";

    auto kindGroup = makeFilterGroup("[{\"kinds\":[20001],\"limit\":3}]");
    auto kindPin = store.pin(&kindGroup);
    auto kindResults = kindPin->query(0, kindGroup.filters[0], 3);
    expectSeqs(kindResults, {100'000, 99'000, 98'000});
    CHECK(kindPin->snapshot.empty());
    CHECK(kindPin->capturedEntryCount() == 3);
    CHECK(kindPin->filterSnapshots[0].size() == 3);

    std::cout << "BENCH EphemeralStore filtered pin+query: residents=" << store.size()
              << ", kindCaptured=" << kindPin->capturedEntryCount()
              << ", kindLegacySnapshot=" << kindPin->snapshot.size() << "\n";

    std::string largeKinds = "[20001";
    for (uint64_t kind = 21'000; kind <= 21'015; kind++) largeKinds += "," + std::to_string(kind);
    largeKinds += "]";
    auto largeGroup = makeFilterGroup("{\"kinds\":" + largeKinds + ",\"limit\":3}");
    CHECK(largeGroup.filters[0].kinds->size() == 17);
    auto largePin = store.pin(&largeGroup);
    expectSeqs(largePin->query(0, largeGroup.filters[0], 3), {100'000, 99'000, 98'000});
    CHECK(largePin->snapshot.empty());
    CHECK(largePin->capturedEntryCount() == 3);
    CHECK(largePin->filterSnapshots.at(0).size() == 3);

    constexpr int rounds = 32;
    auto timeCapture = [&](const NostrFilterGroup &group) {
        uint64_t checksum = 0;
        auto started = std::chrono::steady_clock::now();
        for (int i = 0; i < rounds; i++) {
            auto queryPin = store.pin(&group);
            auto results = queryPin->query(0, group.filters[0], 3);
            CHECK(results.size() == 3);
            checksum += results[0]->seq;
        }
        const double micros = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - started).count();
        CHECK(checksum == rounds * numEvents);
        return micros;
    };

    const double indexedMicros = timeCapture(kindGroup);
    // Both groups use the index. Timing is diagnostic, not a correctness check.
    const double largeMicros = timeCapture(largeGroup);
    std::cout << "BENCH EphemeralStore kind index: residents=" << store.size()
              << ", indexedMicros=" << (indexedMicros / rounds)
              << ", largeSetIndexedMicros=" << (largeMicros / rounds)
              << ", rounds=" << rounds << "\n";
    CHECK(store.validateInvariants());
}

void testConcurrentReadersWriterAndExpiry() {
    constexpr uint64_t numEvents = 240;
    constexpr uint64_t maxEvents = 24;

    EphemeralStore store;
    std::vector<TestEvent> events;
    events.reserve(numEvents);
    for (uint64_t i = 0; i < numEvents; i++) {
        events.push_back(makeEvent(i + 1, i % 120, 20'000 + (i % 3), static_cast<uint8_t>(i % 4),
                                   {{'t', i % 2 ? "odd" : "even"}}, "{\"event\":" + std::to_string(i) + ",\"pad\":\"" + std::string(i % 7, 'x') + "\"}"));
    }

    std::atomic<bool> start = false;
    std::atomic<bool> done = false;
    std::atomic<bool> failed = false;
    std::mutex errorMutex;
    std::string error;

    auto recordFailure = [&](const char *message) {
        failed.store(true, std::memory_order_relaxed);
        std::lock_guard lock(errorMutex);
        if (error.empty()) error = message;
    };
    auto recordException = [&](const std::exception &e) {
        failed.store(true, std::memory_order_relaxed);
        std::lock_guard lock(errorMutex);
        if (error.empty()) error = e.what();
    };
    auto waitForStart = [&] {
        while (!start.load(std::memory_order_acquire)) std::this_thread::yield();
    };

    auto reader = [&](uint64_t readerNumber) {
        try {
            auto all = makeFilter("{}");
            uint64_t iteration = readerNumber;
            waitForStart();
            while (!done.load(std::memory_order_acquire)) {
                const uint64_t cutoff = store.highWaterMark();
                auto batch = store.query(all, cutoff, 16);
                uint64_t previousCreated = unlimited;
                uint64_t previousSeq = unlimited;
                for (const auto &entry : batch) {
                    CHECK(entry->seq <= cutoff);
                    CHECK(all.doesMatch(entry->packed()));
                    CHECK(entry->createdAt < previousCreated ||
                          (entry->createdAt == previousCreated && entry->seq < previousSeq));
                    previousCreated = entry->createdAt;
                    previousSeq = entry->seq;
                }

                const uint64_t after = iteration % 40;
                const uint64_t through = store.highWaterMark();
                auto replayed = store.replay(after, through);
                uint64_t previousReplaySeq = 0;
                for (const auto &entry : replayed) {
                    CHECK(entry->seq > after && entry->seq <= through);
                    CHECK(entry->seq > previousReplaySeq);
                    previousReplaySeq = entry->seq;
                }

                const auto &event = events[(iteration * 7 + readerNumber) % events.size()];
                auto found = store.lookup(event.id);
                if (found) CHECK(found->packed().id() == event.id);
                CHECK(store.validateInvariants());
                iteration++;
            }
        } catch (const std::exception &e) {
            recordException(e);
        } catch (...) {
            recordFailure("unknown reader exception");
        }
    };

    std::thread reader1(reader, 1);
    std::thread reader2(reader, 2);
    std::thread expiry([&] {
        try {
            waitForStart();
            uint64_t now = 0;
            while (!done.load(std::memory_order_acquire)) {
                store.expire(now, 60);
                CHECK(store.validateInvariants());
                now = (now + 17) % 180;
            }
        } catch (const std::exception &e) {
            recordException(e);
        } catch (...) {
            recordFailure("unknown expiry exception");
        }
    });
    std::thread writer([&] {
        try {
            waitForStart();
            for (const auto &event : events) {
                auto result = store.insert(event.packed, event.json, maxEvents, unlimited);
                CHECK(result.status == EphemeralStore::InsertStatus::Inserted);
                CHECK(result.entry != nullptr);
            }
        } catch (const std::exception &e) {
            recordException(e);
        } catch (...) {
            recordFailure("unknown writer exception");
        }
        done.store(true, std::memory_order_release);
    });

    start.store(true, std::memory_order_release);
    writer.join();
    expiry.join();
    reader1.join();
    reader2.join();

    if (!error.empty()) throw std::runtime_error(error);
    CHECK(!failed.load());
    CHECK(store.highWaterMark() == numEvents);
    CHECK(store.size() <= maxEvents);
    CHECK(store.validateInvariants());
}

void testConcurrentPinsInsertEvictAndRelease() {
    constexpr uint64_t numEvents = 180;
    constexpr uint64_t maxEvents = 12;

    EphemeralStore store;
    std::vector<TestEvent> events;
    events.reserve(numEvents);
    for (uint64_t i = 0; i < numEvents; i++) {
        events.push_back(makeEvent(i + 1, (i * 37) % 100, 20'000 + (i % 3), static_cast<uint8_t>(i % 5),
                                   {{'t', i % 2 ? "odd" : "even"}}));
    }

    std::atomic<bool> start = false;
    std::atomic<bool> done = false;
    std::atomic<bool> failed = false;
    std::mutex errorMutex;
    std::string error;

    auto recordFailure = [&](const char *message) {
        failed.store(true, std::memory_order_relaxed);
        std::lock_guard lock(errorMutex);
        if (error.empty()) error = message;
    };
    auto recordException = [&](const std::exception &e) {
        failed.store(true, std::memory_order_relaxed);
        std::lock_guard lock(errorMutex);
        if (error.empty()) error = e.what();
    };
    auto waitForStart = [&] {
        while (!start.load(std::memory_order_acquire)) std::this_thread::yield();
    };

    auto pinWorker = [&](uint64_t workerNumber) {
        try {
            auto all = makeFilter("{}");
            waitForStart();
            uint64_t iteration = 0;
            while (!done.load(std::memory_order_acquire)) {
                auto queryPin = store.pin();
                const uint64_t cutoff = queryPin->cutoffSeq;
                auto historical = queryPin->query(all, 32);
                uint64_t previousCreated = unlimited;
                uint64_t previousSeq = unlimited;
                for (const auto &entry : historical) {
                    CHECK(entry->seq <= cutoff);
                    CHECK(entry->createdAt < previousCreated ||
                          (entry->createdAt == previousCreated && entry->seq < previousSeq));
                    previousCreated = entry->createdAt;
                    previousSeq = entry->seq;
                }

                const uint64_t through = store.highWaterMark();
                auto replayed = store.replay(queryPin, through);
                CHECK(replayed.size() == through - cutoff);
                for (size_t i = 0; i < replayed.size(); i++) CHECK(replayed[i]->seq == cutoff + i + 1);

                if ((iteration + workerNumber) % 4 == 0) store.enforceLimits(maxEvents / 2, unlimited);
                CHECK(store.validateInvariants());
                queryPin.reset();
                CHECK(store.validateInvariants());
                iteration++;
            }
        } catch (const std::exception &e) {
            recordException(e);
        } catch (...) {
            recordFailure("unknown pin worker exception");
        }
    };

    std::thread pinThread1(pinWorker, 1);
    std::thread pinThread2(pinWorker, 2);
    std::thread writer([&] {
        try {
            waitForStart();
            for (const auto &event : events) {
                auto result = store.insert(event.packed, event.json, maxEvents, unlimited);
                CHECK(result.status == EphemeralStore::InsertStatus::Inserted);
                CHECK(result.entry != nullptr);
            }
        } catch (const std::exception &e) {
            recordException(e);
        } catch (...) {
            recordFailure("unknown pinned writer exception");
        }
        done.store(true, std::memory_order_release);
    });

    start.store(true, std::memory_order_release);
    writer.join();
    pinThread1.join();
    pinThread2.join();

    if (!error.empty()) throw std::runtime_error(error);
    CHECK(!failed.load());
    CHECK(store.highWaterMark() == numEvents);
    CHECK(store.size() <= maxEvents);
    CHECK(store.validateInvariants());

    // All workers released their pins, so a final cap-1 publication is not retained
    // in a journal after a subsequent eviction.
    auto finalEvent = makeEvent(numEvents + 1, 500);
    add(store, finalEvent, 1);
    CHECK(store.enforceLimits(0, unlimited) == 1);
    expectSeqs(store.replay(0, numEvents + 1), {});
    CHECK(store.validateInvariants());
}

} // namespace

int main() {
    const std::vector<std::pair<const char *, void (*)()>> tests = {
        {"kind boundaries", testKindBoundaries},
        {"duplicate, ownership, and no refresh", testDuplicateOwnershipAndNoRefresh},
        {"lookup, remove, and sequence reuse", testLookupRemoveAndSequenceReuse},
        {"created ordering, cutoff, and replay", testCreatedOrderingCutoffAndReplay},
        {"filters and limits", testFiltersAndLimits},
        {"expiry boundaries and underflow", testExpiryBoundariesAndUnderflow},
        {"oldest sequence eviction", testOldestSequenceEviction},
        {"count cap and multiple evictions", testCountCapAndMultipleEvictions},
        {"byte cap and oversized entries", testByteCapAndOversizedEntries},
        {"limit shrink", testLimitShrink},
        {"shared_ptr lifetime after eviction", testSharedPointerLifetimeAfterEviction},
        {"pin snapshot survives eviction and expiry", testPinSnapshotSurvivesEvictionAndExpiry},
        {"pinned handoff replay with cap one", testPinnedHandoffReplayWithCapOne},
        {"overlapping pins prune and release", testOverlappingPinsPruneAndRelease},
        {"pinned duplicate does not publish twice", testPinnedDuplicateDoesNotPublishTwice},
        {"filter-aware pin snapshots", testFilterAwarePinSnapshots},
        {"kind-indexed filter capture", testKindIndexedFilterCapture},
        {"kind index maintenance", testKindIndexMaintenance},
        {"author and tag indexed capture", testAuthorAndTagIndexedCapture},
        {"filter-aware pin global dedup", testFilterAwarePinGlobalDedup},
        {"filter-aware pin empty and handoff", testFilterAwarePinEmptyAndHandoff},
        {"captured entry bounds", testCapturedEntryBounds},
        {"journal admission bound", testJournalAdmissionBound},
        {"journal byte bound", testJournalByteBound},
        {"in-flight admission bound", testInFlightAdmissionBound},
        {"in-flight cost accounting", testInFlightCost},
        {"partial monitor dispatch", testPartialMonitorDispatch},
        {"filter-aware pin 100k benchmark", benchmarkFilterAwarePin100k},
        {"concurrent readers, writer, and expiry", testConcurrentReadersWriterAndExpiry},
        {"concurrent pins, insert, evict, and release", testConcurrentPinsInsertEvictAndRelease},
    };

    for (const auto &[name, test] : tests) {
        try {
            test();
            std::cout << "PASS: " << name << "\n";
        } catch (const std::exception &e) {
            std::cerr << "FAIL: " << name << ": " << e.what() << "\n";
            return EXIT_FAILURE;
        }
    }

    std::cout << "EphemeralStore tests passed\n";
    return EXIT_SUCCESS;
}
