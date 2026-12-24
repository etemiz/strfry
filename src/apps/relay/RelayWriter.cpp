#include "RelayServer.h"

#include "PluginEventSifter.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <deque>
#include <optional>
#include <unordered_map>


namespace {
constexpr std::size_t kWriteFlushMaxEvents = 64;
constexpr auto kWriteFlushInterval = std::chrono::milliseconds(100);
constexpr std::size_t kFairLightBucketDepth = 4;
constexpr std::size_t kFairMaxQueuedPerKeyNormal = 1024;
constexpr std::size_t kFairMaxQueuedPerKeyHighWot = 4096;
constexpr std::size_t kFairMaxQueuedPerKeyLocal = 128;
constexpr std::size_t kFairMaxQueuedTotal = 50000;
constexpr uint8_t kFairMaxPriority = 3;

using HistTimer = PrometheusMetrics::HistTimer;

struct FairWriterQueue {
    struct Bucket {
        std::deque<MsgWriter> msgs;
        uint8_t priority = 1;
        uint8_t queuedClass = 0; // 0 = none, 1 = light, 2 = heavy
    };

    std::unordered_map<std::string, Bucket> buckets;
    std::array<std::deque<std::string>, kFairMaxPriority + 1> lightQ;
    std::array<std::deque<std::string>, kFairMaxPriority + 1> heavyQ;
    std::size_t totalQueued = 0;

    bool empty() const { return totalQueued == 0; }

    static std::size_t maxPerKey(uint8_t priority) {
        if (priority >= 3) return kFairMaxQueuedPerKeyLocal;
        if (priority == 2) return kFairMaxQueuedPerKeyHighWot;
        return kFairMaxQueuedPerKeyNormal;
    }

    bool enqueue(MsgWriter &&msg, std::string &rejectReason) {
        auto *add = std::get_if<MsgWriter::AddEvent>(&msg.msg);
        if (!add) return false;

        uint8_t priority = add->fairPriority;
        if (priority == 0) priority = 1;
        if (priority > kFairMaxPriority) priority = kFairMaxPriority;

        if (totalQueued >= kFairMaxQueuedTotal) {
            rejectReason = "rate-limited: server busy, retry later";
            return false;
        }

        std::string key = add->fairKey;
        auto it = buckets.find(key);
        if (it != buckets.end()) {
            if (it->second.msgs.size() >= maxPerKey(priority)) {
                rejectReason = "rate-limited: too many events, slow down";
                return false;
            }
            it->second.msgs.emplace_back(std::move(msg));
            totalQueued++;
            return true;
        }

        Bucket bucket;
        bucket.priority = priority;
        bucket.msgs.emplace_back(std::move(msg));
        bucket.queuedClass = 1;
        buckets.emplace(key, std::move(bucket));
        lightQ[priority].push_back(std::move(key));
        totalQueued++;
        return true;
    }

    std::optional<MsgWriter> popNext(const flat_hash_set<uint64_t> &closedConns) {
        for (int pass = 0; pass < 2; pass++) {
            auto &queues = pass == 0 ? lightQ : heavyQ;
            for (int priority = kFairMaxPriority; priority >= 1; priority--) {
                while (!queues[priority].empty()) {
                    std::string key = std::move(queues[priority].front());
                    queues[priority].pop_front();

                    auto it = buckets.find(key);
                    if (it == buckets.end()) continue;

                    auto &bucket = it->second;
                    bucket.queuedClass = 0;

                    if (pass == 0 && bucket.msgs.size() > kFairLightBucketDepth) {
                        bucket.queuedClass = 2;
                        heavyQ[bucket.priority].push_back(std::move(key));
                        continue;
                    }

                    std::optional<MsgWriter> out;
                    while (!bucket.msgs.empty()) {
                        auto *add = std::get_if<MsgWriter::AddEvent>(&bucket.msgs.front().msg);
                        if (add && closedConns.contains(add->connId)) {
                            bucket.msgs.pop_front();
                            totalQueued--;
                            continue;
                        }
                        out.emplace(std::move(bucket.msgs.front()));
                        bucket.msgs.pop_front();
                        totalQueued--;
                        break;
                    }

                    if (bucket.msgs.empty()) {
                        buckets.erase(it);
                    } else if (bucket.msgs.size() <= kFairLightBucketDepth) {
                        bucket.queuedClass = 1;
                        lightQ[bucket.priority].push_back(std::move(key));
                    } else {
                        bucket.queuedClass = 2;
                        heavyQ[bucket.priority].push_back(std::move(key));
                    }

                    if (out) return out;
                }
            }
        }

        return std::nullopt;
    }
};
}


void RelayServer::runWriter(ThreadPool<MsgWriter>::Thread &thr) {
    PluginEventSifter writePolicyPlugin;
    auto &pm = PrometheusMetrics::getInstance();
    NegentropyFilterCache neFilterCache;
    uint64_t ramEvictionsSinceLog = 0;
    uint64_t nextAcceptedOrder = 0;
    auto lastRamEvictionLog = std::chrono::steady_clock::now() - std::chrono::seconds(60);

    FairWriterQueue fairQueue;
    flat_hash_set<uint64_t> closedConns;
    auto lastClosedPrune = std::chrono::steady_clock::now();
    bool lastNegentropyEnabled = cfg().relay__negentropy__enabled;
    if (!lastNegentropyEnabled) LI << "negentropy disabled: skipping precomputed tree maintenance";

    std::deque<MsgWriter> acceptedMsgs;
    std::vector<EventToWrite> newEvents;
    auto lastFlush = std::chrono::steady_clock::now();

    auto flushEvents = [&]() {
            if (newEvents.empty()) return;

            // Do write

            try {
                HistTimer timer(pm.writerWriteSeconds);
                auto txn = env.txn_rw();
                writeEvents(txn, neFilterCache, newEvents, true, &ephemeralStore, cfg().relay__negentropy__enabled);
                txn.commit();
            } catch (std::exception &e) {
                LE << "Error writing " << newEvents.size() << " events: " << e.what();

                for (auto &newEvent : newEvents) {
                    PackedEventView packed(newEvent.packedStr);
                    auto eventIdHex = to_hex(packed.id());
                    MsgWriter::AddEvent *addEventMsg = static_cast<MsgWriter::AddEvent*>(newEvent.userData);

                    std::string message = "Write error: ";
                    message += e.what();

                    sendOKResponse(addEventMsg->connId, eventIdHex, false, message);
                }

                newEvents.clear();
                return;
            }

            // Apply RAM operations only after the LMDB commit. writeEvents() has
            // already performed the normal duplicate and deletion-tombstone checks.
            // Same-batch deletions are applied before any publication is dispatched,
            // so a target is never briefly exposed and then withdrawn.
            // Keep allocation/unexpected failures contained: losing the writer
            // thread must not take down the relay.
            try {
            struct RamDeletion {
                std::string id;
                std::string pubkey;
            };
            std::vector<RamDeletion> ramDeletions;
            std::vector<std::pair<EventToWrite *, EphemeralStore::EntryPtr>> ramPublications;
            EphemeralStore::PendingDeliveries pending(ephemeralStore);
            const auto monitorCount = tpReqMonitor.numThreads;

            for (const auto &newEvent : newEvents) {
                PackedEventView packed(newEvent.packedStr);
                if (newEvent.status != EventWriteStatus::Written || packed.kind() != 5) continue;
                packed.foreachTag([&](char tagName, std::string_view tagVal){
                    if (tagName == 'e') ramDeletions.push_back({std::string(tagVal), std::string(packed.pubkey())});
                    return true;
                });
            }

            std::vector<EventToWrite *> ramInsertionOrder;
            for (auto &newEvent : newEvents) {
                if (newEvent.status == EventWriteStatus::MemoryPending) ramInsertionOrder.push_back(&newEvent);
            }
            std::sort(ramInsertionOrder.begin(), ramInsertionOrder.end(), [](const auto *a, const auto *b){
                return a->acceptedOrder < b->acceptedOrder;
            });

            ramPublications.reserve(ramInsertionOrder.size());
            for (auto *newEventPtr : ramInsertionOrder) {
                auto &newEvent = *newEventPtr;
                PackedEventView packed(newEvent.packedStr);

                bool deleted = false;
                for (const auto &deletion : ramDeletions) {
                    if (deletion.id == packed.id() && deletion.pubkey == packed.pubkey()) {
                        deleted = true;
                        break;
                    }
                }
                if (deleted) {
                    // The legacy LMDB path reports the earlier target as written,
                    // even when a later event in the transaction deletes it.
                    newEvent.status = EventWriteStatus::Written;
                    newEvent.ephemeralDeleted = true;
                    continue;
                }

                auto result = ephemeralStore.insert(
                    newEvent.packedStr,
                    newEvent.jsonStr,
                    cfg().events__ephemeralEventsMaxCount,
                    cfg().events__ephemeralEventsMaxBytes,
                    cfg().events__ephemeralMaxJournalEntries,
                    cfg().events__ephemeralMaxInFlight,
                    cfg().events__ephemeralMaxJournalBytes,
                    monitorCount
                );
                ramEvictionsSinceLog += result.evictedCount;

                if (result.status == EphemeralStore::InsertStatus::Inserted) {
                    pending.track(monitorCount);
                    ramPublications.emplace_back(newEventPtr, std::move(result.entry));
                } else if (result.status == EphemeralStore::InsertStatus::Duplicate) {
                    newEvent.status = EventWriteStatus::Duplicate;
                } else if (result.status == EphemeralStore::InsertStatus::JournalFull) {
                    newEvent.status = EventWriteStatus::JournalFull;
                } else if (result.status == EphemeralStore::InsertStatus::Backpressure) {
                    newEvent.status = EventWriteStatus::Backpressure;
                } else {
                    newEvent.status = EventWriteStatus::MemoryFull;
                }
            }

            // Wrong-author deletion attempts never affect the RAM store.
            for (const auto &deletion : ramDeletions) {
                auto target = ephemeralStore.lookup(deletion.id);
                if (target && target->packed().pubkey() == deletion.pubkey) {
                    ephemeralStore.remove(deletion.id);
                }
            }

            for (const auto &[event, entry] : ramPublications) {
                for (uint64_t i = 0; i < monitorCount; ++i) {
                    tpReqMonitor.dispatch(i, MsgReqMonitor{MsgReqMonitor::RamEvent{entry}});
                    pending.transferred();
                }
                event->ephemeralSeq = entry->seq;
                event->status = EventWriteStatus::Written;
            }

            // Do not acknowledge deletions until every ReqMonitor has passed
            // all RAM events/replays queued before the deletion committed.
            if (!ramDeletions.empty()) {
                auto barrier = std::make_shared<RamMonitorBarrier>(monitorCount);
                tpReqMonitor.dispatchToAll([barrier]{
                    return MsgReqMonitor{MsgReqMonitor::RamDeletionBarrier{barrier}};
                });
                if (!barrier->wait()) LE << "Timed out waiting for RAM deletion monitor barrier";
            }

            if (ramEvictionsSinceLog) {
                auto now = std::chrono::steady_clock::now();
                if (now - lastRamEvictionLog >= std::chrono::seconds(60)) {
                    LI << "RAM ephemeral insert evictions: n=" << ramEvictionsSinceLog
                       << " resident=" << ephemeralStore.size() << " bytes=" << ephemeralStore.bytes();
                    ramEvictionsSinceLog = 0;
                    lastRamEvictionLog = now;
                }
            }
            } catch (const std::exception &e) {
                LE << "RAM ephemeral processing error: " << e.what();
                for (auto &newEvent : newEvents) {
                    if (newEvent.status == EventWriteStatus::MemoryPending) newEvent.status = EventWriteStatus::MemoryFull;
                }
            } catch (...) {
                LE << "RAM ephemeral processing error: unknown exception";
                for (auto &newEvent : newEvents) {
                    if (newEvent.status == EventWriteStatus::MemoryPending) newEvent.status = EventWriteStatus::MemoryFull;
                }
            }

            // Log

            for (auto &newEvent : newEvents) {
                PackedEventView packed(newEvent.packedStr);
                auto eventIdHex = to_hex(packed.id());
                std::string message;
                bool written = false;

                if (newEvent.status == EventWriteStatus::Written) {
                    if (newEvent.ephemeralDeleted) {
                        LI << "Accepted ephemeral event deleted in same batch. id=" << eventIdHex;
                    } else if (newEvent.ephemeralSeq) {
                        LI << "Accepted ephemeral event in RAM. id=" << eventIdHex << " seq=" << newEvent.ephemeralSeq;
                    } else {
                        LI << "Inserted event. id=" << eventIdHex << " levId=" << newEvent.levId;
                    }
                    written = true;
                    if (!newEvent.warningMsg.empty()) message = newEvent.warningMsg;
                } else if (newEvent.status == EventWriteStatus::Duplicate) {
                    message = "duplicate: have this event";
                    written = true;
                } else if (newEvent.status == EventWriteStatus::MemoryPending) {
                    message = "memory-limit: ephemeral processing failed";
                } else if (newEvent.status == EventWriteStatus::MemoryFull) {
                    message = "memory-limit: ephemeral event exceeds the configured memory budget";
                } else if (newEvent.status == EventWriteStatus::JournalFull) {
                    message = "memory-limit: ephemeral handoff journal full, retry later";
                } else if (newEvent.status == EventWriteStatus::Backpressure) {
                    message = "memory-limit: too many ephemeral events in flight, retry later";
                } else if (newEvent.status == EventWriteStatus::Replaced) {
                    message = "replaced: have newer event";
                } else if (newEvent.status == EventWriteStatus::Deleted) {
                    message = "deleted: user requested deletion";
                }

                if (newEvent.status != EventWriteStatus::Written) {
                    LI << "Rejected event. " << message << ", id=" << eventIdHex;
                }

                MsgWriter::AddEvent *addEventMsg = static_cast<MsgWriter::AddEvent*>(newEvent.userData);

                sendOKResponse(addEventMsg->connId, eventIdHex, written, message);
            }

            newEvents.clear();
        };

        auto drainInbox = [&](bool wait) {
            auto drained = wait ? thr.inbox.pop_all() : thr.inbox.pop_all_no_wait();
            if (drained.empty()) return;

            pm.writerBatchMsgsLast.store(drained.size());
            pm.writerBatchMsgsTotal.fetch_add(drained.size(), std::memory_order_relaxed);
            pm.writerBatchesTotal.fetch_add(1, std::memory_order_relaxed);

            for (auto &newMsg : drained) {
                if (auto *closeMsg = std::get_if<MsgWriter::CloseConn>(&newMsg.msg)) {
                    closedConns.insert(closeMsg->connId);
                    continue;
                }
                auto *add = std::get_if<MsgWriter::AddEvent>(&newMsg.msg);
                if (!add) continue;
                if (closedConns.contains(add->connId)) continue;

                std::string rejectReason;
                if (!fairQueue.enqueue(std::move(newMsg), rejectReason) && !rejectReason.empty()) {
                    PackedEventView packed(add->packedStr);
                    auto eventIdHex = to_hex(packed.id());
                    sendOKResponse(add->connId, eventIdHex, false, rejectReason);
                }
            }
        };

        while (1) {
            bool negentropyEnabled = cfg().relay__negentropy__enabled;
            if (negentropyEnabled != lastNegentropyEnabled) {
                if (negentropyEnabled) {
                    LW << "negentropy re-enabled: existing precomputed trees may be stale; rebuild with strfry negentropy build";
                } else {
                    LI << "negentropy disabled: skipping precomputed tree maintenance";
                }
                lastNegentropyEnabled = negentropyEnabled;
            }

            auto now = std::chrono::steady_clock::now();
            if (now - lastClosedPrune >= std::chrono::seconds(60)) {
                closedConns.clear();
                lastClosedPrune = now;
            }

            if (fairQueue.empty()) {
                if (!newEvents.empty()) {
                    flushEvents();
                    acceptedMsgs.clear();
                    lastFlush = std::chrono::steady_clock::now();
                }
                drainInbox(true);
            } else {
                drainInbox(false);
            }

            auto currentMsgOpt = fairQueue.popNext(closedConns);
            if (!currentMsgOpt) continue;
            MsgWriter &currentMsg = *currentMsgOpt;

            auto *msg = std::get_if<MsgWriter::AddEvent>(&currentMsg.msg);
            if (!msg) continue;

            tao::json::value evJson = tao::json::from_string(msg->jsonStr);
            EventSourceType sourceType = msg->ipAddr.size() == 4 ? EventSourceType::IP4 : EventSourceType::IP6;
            std::string okMsg;
            auto res = [&]() {
                HistTimer timer(pm.writerPluginSeconds);
                return writePolicyPlugin.acceptEvent(cfg().relay__writePolicy__plugin, evJson, sourceType, msg->ipAddr, msg->authed, okMsg);
            }();

            if (res == PluginEventSifterResult::Accept) {
                acceptedMsgs.emplace_back(std::move(currentMsg));
                auto *kept = std::get_if<MsgWriter::AddEvent>(&acceptedMsgs.back().msg);
                newEvents.emplace_back(std::move(kept->packedStr), std::move(kept->jsonStr), kept);
                newEvents.back().acceptedOrder = ++nextAcceptedOrder;
                newEvents.back().warningMsg = std::move(okMsg);
            } else {
                PackedEventView packed(msg->packedStr);
                auto eventIdHex = to_hex(packed.id());

                if (okMsg.size()) LI << "[" << msg->connId << "] write policy blocked event " << eventIdHex << " ip=" << renderIP(msg->ipAddr) << ": " << okMsg;

                sendOKResponse(msg->connId, eventIdHex, res == PluginEventSifterResult::ShadowReject, okMsg);
            }

            if (!newEvents.empty()) {
                auto flushNow = std::chrono::steady_clock::now();
                if (newEvents.size() >= kWriteFlushMaxEvents || flushNow - lastFlush >= kWriteFlushInterval) {
                    flushEvents();
                    acceptedMsgs.clear();
                    lastFlush = std::chrono::steady_clock::now();
                }
            }
        }
}
