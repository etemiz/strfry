#include "RelayServer.h"

#include "PluginEventSifter.h"

#include <algorithm>
#include <chrono>


namespace {
constexpr std::size_t kWriteFlushMaxEvents = 500;
constexpr auto kWriteFlushInterval = std::chrono::milliseconds(200);

// RAII timer so a thrown write/plugin error still records the duration.
struct HistTimer {
    PrometheusMetrics::Histogram &hist;
    std::chrono::steady_clock::time_point t0;
    explicit HistTimer(PrometheusMetrics::Histogram &h): hist(h), t0(std::chrono::steady_clock::now()) {}
    ~HistTimer() {
        hist.observe(std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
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

    while(1) {
        auto newMsgs = thr.inbox.pop_all();
        pm.writerBatchMsgsLast.store(newMsgs.size());
        pm.writerBatchMsgsTotal.fetch_add(newMsgs.size(), std::memory_order_relaxed);
        pm.writerBatchesTotal.fetch_add(1, std::memory_order_relaxed);

        // Filter out messages from already closed sockets

        {
            flat_hash_set<uint64_t> closedConns;

            for (auto &newMsg : newMsgs) {
                if (auto msg = std::get_if<MsgWriter::CloseConn>(&newMsg.msg)) closedConns.insert(msg->connId);
            }

            if (closedConns.size()) {
                decltype(newMsgs) newMsgsFiltered;

                for (auto &newMsg : newMsgs) {
                    if (auto msg = std::get_if<MsgWriter::AddEvent>(&newMsg.msg)) {
                        if (!closedConns.contains(msg->connId)) newMsgsFiltered.emplace_back(std::move(newMsg));
                    }
                }

                std::swap(newMsgs, newMsgsFiltered);
            }
        }

        // Prepare messages

        std::vector<EventToWrite> newEvents;
        auto lastFlush = std::chrono::steady_clock::now();

        auto flushEvents = [&]() {
            if (newEvents.empty()) return;

            // Do write

            try {
                HistTimer timer(pm.writerWriteSeconds);
                auto txn = env.txn_rw();
                writeEvents(txn, neFilterCache, newEvents, true, &ephemeralStore);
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
            std::vector<EphemeralStore::EntryPtr> ramPublications;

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
                    std::max<uint64_t>(1, cfg().relay__numThreads__reqMonitor)
                );
                ramEvictionsSinceLog += result.evictedCount;

                if (result.status == EphemeralStore::InsertStatus::Inserted) {
                    newEvent.status = EventWriteStatus::Written;
                    newEvent.ephemeralSeq = result.entry->seq;
                    ramPublications.emplace_back(std::move(result.entry));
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

            for (const auto &entry : ramPublications) {
                tpReqMonitor.dispatchToAll([entry]{
                    return MsgReqMonitor{MsgReqMonitor::RamEvent{entry}};
                });
            }

            // Do not acknowledge deletions until every ReqMonitor has passed
            // all RAM events/replays queued before the deletion committed.
            if (!ramDeletions.empty()) {
                auto barrier = std::make_shared<RamMonitorBarrier>(cfg().relay__numThreads__reqMonitor);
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

        for (auto &newMsg : newMsgs) {
            if (auto msg = std::get_if<MsgWriter::AddEvent>(&newMsg.msg)) {
                tao::json::value evJson = tao::json::from_string(msg->jsonStr);
                EventSourceType sourceType = msg->ipAddr.size() == 4 ? EventSourceType::IP4 : EventSourceType::IP6;
                std::string okMsg;
                auto res = [&]() {
                    HistTimer timer(pm.writerPluginSeconds);
                    return writePolicyPlugin.acceptEvent(cfg().relay__writePolicy__plugin, evJson, sourceType, msg->ipAddr, msg->authed, okMsg);
                }();

                if (res == PluginEventSifterResult::Accept) {
                    newEvents.emplace_back(std::move(msg->packedStr), std::move(msg->jsonStr), msg);
                    newEvents.back().acceptedOrder = ++nextAcceptedOrder;
                    newEvents.back().warningMsg = std::move(okMsg);
                } else {
                    PackedEventView packed(msg->packedStr);
                    auto eventIdHex = to_hex(packed.id());

                    if (okMsg.size()) LI << "[" << msg->connId << "] write policy blocked event " << eventIdHex << " ip=" << renderIP(msg->ipAddr) << ": " << okMsg;

                    sendOKResponse(msg->connId, eventIdHex, res == PluginEventSifterResult::ShadowReject, okMsg);
                }

                if (!newEvents.empty()) {
                    auto now = std::chrono::steady_clock::now();
                    if (newEvents.size() >= kWriteFlushMaxEvents || now - lastFlush >= kWriteFlushInterval) {
                        flushEvents();
                        lastFlush = now;
                    }
                }
            }
        }

        flushEvents();
    }
}
