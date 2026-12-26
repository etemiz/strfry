#include "RelayServer.h"

#include "FairWriterQueue.h"
#include "PluginEventSifter.h"

#include <algorithm>
#include <chrono>
#include <deque>
#include <thread>


namespace {
using HistTimer = PrometheusMetrics::HistTimer;
}


void RelayServer::runWriter(ThreadPool<MsgWriter>::Thread &thr) {
    PluginEventSifter writePolicyPlugin;
    auto &pm = PrometheusMetrics::getInstance();
    NegentropyFilterCache neFilterCache;
    uint64_t ramEvictionsSinceLog = 0;
    uint64_t nextAcceptedOrder = 0;
    auto lastRamEvictionLog = std::chrono::steady_clock::now() - std::chrono::seconds(60);

    FairWriterQueue<MsgWriter> fairQueue;
    bool lastNegentropyEnabled = cfg().relay__negentropy__enabled;
    if (!lastNegentropyEnabled) LI << "negentropy disabled: skipping precomputed tree maintenance";

    std::deque<MsgWriter> acceptedMsgs;
    std::vector<EventToWrite> newEvents;
    auto lastFlush = std::chrono::steady_clock::now();
    auto batchStarted = std::chrono::steady_clock::now();

    auto maxFlushEvents = [&]() -> std::size_t {
        uint64_t n = cfg().relay__writeFlush__maxEvents;
        return static_cast<std::size_t>(n ? n : 1);
    };
    auto flushInterval = [&]() -> std::chrono::milliseconds {
        uint64_t ms = cfg().relay__writeFlush__intervalMs;
        return std::chrono::milliseconds(ms ? ms : 1);
    };
    auto batchWindow = [&]() -> std::chrono::milliseconds {
        return std::chrono::milliseconds(cfg().relay__writeFlush__batchWindowMs);
    };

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

            pm.writerFlushMsgsLast.store(newEvents.size());
            pm.writerFlushMsgsTotal.fetch_add(newEvents.size(), std::memory_order_relaxed);
            pm.writerFlushesTotal.fetch_add(1, std::memory_order_relaxed);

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
                auto *add = std::get_if<MsgWriter::AddEvent>(&newMsg.msg);
                if (!add) continue;
                if (add->connState && add->connState->isClosed()) continue;

                fairQueue.enqueue(std::move(newMsg));
            }
        };

        while (1) {
            bool negentropyEnabled = cfg().relay__negentropy__enabled;
            if (negentropyEnabled != lastNegentropyEnabled) {
                if (negentropyEnabled) {
                    LW << "negentropy re-enabled: precomputed trees may be stale; a clean rebuild is required (negentropy build does not remove deleted entries)";
                } else {
                    LI << "negentropy disabled: skipping precomputed tree maintenance";
                }
                lastNegentropyEnabled = negentropyEnabled;
            }

            auto idleBatchMs = batchWindow();

            if (fairQueue.empty()) {
                if (idleBatchMs.count() == 0) {
                    if (!newEvents.empty()) {
                        flushEvents();
                        acceptedMsgs.clear();
                        lastFlush = std::chrono::steady_clock::now();
                    }
                    drainInbox(true);
                } else {
                    drainInbox(false);
                    if (fairQueue.empty()) {
                        if (!newEvents.empty()) {
                            auto now = std::chrono::steady_clock::now();
                            if (newEvents.size() >= maxFlushEvents() || now - batchStarted >= idleBatchMs) {
                                flushEvents();
                                acceptedMsgs.clear();
                                lastFlush = now;
                                continue;
                            }
                            auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                                batchStarted + idleBatchMs - now);
                            if (remaining.count() <= 0) {
                                flushEvents();
                                acceptedMsgs.clear();
                                lastFlush = now;
                                continue;
                            }
                            std::this_thread::sleep_for(std::min(remaining, std::chrono::milliseconds(5)));
                            continue;
                        }
                        drainInbox(true);
                        if (fairQueue.empty()) continue;
                    }
                }
            } else {
                drainInbox(false);
            }

            auto currentMsgOpt = fairQueue.popNext();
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
                if (newEvents.empty()) batchStarted = std::chrono::steady_clock::now();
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
                bool due = newEvents.size() >= maxFlushEvents();
                if (!due) {
                    if (idleBatchMs.count() == 0) {
                        due = flushNow - lastFlush >= flushInterval();
                    } else {
                        due = flushNow - batchStarted >= idleBatchMs;
                    }
                }
                if (due) {
                    flushEvents();
                    acceptedMsgs.clear();
                    lastFlush = std::chrono::steady_clock::now();
                }
            }
        }
}
