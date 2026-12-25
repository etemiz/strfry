#pragma once

#include <iostream>
#include <memory>
#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <string_view>
#include <vector>

#include <hoytech/time.h>
#include <hoytech/hex.h>
#include <hoytech/file_change_monitor.h>
#include <SessionToken.h>
#include <uWebSockets/src/uWS.h>
#include <tao/json.hpp>

#include "golpe.h"

#include "Subscription.h"
#include "ThreadPool.h"
#include "events.h"
#include "EphemeralStore.h"
#include "filters.h"
#include "jsonParseUtils.h"
#include "Decompressor.h"
#include "PrometheusMetrics.h"
#include "WotReader.h"
#include "WriterAdmission.h"
#include "ConnLimiter.h"




struct ConnHighWotState {
    static constexpr size_t kPubkKeyLen = 67; // "pk:" + 64 hex chars

    std::atomic<bool> highWot{false};
    std::atomic<bool> closed{false};
    std::array<char, kPubkKeyLen> pubkKey{};

    void setHighWotKey(const std::string &key) {
        if (key.size() != kPubkKeyLen) return;
        std::memcpy(pubkKey.data(), key.data(), kPubkKeyLen);
        highWot.store(true, std::memory_order_release);
    }

    bool isHighWot() const {
        return highWot.load(std::memory_order_acquire);
    }

    bool isClosed() const { return closed.load(std::memory_order_acquire); }

    std::string_view highWotKey() const {
        return std::string_view(pubkKey.data(), kPubkKeyLen);
    }
};

struct MsgWebsocket : NonCopyable {
    struct Send {
        uint64_t connId;
        std::string payload;
    };

    struct SendBinary {
        uint64_t connId;
        std::string payload;
    };

    struct SendEventToBatch {
        RecipientList list;
        std::string evJson;
        size_t next = 0;
    };

    struct SendEventList {
        uint64_t connId;
        std::vector<std::string> payloads;
        bool compress = false;
    };

    struct Close {
        uint64_t connId;
        std::string reason;
    };

    struct GracefulShutdown {
    };

    using Var = std::variant<Send, SendBinary, SendEventToBatch, SendEventList, GracefulShutdown, Close>;
    Var msg;
    MsgWebsocket(Var &&msg_) : msg(std::move(msg_)) {}
};

struct MsgIngester : NonCopyable {
    struct ClientMessage {
        uint64_t connId;
        std::string ipAddr;
        std::string payload;
        std::shared_ptr<ConnHighWotState> connState;
        std::string fairKey;
        uint8_t fairPriority = 1;
    };

    struct NewConn {
        uint64_t connId;
        std::shared_ptr<ConnHighWotState> highWotState;
        std::string fairKey;
        uint8_t fairPriority = 1;
    };

    struct CloseConn {
        uint64_t connId;
        std::string fairKey;
        uint8_t fairPriority = 1;
    };

    using Var = std::variant<ClientMessage, NewConn, CloseConn>;
    Var msg;
    MsgIngester(Var &&msg_) : msg(std::move(msg_)) {}
};

struct MsgWriter : NonCopyable {
    struct AddEvent {
        uint64_t connId;
        std::string ipAddr;
        std::string packedStr;
        std::string jsonStr;
        Bytes32 authed;
        std::string fairKey;
        uint8_t fairPriority = 1;
        std::shared_ptr<ConnHighWotState> connState;
        WriterAdmission::Reservation reservation;
    };

    using Var = std::variant<AddEvent>;
    Var msg;
    MsgWriter(Var &&msg_) : msg(std::move(msg_)) {}
};

struct MsgReqWorker : NonCopyable {
    struct NewSub {
        Subscription sub;
    };

    struct RemoveSub {
        uint64_t connId;
        SubId subId;
        std::string error{};
        std::string fairKey;
        uint8_t fairPriority = 1;
    };

    struct CloseConn {
        uint64_t connId;
        std::string fairKey;
        uint8_t fairPriority = 1;
    };

    using Var = std::variant<NewSub, RemoveSub, CloseConn>;
    Var msg;
    MsgReqWorker(Var &&msg_) : msg(std::move(msg_)) {}
};

struct RamMonitorBarrier {
    std::mutex mutex;
    std::condition_variable cv;
    size_t remaining;

    explicit RamMonitorBarrier(size_t remaining) : remaining(remaining) {}

    void done() {
        std::lock_guard lock(mutex);
        if (remaining && --remaining == 0) cv.notify_all();
    }

    bool wait() {
        std::unique_lock lock(mutex);
        return cv.wait_for(lock, std::chrono::seconds(5), [&]{ return remaining == 0; });
    }
};

struct MsgReqMonitor : NonCopyable {
    struct NewSub {
        Subscription sub;
    };

    struct RemoveSub {
        uint64_t connId;
        SubId subId;
        std::string error{};
        std::string fairKey;
        uint8_t fairPriority = 1;
    };

    struct CloseConn {
        uint64_t connId;
        std::string fairKey;
        uint8_t fairPriority = 1;
    };

    struct DBChange {
    };

    struct RamEvent {
        EphemeralStore::EntryPtr entry;
    };

    struct RamDeletionBarrier {
        std::shared_ptr<RamMonitorBarrier> barrier;
    };

    using Var = std::variant<NewSub, RemoveSub, CloseConn, DBChange, RamEvent, RamDeletionBarrier>;
    Var msg;
    MsgReqMonitor(Var &&msg_) : msg(std::move(msg_)) {}
};

struct MsgNegentropy : NonCopyable {
    struct NegOpen {
        Subscription sub;
        std::string filterStr;
        std::string negPayload;
        bool highWot = false;
        uint64_t maxSyncEvents = 0;
        std::string fairKey;
        uint8_t fairPriority = 1;
    };

    struct NegMsg {
        uint64_t connId;
        SubId subId;
        std::string negPayload;
        std::string fairKey;
        uint8_t fairPriority = 1;
    };

    struct NegClose {
        uint64_t connId;
        SubId subId;
        std::string error{};
        std::string fairKey;
        uint8_t fairPriority = 1;
    };

    struct CloseConn {
        uint64_t connId;
        std::string fairKey;
        uint8_t fairPriority = 1;
    };

    struct Expire {
    };

    struct Disable {
    };

    using Var = std::variant<NegOpen, NegMsg, NegClose, CloseConn, Expire, Disable>;
    Var msg;
    MsgNegentropy(Var &&msg_) : msg(std::move(msg_)) {}
};

struct AuthStatus {
    char challenge[22];
    Bytes32 authed;
    bool highWot = false;
    uint64_t authAttempts = 0;
    std::string pubkHex;
    std::string pubkKey;
    std::shared_ptr<ConnHighWotState> highWotState;

    AuthStatus(std::string_view c) {
        if (c.size() != 22) throw herr("challenge size not 22 bytes");
        ::memcpy(challenge, c.data(), 22);
    }

    std::string_view challengeSv() const {
        return std::string_view(challenge, sizeof(challenge));
    }

    bool isAuthed() const {
        return !authed.isNull();
    }
};

struct RelayServerCtx {
    secp256k1_context *secpCtx = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
    FilterValidator filterValidator;
    SessionToken::Generator challengeGenerator;
    flat_hash_map<uint64_t, AuthStatus> connIdToAuthStatus;
};

struct RelayServer {
    uS::Async *hubTrigger = nullptr;
    EphemeralStore ephemeralStore;
    WotReader wotReader;
    WriterAdmission writerAdmission;
    ConnLimiter connLimiter;

    // Thread Pools

    ThreadPool<MsgWebsocket> tpWebsocket;
    ThreadPool<MsgIngester> tpIngester;
    ThreadPool<MsgWriter> tpWriter;
    ThreadPool<MsgReqWorker> tpReqWorker;
    ThreadPool<MsgReqMonitor> tpReqMonitor;
    ThreadPool<MsgNegentropy> tpNegentropy;
    std::thread cronThread;
    std::thread signalHandlerThread;

    void run();

    void runWebsocket(ThreadPool<MsgWebsocket>::Thread &thr);

    void runIngester(ThreadPool<MsgIngester>::Thread &thr);
    void ingesterProcessEvent(lmdb::txn &txn, uint64_t connId, flat_hash_map<uint64_t, AuthStatus*> &connIdToAuthStatus, std::string ipAddr, secp256k1_context *secpCtx, const tao::json::value &origJson, std::vector<MsgWriter> &output);
    void ingesterProcessEvent(lmdb::txn &txn, RelayServerCtx &rsctx, uint64_t connId, std::string ipAddr, const tao::json::value &origJson, std::vector<MsgWriter> &output);
    void ingesterProcessReq(lmdb::txn &txn, RelayServerCtx &rsctx, uint64_t connId, const tao::json::value &arr, bool countOnly, std::string &outSubIdStr, std::string fairKey, uint8_t fairPriority);
    void ingesterProcessClose(lmdb::txn &txn, uint64_t connId, const tao::json::value &arr, std::string fairKey, uint8_t fairPriority);
    void ingesterProcessAuth(RelayServerCtx &rsctx, uint64_t connId, const tao::json::value &eventJson);
    void ingesterProcessNegentropy(lmdb::txn &txn, uint64_t connId, const tao::json::value &origJson, bool highWot, std::string fairKey, uint8_t fairPriority);

    void runWriter(ThreadPool<MsgWriter>::Thread &thr);

    void runReqWorker(ThreadPool<MsgReqWorker>::Thread &thr);

    void runReqMonitor(ThreadPool<MsgReqMonitor>::Thread &thr);

    void runNegentropy(ThreadPool<MsgNegentropy>::Thread &thr);

    void runCron();

    void runSignalHandler();

    // Utils (can be called by any thread)

    void sendToConn(uint64_t connId, std::string &&payload) {
        tpWebsocket.dispatch(0, MsgWebsocket{MsgWebsocket::Send{connId, std::move(payload)}});
        hubTrigger->send();
    }

    void sendToConnBinary(uint64_t connId, std::string &&payload) {
        tpWebsocket.dispatch(0, MsgWebsocket{MsgWebsocket::SendBinary{connId, std::move(payload)}});
        hubTrigger->send();
    }

    static constexpr size_t kMaxEventListFrames = 64;
    static constexpr size_t kMaxEventListBytes = 256 * 1024;

    static std::string makeEventReply(const SubId &subId, std::string_view evJson) {
        auto subIdSv = subId.sv();

        std::string reply;
        reply.reserve(13 + subIdSv.size() + evJson.size());

        reply += "[\"EVENT\",\"";
        reply += subIdSv;
        reply += "\",";
        reply += evJson;
        reply += "]";

        return reply;
    }

    void sendEvent(uint64_t connId, const SubId &subId, std::string_view evJson) {
        PROM_INC_RELAY_MSG("EVENT");
        sendToConn(connId, makeEventReply(subId, evJson));
    }

    void sendEventList(uint64_t connId, std::vector<std::string> &&payloads, bool compress) {
        if (payloads.empty()) return;
        tpWebsocket.dispatch(0, MsgWebsocket{MsgWebsocket::SendEventList{connId, std::move(payloads), compress}});
        hubTrigger->send();
    }

    void sendEventToBatch(RecipientList &&list, std::string &&evJson) {
        tpWebsocket.dispatch(0, MsgWebsocket{MsgWebsocket::SendEventToBatch{std::move(list), std::move(evJson)}});
        hubTrigger->send();
    }

    void sendNoticeError(uint64_t connId, std::string &&payload) {
        PROM_INC_RELAY_MSG("NOTICE");
        LI << "sending error to [" << connId << "]: " << payload;
        auto reply = tao::json::value::array({ "NOTICE", std::string("ERROR: ") + payload });
        tpWebsocket.dispatch(0, MsgWebsocket{MsgWebsocket::Send{connId, std::move(tao::json::to_string(reply))}});
        hubTrigger->send();
    }

    void sendClosedError(uint64_t connId, const std::string &subId, std::string &&payload) {
        PROM_INC_RELAY_MSG("CLOSED");
        LI << "sending closed to [" << connId << "]: " << payload;
        auto reply = tao::json::value::array({ "CLOSED", subId, std::string("ERROR: ") + payload });
        tpWebsocket.dispatch(0, MsgWebsocket{MsgWebsocket::Send{connId, std::move(tao::json::to_string(reply))}});
        hubTrigger->send();
    }

    void sendOKResponse(uint64_t connId, std::string_view eventIdHex, bool written, std::string_view message) {
        PROM_INC_RELAY_MSG("OK");
        auto reply = tao::json::value::array({ "OK", eventIdHex, written, message });
        tpWebsocket.dispatch(0, MsgWebsocket{MsgWebsocket::Send{connId, std::move(tao::json::to_string(reply))}});
        hubTrigger->send();
    }

    void closeConn(uint64_t connId, std::string reason) {
        tpWebsocket.dispatch(0, MsgWebsocket{MsgWebsocket::Close{connId, std::move(reason)}});
        hubTrigger->send();
    }

    void sendAuthChallenge(uint64_t connId, std::string_view challenge) {
        PROM_INC_RELAY_MSG("AUTH");
        auto reply = tao::json::value::array({ "AUTH", challenge });
        tpWebsocket.dispatch(0, MsgWebsocket{MsgWebsocket::Send{connId, std::move(tao::json::to_string(reply))}});
        hubTrigger->send();
    }
};
