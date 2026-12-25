#include "apps/relay/FairWriterQueue.h"
#include "apps/relay/WriterAdmission.h"

#include <atomic>
#include <cassert>
#include <iostream>
#include <memory>
#include <string>
#include <variant>

struct ConnState {
    std::atomic<bool> closed{false};
    bool isClosed() const { return closed.load(); }
};

struct Message {
    struct AddEvent {
        std::string fairKey;
        uint8_t fairPriority;
        std::shared_ptr<ConnState> connState;
        WriterAdmission::Reservation reservation;
    };
    std::variant<AddEvent> msg;
};

static Message message(std::string key, uint8_t priority, std::shared_ptr<ConnState> state) {
    return Message{Message::AddEvent{std::move(key), priority, std::move(state), {}}};
}

int main() {
    auto open = std::make_shared<ConnState>();
    FairWriterQueue<Message> queue;
    for (int i = 0; i < 20; ++i) queue.enqueue(message("trusted", 2, open));
    int trusted = 0;
    for (int i = 0; i < 100; ++i) {
        queue.enqueue(message("normal", 1, open));
        auto result = queue.popNext();
        assert(result);
        if (std::get<Message::AddEvent>(result->msg).fairKey == "trusted") ++trusted;
    }
    assert(trusted > 0); // Continuous light traffic must not starve a heavy key.

    FairWriterQueue<Message> weighted;
    for (int i = 0; i < 1000; ++i) {
        weighted.enqueue(message("high", 2, open));
        weighted.enqueue(message("low", 1, open));
    }
    int high = 0, low = 0;
    for (int i = 0; i < 300; ++i) {
        auto result = weighted.popNext();
        assert(result);
        if (std::get<Message::AddEvent>(result->msg).fairKey == "high") ++high;
        else ++low;
    }
    assert(high > low && low > 0);

    FairWriterQueue<Message> roundRobin;
    for (int i = 0; i < 3; ++i) {
        roundRobin.enqueue(message("one", 1, open));
        roundRobin.enqueue(message("two", 1, open));
    }
    for (int i = 0; i < 6; ++i) {
        auto result = roundRobin.popNext();
        assert(result);
        assert(std::get<Message::AddEvent>(result->msg).fairKey == (i % 2 ? "two" : "one"));
    }
    assert(roundRobin.empty());

    WriterAdmission::Limits limits;
    limits.totalEvents = limits.normalEvents = 2;
    WriterAdmission admission(limits);
    auto closed = std::make_shared<ConnState>();
    FairWriterQueue<Message> dropped;
    for (int i = 0; i < 2; ++i) {
        auto item = message("closed", 1, closed);
        auto &add = std::get<Message::AddEvent>(item.msg);
        assert(admission.acquire(add.fairKey, 1, 1, add.reservation) == WriterAdmission::Result::Accepted);
        dropped.enqueue(std::move(item));
    }
    closed->closed.store(true);
    assert(!dropped.popNext());
    assert(dropped.empty());
    WriterAdmission::Reservation slot;
    assert(admission.acquire("closed", 1, 1, slot) == WriterAdmission::Result::Accepted);

    std::cout << "Fair writer queue tests passed\n";
}
