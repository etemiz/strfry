BIN  ?= strfry
APPS ?= dbutils relay mesh
OPT  ?= -O3 -g

include golpe/rules.mk

LDLIBS += -lsecp256k1 -lzstd
INCS += -Iexternal/negentropy/cpp

build/StrfryTemplates.h: $(shell find src/tmpls/ -type f -name '*.tmpl')
	PERL5LIB=golpe/vendor/ perl golpe/external/templar/templar.pl src/tmpls/ strfrytmpl $@

src/apps/relay/RelayWebsocket.o: build/StrfryTemplates.h

.PHONY: test-subid
test-subid: build/subid_tests
	build/subid_tests

build/subid_tests: test/SubIdTests.cpp build/golpe.h
	$(CXX) $(CXXFLAGS) $(INCS) $< -o $@

.PHONY: test-ephemeral-store
test-ephemeral-store: build/ephemeral_store_tests
	build/ephemeral_store_tests

build/ephemeral_store_tests: test/EphemeralStoreTests.cpp src/EphemeralStore.h build/golpe.h
	$(CXX) $(CXXFLAGS) $(INCS) $< -o $@ $(LDLIBS)

.PHONY: test-ephemeral-fuzz
test-ephemeral-fuzz: build/ephemeral_store_fuzz
	build/ephemeral_store_fuzz

build/ephemeral_store_fuzz: test/EphemeralStoreFuzz.cpp src/EphemeralStore.h build/golpe.h
	$(CXX) $(CXXFLAGS) $(INCS) $< -o $@ $(LDLIBS)

.PHONY: test-writer-admission
test-writer-admission: build/writer_admission_tests
	build/writer_admission_tests

build/writer_admission_tests: test/WriterAdmissionTests.cpp src/apps/relay/WriterAdmission.h
	$(CXX) $(CXXFLAGS) $(INCS) $< -o $@ -pthread

.PHONY: test-fair-writer-queue
test-fair-writer-queue: build/fair_writer_queue_tests
	build/fair_writer_queue_tests

build/fair_writer_queue_tests: test/FairWriterQueueTests.cpp src/apps/relay/FairWriterQueue.h src/apps/relay/WriterAdmission.h
	$(CXX) $(CXXFLAGS) $(INCS) $< -o $@ -pthread

.PHONY: test-fair-key-queue
test-fair-key-queue: build/fair_key_queue_tests
	build/fair_key_queue_tests

build/fair_key_queue_tests: test/FairKeyQueueTests.cpp src/apps/relay/FairKeyQueue.h
	$(CXX) $(CXXFLAGS) $(INCS) $< -o $@ -pthread

.PHONY: test-conn-limiter
test-conn-limiter: build/conn_limiter_tests
	build/conn_limiter_tests

build/conn_limiter_tests: test/ConnLimiterTests.cpp src/apps/relay/ConnLimiter.h
	$(CXX) $(CXXFLAGS) $(INCS) $< -o $@ -pthread

.PHONY: test-thread-pool
test-thread-pool: build/thread_pool_tests
	build/thread_pool_tests

build/thread_pool_tests: test/ThreadPoolTests.cpp src/ThreadPool.h
	$(CXX) $(CXXFLAGS) $(INCS) $< -o $@ -pthread
