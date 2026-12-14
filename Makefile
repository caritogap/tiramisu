# Builds the simulator (our design + all baselines) into build/thresholdhh.
# Requires PcapPlusPlus (headers under <prefix>/include/pcapplusplus, libraries under <prefix>/lib) and libpcap.
# Run third_party/bitmatcher/fetch_bitmatcher.sh once first (BitMatcher's code is not redistributed here).
PCAPPP ?= /usr/local
CXX ?= g++
CXXFLAGS ?= -w -O3 -march=native -g -flto -DNDEBUG
INCLUDE := -Isrc -Ithird_party/bitmatcher -I$(PCAPPP)/include
LDFLAGS := -L$(PCAPPP)/lib/pcapplusplus -L$(PCAPPP)/lib -lPcap++ -lPacket++ -lCommon++ -lpcap -pthread -lstdc++ -lm

build/thresholdhh: src/thresholdhh.cpp src/bitmatcher_wrap.cpp src/pq_array.cpp $(wildcard src/*.hpp src/*.h) third_party/bitmatcher/BitMatcher.h
	mkdir -p build
	$(CXX) $(CXXFLAGS) $(INCLUDE) -c src/bitmatcher_wrap.cpp -o build/bitmatcher_wrap.o
	$(CXX) $(CXXFLAGS) $(INCLUDE) src/thresholdhh.cpp src/pq_array.cpp build/bitmatcher_wrap.o $(LDFLAGS) -o $@

third_party/bitmatcher/BitMatcher.h:
	@echo "Run third_party/bitmatcher/fetch_bitmatcher.sh first"; exit 1

clean:
	rm -rf build
.PHONY: clean
