# FK-CERT/1 Fisher-KPP crossing-certificate deliverable.
#
#   make            build bin/cert_verifier and bin/fkpp_solve
#   make check      build and run both built-in selftest suites
#   make edge       emit the six adversarial fixtures and verify them
#   make bench      generate the 100k-certificate benchmark corpus in /tmp
#   make acceptance run the stdlib acceptance suite (builds everything)
#   make clean      remove bin/
#
# Override the compiler with `make CXX=clang++` or `CXX=/path/to/g++ make`.

# Resolve the C++20 compiler with the same fallback chain as build.sh:
# honor CXX from the environment/command line; else g++ on PATH; else the
# Zig 0.13 clang wrapper bootstrapped at ~/.local/bin/g++.
ifeq ($(origin CXX),default)
  ifneq ($(shell command -v g++ 2>/dev/null),)
    CXX := g++
  else ifneq ($(wildcard $(HOME)/.local/bin/g++),)
    CXX := $(HOME)/.local/bin/g++
  endif
endif
CXX      ?= g++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -pthread -Isrc
BIN      := bin
VERIFIER := $(BIN)/cert_verifier
SOLVER   := $(BIN)/fkpp_solve

HEADERS := $(wildcard src/fkpp/*.hpp)

.PHONY: all check selftest edge bench acceptance clean

all: $(VERIFIER) $(SOLVER)

$(BIN):
	mkdir -p $(BIN)

$(VERIFIER): src/cert_verifier.cpp $(HEADERS) | $(BIN)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) $< -o $@

$(SOLVER): src/fkpp_solve.cpp $(HEADERS) | $(BIN)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) $< -o $@

check: all
	$(VERIFIER) selftest
	$(SOLVER) selftest

selftest: check

edge: all
	$(SOLVER) edgecases --out out/edge --json
	$(VERIFIER) verify out/edge/certs --jobs 2 --engine both --json

bench: all
	$(SOLVER) bench --count 100000 --out /tmp/fkpp-bench-100k.fkcb \
		--format bundle --seed 2611 --json

acceptance: all
	python3 -I scripts/acceptance.py

clean:
	rm -rf $(BIN)
