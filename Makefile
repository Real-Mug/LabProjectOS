# ═══════════════════════════════════════════════════════════════
#  Makefile — Custom Linux Shell with Security Monitoring
#  Group 04 | CYS Blue | PAF-IAST
#
#  Usage:
#    make          →  compile everything
#    make run      →  compile + launch the GUI
#    make clean    →  remove compiled files
#
#  Requirements:
#    sudo apt install g++ libgtk-3-dev
# ═══════════════════════════════════════════════════════════════

CXX      = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2
GTK_FLAGS = $(shell pkg-config --cflags --libs gtk+-3.0)

TARGET   = secureshell

SRCS     = shell_core.cpp shell_gui.cpp
OBJS     = shell_core.o shell_gui.o

# ── Default target ──────────────────────────────────────────────
all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(GTK_FLAGS)
	@echo ""
	@echo "  ✔  Build successful!  Run with:  ./$(TARGET)"
	@echo ""

# ── Object files ────────────────────────────────────────────────
shell_core.o: shell_core.cpp shell_core.h
	$(CXX) $(CXXFLAGS) -c shell_core.cpp -o shell_core.o

shell_gui.o: shell_gui.cpp shell_core.h
	$(CXX) $(CXXFLAGS) $(shell pkg-config --cflags gtk+-3.0) -c shell_gui.cpp -o shell_gui.o

# ── Run ─────────────────────────────────────────────────────────
run: all
	./$(TARGET)

# ── Clean ───────────────────────────────────────────────────────
clean:
	rm -f $(OBJS) $(TARGET) shell_log.txt
	@echo "  ✔  Cleaned."

.PHONY: all run clean
