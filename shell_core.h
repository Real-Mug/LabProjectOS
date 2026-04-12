#ifndef SHELL_CORE_H
#define SHELL_CORE_H

#include <string>
#include <vector>
#include <functional>

// ─────────────────────────────────────────────
//  Result returned to the GUI after every command
// ─────────────────────────────────────────────
struct CommandResult {
    std::string output;      // stdout/stderr captured from the command
    std::string logEntry;    // what was written to the log file
    bool blocked;            // true  → command was blocked by security policy
    bool suspicious;         // true  → warning was issued (but not blocked)
    int  exitCode;           // exit code of the child process (0 = success)
};

// ─────────────────────────────────────────────
//  Core shell API  (implemented in shell_core.cpp)
// ─────────────────────────────────────────────

// Initialise the logging subsystem (creates/opens shell_log.txt)
void shell_init();

// Execute a raw command line entered by the user.
// Supports: built-ins (cd, history, exit), single pipe (cmd1 | cmd2),
// background execution (cmd &), and normal foreground commands.
CommandResult shell_execute(const std::string& commandLine);

// Return the full command history as a vector of strings
std::vector<std::string> shell_get_history();

// Return the current working directory
std::string shell_get_cwd();

// Return the log file path
std::string shell_get_log_path();

#endif // SHELL_CORE_H
