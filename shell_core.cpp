// ═══════════════════════════════════════════════════════════════════════
//  shell_core.cpp  –  Custom Linux Shell  (Backend / OS Logic)
//  Group 04 | Cybersecurity (CYS Blue) | PAF-IAST
//
//  Implements:
//    • Command parsing & tokenisation
//    • Process creation  : fork()
//    • Program execution : execvp()
//    • Process waiting   : wait() / waitpid()
//    • Single-pipe       : pipe()
//    • Background exec   : cmd &
//    • Built-ins         : cd, history, exit
//    • Command logging   : shell_log.txt
//    • Security checks   : block / warn on dangerous commands
// ═══════════════════════════════════════════════════════════════════════

#include "shell_core.h"

#include <iostream>
#include <sstream>
#include <fstream>
#include <vector>
#include <string>
#include <algorithm>
#include <cstring>
#include <ctime>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <fcntl.h>
#include <errno.h>

// ─── Constants ──────────────────────────────────────────────────────────────

static const std::string LOG_FILE = "shell_log.txt";

// Commands that are completely BLOCKED
static const std::vector<std::string> BLOCKED_CMDS = {
    "rm -rf /", "rm -rf /*", ":(){ :|:& };:", "mkfs", "dd if=/dev/zero",
    "shutdown", "reboot", "halt", "poweroff", "init 0", "init 6"
};

// Commands that trigger a WARNING but are still allowed
static const std::vector<std::string> SUSPICIOUS_CMDS = {
    "rm", "chmod 777", "wget", "curl", "nc", "netcat",
    "nmap", "tcpdump", "wireshark", "kill", "killall",
    "sudo", "su", "passwd", "iptables", "ufw"
};

// ─── Module-level state ──────────────────────────────────────────────────────

static std::vector<std::string> s_history;
static std::ofstream            s_logStream;

// ─── Helpers ─────────────────────────────────────────────────────────────────

static std::string timestamp() {
    std::time_t t = std::time(nullptr);
    char buf[64];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", std::localtime(&t));
    return std::string(buf);
}

static void log_command(const std::string& cmd, const std::string& status) {
    if (s_logStream.is_open()) {
        s_logStream << "[" << timestamp() << "] [" << status << "] " << cmd << "\n";
        s_logStream.flush();
    }
}

// Tokenise a string by whitespace into a vector<string>
static std::vector<std::string> tokenise(const std::string& line) {
    std::vector<std::string> tokens;
    std::istringstream iss(line);
    std::string tok;
    while (iss >> tok) tokens.push_back(tok);
    return tokens;
}

// Convert vector<string> to vector<char*> suitable for execvp (null-terminated)
static std::vector<char*> to_argv(const std::vector<std::string>& tokens) {
    std::vector<char*> argv;
    for (const auto& t : tokens)
        argv.push_back(const_cast<char*>(t.c_str()));
    argv.push_back(nullptr);
    return argv;
}

// Check whether the command line matches any blocked pattern
static bool is_blocked(const std::string& line) {
    for (const auto& b : BLOCKED_CMDS) {
        if (line.find(b) != std::string::npos) return true;
    }
    return false;
}

// Check whether the first token matches any suspicious keyword
static bool is_suspicious(const std::string& line) {
    std::vector<std::string> tokens = tokenise(line);
    if (tokens.empty()) return false;
    for (const auto& s : SUSPICIOUS_CMDS) {
        // Match if suspicious keyword appears anywhere as a full token
        for (const auto& t : tokens) {
            if (t == s) return true;
        }
        // Also match multi-word suspicious phrases
        if (line.find(s) != std::string::npos) return true;
    }
    return false;
}

// Capture output of a child process via a pipe (returns stdout as string)
// Runs: /bin/sh -c <cmd>  so that shell features (redirection etc.) work
static std::string capture_output(const char* cmd) {
    std::string result;
    int pipefd[2];
    if (pipe(pipefd) == -1) return "[pipe error]";

    pid_t pid = fork();
    if (pid == 0) {
        // Child: redirect stdout & stderr to write end of pipe
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        execl("/bin/sh", "sh", "-c", cmd, nullptr);
        _exit(127);
    } else {
        // Parent: read from read end
        close(pipefd[1]);
        char buf[512];
        ssize_t n;
        while ((n = read(pipefd[0], buf, sizeof(buf) - 1)) > 0) {
            buf[n] = '\0';
            result += buf;
        }
        close(pipefd[0]);
        int status;
        waitpid(pid, &status, 0);
    }
    return result;
}

// ─── Single-pipe execution: cmd1 | cmd2 ─────────────────────────────────────

static std::string execute_pipe(const std::string& left, const std::string& right) {
    std::vector<std::string> ltok = tokenise(left);
    std::vector<std::string> rtok = tokenise(right);
    if (ltok.empty() || rtok.empty()) return "[pipe syntax error]";

    std::vector<char*> largv = to_argv(ltok);
    std::vector<char*> rargv = to_argv(rtok);

    int pipefd[2];
    if (pipe(pipefd) == -1) return "[pipe() failed]";

    // Capture right-side output for the GUI
    int capture_pipe[2];
    if (pipe(capture_pipe) == -1) return "[pipe() failed]";

    pid_t pid_left = fork();
    if (pid_left == 0) {
        // Left child: stdout → pipefd[1]
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        close(capture_pipe[0]);
        close(capture_pipe[1]);
        execvp(largv[0], largv.data());
        std::cerr << "execvp: " << largv[0] << ": " << strerror(errno) << "\n";
        _exit(1);
    }

    pid_t pid_right = fork();
    if (pid_right == 0) {
        // Right child: stdin ← pipefd[0], stdout → capture_pipe[1]
        close(pipefd[1]);
        dup2(pipefd[0], STDIN_FILENO);
        close(pipefd[0]);
        close(capture_pipe[0]);
        dup2(capture_pipe[1], STDOUT_FILENO);
        dup2(capture_pipe[1], STDERR_FILENO);
        close(capture_pipe[1]);
        execvp(rargv[0], rargv.data());
        std::cerr << "execvp: " << rargv[0] << ": " << strerror(errno) << "\n";
        _exit(1);
    }

    // Parent
    close(pipefd[0]);
    close(pipefd[1]);
    close(capture_pipe[1]);

    std::string output;
    char buf[512];
    ssize_t n;
    while ((n = read(capture_pipe[0], buf, sizeof(buf) - 1)) > 0) {
        buf[n] = '\0';
        output += buf;
    }
    close(capture_pipe[0]);

    waitpid(pid_left,  nullptr, 0);
    waitpid(pid_right, nullptr, 0);
    return output;
}

// ─── Public API ──────────────────────────────────────────────────────────────

void shell_init() {
    s_logStream.open(LOG_FILE, std::ios::app);
    if (!s_logStream.is_open()) {
        std::cerr << "[shell_core] Warning: cannot open " << LOG_FILE << "\n";
    }
    log_command("--- Shell session started ---", "INFO");
}

std::string shell_get_cwd() {
    char buf[1024];
    if (getcwd(buf, sizeof(buf))) return std::string(buf);
    return "?";
}

std::vector<std::string> shell_get_history() {
    return s_history;
}

std::string shell_get_log_path() {
    return LOG_FILE;
}

CommandResult shell_execute(const std::string& rawLine) {
    CommandResult res;
    res.blocked    = false;
    res.suspicious = false;
    res.exitCode   = 0;

    // Trim whitespace
    std::string line = rawLine;
    while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) line.erase(line.begin());
    while (!line.empty() && (line.back()  == ' ' || line.back()  == '\t')) line.pop_back();

    if (line.empty()) {
        res.output = "";
        return res;
    }

    // ── Record in history ────────────────────────────────────────────────────
    s_history.push_back(line);

    // ── Security: blocked commands ───────────────────────────────────────────
    if (is_blocked(line)) {
        res.blocked   = true;
        res.output    = "🚫 BLOCKED: This command is restricted by the security policy.\n"
                        "Command: " + line;
        res.logEntry  = "[BLOCKED] " + line;
        log_command(line, "BLOCKED");
        return res;
    }

    // ── Security: suspicious commands ────────────────────────────────────────
    if (is_suspicious(line)) {
        res.suspicious = true;
        // We still execute — just warn
    }

    // ── Built-in: exit ───────────────────────────────────────────────────────
    if (line == "exit" || line == "quit") {
        res.output   = "exit";
        res.logEntry = "[EXIT] Shell closed by user";
        log_command(line, "EXIT");
        return res;
    }

    // ── Built-in: history ────────────────────────────────────────────────────
    if (line == "history") {
        std::string out;
        for (size_t i = 0; i < s_history.size(); ++i) {
            out += std::to_string(i + 1) + "  " + s_history[i] + "\n";
        }
        res.output   = out.empty() ? "(no history)" : out;
        res.logEntry = "[BUILTIN] history";
        log_command(line, "BUILTIN");
        return res;
    }

    // ── Built-in: cd ─────────────────────────────────────────────────────────
    std::vector<std::string> tokens = tokenise(line);
    if (!tokens.empty() && tokens[0] == "cd") {
        std::string target = (tokens.size() > 1) ? tokens[1] : std::string(getenv("HOME") ? getenv("HOME") : "/");
        if (chdir(target.c_str()) == 0) {
            res.output = "Changed directory to: " + shell_get_cwd();
        } else {
            res.output   = "cd: " + target + ": " + strerror(errno);
            res.exitCode = 1;
        }
        res.logEntry = "[BUILTIN] " + line;
        log_command(line, "BUILTIN");
        return res;
    }

    // ── Background execution: cmd & ──────────────────────────────────────────
    bool background = false;
    if (!line.empty() && line.back() == '&') {
        background = true;
        line.pop_back();
        while (!line.empty() && line.back() == ' ') line.pop_back();
    }

    // ── Single pipe ──────────────────────────────────────────────────────────
    size_t pipePos = line.find('|');
    if (pipePos != std::string::npos) {
        std::string left  = line.substr(0, pipePos);
        std::string right = line.substr(pipePos + 1);
        res.output   = execute_pipe(left, right);
        res.logEntry = (res.suspicious ? "[SUSPICIOUS] " : "[PIPE] ") + rawLine;
        log_command(rawLine, res.suspicious ? "SUSPICIOUS" : "PIPE");
        return res;
    }

    // ── Normal foreground / background command ───────────────────────────────
    if (background) {
        // Fork and detach; don't capture output (background)
        pid_t pid = fork();
        if (pid == 0) {
            setsid(); // new session
            std::vector<char*> argv = to_argv(tokens);
            execvp(argv[0], argv.data());
            _exit(1);
        }
        res.output   = "[Background] PID " + std::to_string(pid) + " started: " + line;
        res.logEntry = "[BACKGROUND] " + rawLine;
        log_command(rawLine, "BACKGROUND");
        return res;
    }

    // Foreground: use capture_output so the GUI can display results
    res.output   = capture_output(line.c_str());
    res.logEntry = (res.suspicious ? "[SUSPICIOUS] " : "[EXEC] ") + rawLine;
    log_command(rawLine, res.suspicious ? "SUSPICIOUS" : "EXEC");

    if (res.output.empty()) res.output = "(command executed — no output)";
    return res;
}
