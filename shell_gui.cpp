// ═══════════════════════════════════════════════════════════════════════
//  shell_gui.cpp  –  GTK3 Graphical Interface for the Custom Linux Shell
//  Group 04 | Cybersecurity (CYS Blue) | PAF-IAST
//
//  Layout:
//    ┌─────────────────────────────────────────────────────┐
//    │  Header bar: title + CWD label + Log button         │
//    ├─────────────────────────────────────────────────────┤
//    │  Terminal output area (scrollable dark text view)   │
//    ├─────────────────────────────────────────────────────┤
//    │  Status bar (READY / BLOCKED / SUSPICIOUS)          │
//    ├─────────────────────────────────────────────────────┤
//    │  Input row: prompt label | entry | Run | Clear      │
//    └─────────────────────────────────────────────────────┘
//    Side panel (right): Command History list
// ═══════════════════════════════════════════════════════════════════════

#include "shell_core.h"

#include <gtk/gtk.h>
#include <string>
#include <vector>
#include <sstream>

// ─── Global widget handles ───────────────────────────────────────────────────

static GtkWidget* g_window       = nullptr;
static GtkWidget* g_terminal_tv  = nullptr;   // GtkTextView  – terminal output
static GtkWidget* g_entry        = nullptr;   // GtkEntry     – command input
static GtkWidget* g_status_label = nullptr;   // GtkLabel     – status bar
static GtkWidget* g_cwd_label    = nullptr;   // GtkLabel     – current directory
static GtkWidget* g_hist_store   = nullptr;   // GtkListStore – history panel

static GtkTextBuffer* g_tbuf = nullptr;

// ─── Colour tags (applied to terminal output) ────────────────────────────────
static GtkTextTag* g_tag_prompt    = nullptr;
static GtkTextTag* g_tag_output    = nullptr;
static GtkTextTag* g_tag_blocked   = nullptr;
static GtkTextTag* g_tag_warning   = nullptr;
static GtkTextTag* g_tag_info      = nullptr;

// ─── Helpers ─────────────────────────────────────────────────────────────────

static void terminal_append(const std::string& text, GtkTextTag* tag) {
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(g_tbuf, &end);
    if (tag)
        gtk_text_buffer_insert_with_tags(g_tbuf, &end, text.c_str(), -1, tag, nullptr);
    else
        gtk_text_buffer_insert(g_tbuf, &end, text.c_str(), -1);

    // Auto-scroll to bottom
    GtkTextMark* mark = gtk_text_buffer_get_mark(g_tbuf, "insert");
    gtk_text_view_scroll_mark_onscreen(GTK_TEXT_VIEW(g_terminal_tv), mark);
}

static void update_cwd() {
    std::string cwd = shell_get_cwd();
    std::string label = "  📁 " + cwd + "  ";
    gtk_label_set_text(GTK_LABEL(g_cwd_label), label.c_str());
}

static void update_history_panel() {
    gtk_list_store_clear(GTK_LIST_STORE(g_hist_store));
    std::vector<std::string> hist = shell_get_history();
    for (int i = (int)hist.size() - 1; i >= 0; --i) {
        GtkTreeIter iter;
        gtk_list_store_append(GTK_LIST_STORE(g_hist_store), &iter);
        gtk_list_store_set(GTK_LIST_STORE(g_hist_store), &iter,
                           0, hist[i].c_str(), -1);
    }
}

static void set_status(const std::string& msg, const std::string& colour) {
    std::string markup = "<span foreground='" + colour + "'><b>" + msg + "</b></span>";
    gtk_label_set_markup(GTK_LABEL(g_status_label), markup.c_str());
}

// ─── Run command ─────────────────────────────────────────────────────────────

static void run_command(const std::string& cmd) {
    if (cmd.empty()) return;

    // Show the prompt line in the terminal
    std::string prompt = "\n┌─[SecureShell]─[" + shell_get_cwd() + "]\n└─$ " + cmd + "\n";
    terminal_append(prompt, g_tag_prompt);

    // Execute via core
    CommandResult res = shell_execute(cmd);

    if (res.blocked) {
        terminal_append(res.output + "\n", g_tag_blocked);
        set_status("🚫  COMMAND BLOCKED — Security Policy Violation", "#ff4444");
    } else if (res.suspicious) {
        terminal_append("⚠️  WARNING: This command is flagged as potentially dangerous!\n", g_tag_warning);
        terminal_append(res.output + "\n", g_tag_output);
        set_status("⚠️  SUSPICIOUS COMMAND EXECUTED — Logged", "#ffaa00");
    } else if (res.output == "exit") {
        terminal_append("Goodbye! Shell session ended.\n", g_tag_info);
        set_status("Session Ended", "#aaaaaa");
        gtk_main_quit();
        return;
    } else {
        terminal_append(res.output + "\n", g_tag_output);
        set_status("✔  Ready", "#44ff88");
    }

    update_cwd();
    update_history_panel();
}

// ─── Signal callbacks ─────────────────────────────────────────────────────────

static void on_run_clicked(GtkButton*, gpointer) {
    const gchar* text = gtk_entry_get_text(GTK_ENTRY(g_entry));
    std::string cmd(text ? text : "");
    gtk_entry_set_text(GTK_ENTRY(g_entry), "");
    run_command(cmd);
}

static void on_entry_activate(GtkEntry*, gpointer) {
    on_run_clicked(nullptr, nullptr);
}

static void on_clear_clicked(GtkButton*, gpointer) {
    gtk_text_buffer_set_text(g_tbuf, "", -1);
    set_status("✔  Ready", "#44ff88");
}

static void on_log_clicked(GtkButton*, gpointer) {
    // Show log file in a simple dialog
    std::string path = shell_get_log_path();
    FILE* f = fopen(path.c_str(), "r");
    std::string content;
    if (f) {
        char buf[256];
        while (fgets(buf, sizeof(buf), f)) content += buf;
        fclose(f);
    } else {
        content = "(log file not found)";
    }

    GtkWidget* dialog = gtk_dialog_new_with_buttons(
        "Command Log", GTK_WINDOW(g_window),
        GTK_DIALOG_MODAL,
        "_Close", GTK_RESPONSE_CLOSE, nullptr);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 700, 450);

    GtkWidget* scroll = gtk_scrolled_window_new(nullptr, nullptr);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),
        GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    GtkWidget* tv = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(tv), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(tv), TRUE);

    // Dark styling for log viewer
    GtkStyleContext* ctx = gtk_widget_get_style_context(tv);
    GtkCssProvider* prov = gtk_css_provider_new();
    gtk_css_provider_load_from_data(prov,
        "textview { background-color: #1a1a2e; color: #e0e0ff; font-size: 12px; padding: 8px; }", -1, nullptr);
    gtk_style_context_add_provider(ctx, GTK_STYLE_PROVIDER(prov), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);

    GtkTextBuffer* lbuf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(tv));
    gtk_text_buffer_set_text(lbuf, content.c_str(), -1);
    gtk_container_add(GTK_CONTAINER(scroll), tv);

    GtkWidget* content_area = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    gtk_box_pack_start(GTK_BOX(content_area), scroll, TRUE, TRUE, 0);
    gtk_widget_show_all(dialog);
    gtk_dialog_run(GTK_DIALOG(dialog));
    gtk_widget_destroy(dialog);
}

// History row double-click → paste into entry
static void on_history_row_activated(GtkTreeView* tv, GtkTreePath* path,
                                     GtkTreeViewColumn*, gpointer) {
    GtkTreeModel* model = gtk_tree_view_get_model(tv);
    GtkTreeIter iter;
    if (gtk_tree_model_get_iter(model, &iter, path)) {
        gchar* cmd_str = nullptr;
        gtk_tree_model_get(model, &iter, 0, &cmd_str, -1);
        if (cmd_str) {
            gtk_entry_set_text(GTK_ENTRY(g_entry), cmd_str);
            gtk_widget_grab_focus(g_entry);
            g_free(cmd_str);
        }
    }
}

// ─── CSS styling ─────────────────────────────────────────────────────────────

static const char* CSS = R"CSS(
* {
    font-family: 'JetBrains Mono', 'Fira Code', 'DejaVu Sans Mono', monospace;
}

window {
    background-color: #0d0d1a;
}

#header-bar {
    background-color: #12122a;
    border-bottom: 2px solid #2a2a5a;
    padding: 8px 12px;
}

#header-title {
    font-size: 18px;
    font-weight: bold;
    color: #7eb8f7;
    letter-spacing: 2px;
}

#cwd-label {
    font-size: 11px;
    color: #5a9fd4;
    background-color: #1a1a3a;
    border-radius: 4px;
    padding: 2px 8px;
    margin-left: 12px;
}

#terminal-view {
    background-color: #0a0a18;
    color: #d0e8ff;
    font-size: 13px;
    padding: 10px;
    border: 1px solid #1e1e4e;
    border-radius: 6px;
}

#status-bar {
    background-color: #111128;
    border-top: 1px solid #2a2a4a;
    border-bottom: 1px solid #2a2a4a;
    padding: 4px 14px;
    font-size: 12px;
}

#input-row {
    background-color: #0e0e22;
    padding: 10px 12px;
    border-top: 1px solid #2a2a4a;
}

#prompt-label {
    color: #44ff88;
    font-size: 14px;
    font-weight: bold;
    margin-right: 6px;
}

#cmd-entry {
    background-color: #141430;
    color: #e8f4ff;
    border: 1px solid #3a3a7a;
    border-radius: 5px;
    padding: 6px 10px;
    font-size: 13px;
    caret-color: #44ff88;
}
#cmd-entry:focus {
    border-color: #5577ff;
    box-shadow: 0 0 0 2px rgba(85,119,255,0.3);
}

#run-btn {
    background-color: #2255cc;
    color: white;
    border-radius: 5px;
    padding: 6px 18px;
    font-weight: bold;
    border: none;
    margin-left: 8px;
}
#run-btn:hover {
    background-color: #3366ee;
}

#clear-btn {
    background-color: #441a44;
    color: #ffaaff;
    border-radius: 5px;
    padding: 6px 14px;
    border: none;
    margin-left: 6px;
}
#clear-btn:hover { background-color: #662266; }

#log-btn {
    background-color: #1a3a2a;
    color: #88ffbb;
    border-radius: 5px;
    padding: 4px 14px;
    border: 1px solid #2a5a3a;
    font-size: 11px;
    margin-left: 10px;
}
#log-btn:hover { background-color: #225533; }

#history-panel {
    background-color: #0c0c20;
    border-left: 2px solid #2a2a5a;
    min-width: 200px;
    max-width: 220px;
}
#history-title {
    color: #8888cc;
    font-size: 11px;
    font-weight: bold;
    padding: 8px;
    background-color: #12122a;
    border-bottom: 1px solid #2a2a5a;
    letter-spacing: 1px;
}
#history-tree {
    background-color: #0c0c20;
    color: #9999cc;
    font-size: 11px;
}
)CSS";

// ─── Build the UI ─────────────────────────────────────────────────────────────

static void build_ui() {
    // Apply CSS
    GtkCssProvider* css_prov = gtk_css_provider_new();
    gtk_css_provider_load_from_data(css_prov, CSS, -1, nullptr);
    gtk_style_context_add_provider_for_screen(
        gdk_screen_get_default(),
        GTK_STYLE_PROVIDER(css_prov),
        GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);

    // Main window
    g_window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(g_window), "SecureShell — Custom Linux Shell  |  Group 04 PAF-IAST");
    gtk_window_set_default_size(GTK_WINDOW(g_window), 1050, 680);
    gtk_window_set_position(GTK_WINDOW(g_window), GTK_WIN_POS_CENTER);
    g_signal_connect(g_window, "destroy", G_CALLBACK(gtk_main_quit), nullptr);

    // Root horizontal box: [main area] | [history panel]
    GtkWidget* root_hbox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_container_add(GTK_CONTAINER(g_window), root_hbox);

    // ── Main area (vertical box) ──────────────────────────────────────────────
    GtkWidget* main_vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_box_pack_start(GTK_BOX(root_hbox), main_vbox, TRUE, TRUE, 0);

    // Header bar
    GtkWidget* header = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_name(header, "header-bar");
    gtk_box_pack_start(GTK_BOX(main_vbox), header, FALSE, FALSE, 0);

    GtkWidget* title_lbl = gtk_label_new("⬡ SECURESHELL");
    gtk_widget_set_name(title_lbl, "header-title");
    gtk_box_pack_start(GTK_BOX(header), title_lbl, FALSE, FALSE, 0);

    g_cwd_label = gtk_label_new("  📁 /  ");
    gtk_widget_set_name(g_cwd_label, "cwd-label");
    gtk_box_pack_start(GTK_BOX(header), g_cwd_label, FALSE, FALSE, 0);

    // Spacer
    GtkWidget* spacer = gtk_label_new("");
    gtk_box_pack_start(GTK_BOX(header), spacer, TRUE, TRUE, 0);

    // Log button
    GtkWidget* log_btn = gtk_button_new_with_label("📄 View Log");
    gtk_widget_set_name(log_btn, "log-btn");
    g_signal_connect(log_btn, "clicked", G_CALLBACK(on_log_clicked), nullptr);
    gtk_box_pack_end(GTK_BOX(header), log_btn, FALSE, FALSE, 8);

    // Terminal output area
    GtkWidget* scroll = gtk_scrolled_window_new(nullptr, nullptr);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),
        GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_margin_start(scroll, 8);
    gtk_widget_set_margin_end(scroll, 8);
    gtk_widget_set_margin_top(scroll, 8);

    g_terminal_tv = gtk_text_view_new();
    gtk_widget_set_name(g_terminal_tv, "terminal-view");
    gtk_text_view_set_editable(GTK_TEXT_VIEW(g_terminal_tv), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(g_terminal_tv), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(g_terminal_tv), TRUE);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(g_terminal_tv), 8);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(g_terminal_tv), 8);

    g_tbuf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(g_terminal_tv));

    // Create text colour tags
    g_tag_prompt  = gtk_text_buffer_create_tag(g_tbuf, "prompt",  "foreground", "#44ff88",  nullptr);
    g_tag_output  = gtk_text_buffer_create_tag(g_tbuf, "output",  "foreground", "#c8deff",  nullptr);
    g_tag_blocked = gtk_text_buffer_create_tag(g_tbuf, "blocked", "foreground", "#ff4444",
                                               "weight", PANGO_WEIGHT_BOLD, nullptr);
    g_tag_warning = gtk_text_buffer_create_tag(g_tbuf, "warning", "foreground", "#ffaa22",
                                               "weight", PANGO_WEIGHT_BOLD, nullptr);
    g_tag_info    = gtk_text_buffer_create_tag(g_tbuf, "info",    "foreground", "#8888ff",  nullptr);

    gtk_container_add(GTK_CONTAINER(scroll), g_terminal_tv);
    gtk_box_pack_start(GTK_BOX(main_vbox), scroll, TRUE, TRUE, 0);

    // Status bar
    GtkWidget* status_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_name(status_row, "status-bar");
    gtk_box_pack_start(GTK_BOX(main_vbox), status_row, FALSE, FALSE, 0);

    g_status_label = gtk_label_new("");
    gtk_widget_set_name(g_status_label, "status-label");
    gtk_box_pack_start(GTK_BOX(status_row), g_status_label, FALSE, FALSE, 0);
    set_status("✔  Ready", "#44ff88");

    // Input row
    GtkWidget* input_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_name(input_row, "input-row");
    gtk_box_pack_start(GTK_BOX(main_vbox), input_row, FALSE, FALSE, 0);

    GtkWidget* prompt_lbl = gtk_label_new("$ ");
    gtk_widget_set_name(prompt_lbl, "prompt-label");
    gtk_box_pack_start(GTK_BOX(input_row), prompt_lbl, FALSE, FALSE, 0);

    g_entry = gtk_entry_new();
    gtk_widget_set_name(g_entry, "cmd-entry");
    gtk_entry_set_placeholder_text(GTK_ENTRY(g_entry), "Enter command…  (e.g.  ls -la | grep src)");
    gtk_box_pack_start(GTK_BOX(input_row), g_entry, TRUE, TRUE, 0);
    g_signal_connect(g_entry, "activate", G_CALLBACK(on_entry_activate), nullptr);

    GtkWidget* run_btn = gtk_button_new_with_label("▶  Run");
    gtk_widget_set_name(run_btn, "run-btn");
    g_signal_connect(run_btn, "clicked", G_CALLBACK(on_run_clicked), nullptr);
    gtk_box_pack_start(GTK_BOX(input_row), run_btn, FALSE, FALSE, 0);

    GtkWidget* clear_btn = gtk_button_new_with_label("⌫ Clear");
    gtk_widget_set_name(clear_btn, "clear-btn");
    g_signal_connect(clear_btn, "clicked", G_CALLBACK(on_clear_clicked), nullptr);
    gtk_box_pack_start(GTK_BOX(input_row), clear_btn, FALSE, FALSE, 0);

    // ── History side panel ────────────────────────────────────────────────────
    GtkWidget* hist_panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_name(hist_panel, "history-panel");
    gtk_box_pack_start(GTK_BOX(root_hbox), hist_panel, FALSE, FALSE, 0);

    GtkWidget* hist_title = gtk_label_new("  COMMAND HISTORY  ");
    gtk_widget_set_name(hist_title, "history-title");
    gtk_box_pack_start(GTK_BOX(hist_panel), hist_title, FALSE, FALSE, 0);

    GtkWidget* hist_scroll = gtk_scrolled_window_new(nullptr, nullptr);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(hist_scroll),
        GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);

    g_hist_store = (GtkWidget*)gtk_list_store_new(1, G_TYPE_STRING);
    GtkWidget* hist_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(g_hist_store));
    gtk_widget_set_name(hist_tree, "history-tree");
    gtk_tree_view_set_headers_visible(GTK_TREE_VIEW(hist_tree), FALSE);
    GtkCellRenderer* renderer = gtk_cell_renderer_text_new();
    g_object_set(renderer, "foreground", "#9999cc", nullptr);
    GtkTreeViewColumn* col = gtk_tree_view_column_new_with_attributes(
        "Command", renderer, "text", 0, nullptr);
    gtk_tree_view_append_column(GTK_TREE_VIEW(hist_tree), col);
    g_signal_connect(hist_tree, "row-activated",
                     G_CALLBACK(on_history_row_activated), nullptr);

    gtk_container_add(GTK_CONTAINER(hist_scroll), hist_tree);
    gtk_box_pack_start(GTK_BOX(hist_panel), hist_scroll, TRUE, TRUE, 0);

    // Hint label at bottom of history
    GtkWidget* hint = gtk_label_new("  ↑ double-click to reuse  ");
    gtk_widget_set_name(hint, "history-title");
    gtk_box_pack_end(GTK_BOX(hist_panel), hint, FALSE, FALSE, 0);

    // ── Welcome message ───────────────────────────────────────────────────────
    std::string welcome =
        "╔══════════════════════════════════════════════════════════════╗\n"
        "║        SecureShell — Custom Linux Shell with Security        ║\n"
        "║     Group 04 | CYS Blue | PAF-IAST | OS Lab Project         ║\n"
        "╠══════════════════════════════════════════════════════════════╣\n"
        "║  Members:  Name  •  Name                   ║\n"
        "║            Name  •  Name          ║\n"
        "╠══════════════════════════════════════════════════════════════╣\n"
        "║  Features: fork/exec/wait  •  pipe  •  background (&)       ║\n"
        "║            built-ins (cd, history, exit)  •  logging         ║\n"
        "║            security monitoring (block/warn)                  ║\n"
        "╠══════════════════════════════════════════════════════════════╣\n"
        "║  Type 'help' to see built-in commands.  'exit' to quit.     ║\n"
        "╚══════════════════════════════════════════════════════════════╝\n";
    terminal_append(welcome, g_tag_info);

    update_cwd();
    gtk_widget_show_all(g_window);
    gtk_widget_grab_focus(g_entry);
}

// ─── main ─────────────────────────────────────────────────────────────────────

int main(int argc, char* argv[]) {
    // Initialise the shell backend
    shell_init();

    // Initialise GTK
    gtk_init(&argc, &argv);

    // Build and show the GUI
    build_ui();

    // Enter GTK event loop
    gtk_main();

    return 0;
}
