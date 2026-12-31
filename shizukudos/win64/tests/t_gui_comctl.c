/* SPDX-License-Identifier: GPL-2.0-only
 * The standard and common controls, created by class name the way ordinary programs create them (user32 loads comctl32
 * on demand for the classes it owns), and driven through their documented messages. */
#include "k32test.h"
#include <commctrl.h>

static HWND make(HWND parent, const WCHAR *cls, DWORD style, int id)
{
    return CreateWindowExW(0, cls, L"", WS_CHILD | WS_VISIBLE | style, 4, 4 + id * 4, 200, 120, parent,
                           (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
}

static WCHAR heard[64];

static INT_PTR CALLBACK ansi_dialog(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_INITDIALOG) SetWindowTextA(dlg, "PuTTY Configuration");
    if (msg == WM_SETTEXT) lstrcpynW(heard, L"", 1), MultiByteToWideChar(CP_ACP, 0, (const char *)lp, -1, heard, 64);
    return FALSE;
}

/* ANSI text goes through the dialog procedures in both directions: a DLGPROC given to the "A" creation functions, and a
 * window class whose procedure is DefDlgProcA (PuTTY's configuration box). */
static void ansi_dialogs(void)
{
    static struct { DLGTEMPLATE t; WORD menu, cls, title; } tpl = { { WS_POPUP | WS_CAPTION, 0, 0, 0, 0, 100, 60 }, 0, 0, 0 };
    WNDCLASSA wc;
    HWND dlg;
    WCHAR text[64];
    BITMAPINFO bmi;
    HBITMAP bitmap;

    dlg = CreateDialogIndirectParamA(GetModuleHandleW(NULL), &tpl.t, NULL, ansi_dialog, 0);
    CHECK(dlg != NULL, "create a dialog with an ANSI procedure");
    CHECK(GetWindowTextW(dlg, text, 64) && k32t_weq(text, L"PuTTY Configuration"), "ANSI title set from WM_INITDIALOG");
    CHECK(k32t_weq(heard, L"PuTTY Configuration"), "the ANSI procedure reads WM_SETTEXT as ANSI");
    DestroyWindow(dlg);

    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefDlgProcA;
    wc.cbWndExtra = DLGWINDOWEXTRA;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = "T_ANSI_DIALOG_CLASS";
    CHECK(RegisterClassA(&wc) != 0, "register a class over DefDlgProcA");
    dlg = CreateWindowExA(0, wc.lpszClassName, "box", WS_OVERLAPPEDWINDOW, 0, 0, 100, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(dlg != NULL && GetWindowTextW(dlg, text, 64) && k32t_weq(text, L"box"), "DefDlgProcA keeps the creation title");
    CHECK(SetWindowTextA(dlg, "PuTTY Fatal Error") && GetWindowTextW(dlg, text, 64) && k32t_weq(text, L"PuTTY Fatal Error"),
          "DefDlgProcA converts WM_SETTEXT");
    DestroyWindow(dlg);

    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof bmi.bmiHeader;
    bmi.bmiHeader.biWidth = bmi.bmiHeader.biHeight = 16;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bitmap = CreateDIBSection(NULL, &bmi, DIB_RGB_COLORS, NULL, NULL, 0);
    CHECK(bitmap != NULL, "a DIB section without asking for the bits (image lists)");
    DeleteObject(bitmap);
}

int main(void)
{
    WNDCLASSW wc;
    HWND top, edit, list, combo, combo_a, button, label, view, tree, trackbar, updown, progress, tab;
    WCHAR text[128];
    LVCOLUMNW column;
    LVITEMW item;
    TVINSERTSTRUCTW insert;
    INITCOMMONCONTROLSEX init = { sizeof init, ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_BAR_CLASSES |
                                               ICC_UPDOWN_CLASS | ICC_PROGRESS_CLASS | ICC_TAB_CLASSES };

    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"T_GUI_COMCTL";
    CHECK(RegisterClassW(&wc) != 0, "register the parent class");
    top = CreateWindowExW(0, wc.lpszClassName, L"controls", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 480, 420,
                          NULL, NULL, wc.hInstance, NULL);
    CHECK(top != NULL, "create the parent window");
    if (!top) return k32t_finish("T_GUI_COMCTL");

    /* the classes are there without InitCommonControls, as with a version 6 manifest */
    button = make(top, L"BUTTON", BS_AUTOCHECKBOX, 1);
    label = make(top, L"STATIC", SS_LEFT, 2);
    edit = make(top, L"EDIT", ES_AUTOHSCROLL | WS_BORDER, 3);
    list = make(top, L"LISTBOX", LBS_NOTIFY | WS_VSCROLL, 4);
    combo = make(top, L"COMBOBOX", CBS_DROPDOWNLIST | CBS_HASSTRINGS | WS_VSCROLL, 5);
    combo_a = CreateWindowExA(WS_EX_CLIENTEDGE, "COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN | CBS_HASSTRINGS,
                              220, 4, 200, 200, top, (HMENU)6, wc.hInstance, NULL);
    CHECK(button != NULL, "BUTTON");
    CHECK(label != NULL, "STATIC");
    CHECK(edit != NULL, "EDIT");
    CHECK(list != NULL, "LISTBOX");
    CHECK(combo != NULL, "COMBOBOX (drop-down list)");
    CHECK(combo_a != NULL && GetDlgItem(top, 6) == combo_a, "COMBOBOX through the ANSI entry point, found by its id");

    if (edit) {
        CHECK(SetWindowTextW(edit, L"Shizuku \xd55c\xae00") && GetWindowTextW(edit, text, 128) == 10,
              "edit control keeps its text");
        SendMessageW(edit, EM_SETSEL, 0, 7);
        SendMessageW(edit, EM_REPLACESEL, TRUE, (LPARAM)L"Windows");
        CHECK(GetWindowTextW(edit, text, 128) && k32t_weq(text, L"Windows \xd55c\xae00"), "edit control replaces its selection");
    }
    if (list) {
        SendMessageW(list, LB_ADDSTRING, 0, (LPARAM)L"one");
        SendMessageW(list, LB_ADDSTRING, 0, (LPARAM)L"two");
        CHECK(SendMessageW(list, LB_GETCOUNT, 0, 0) == 2 && SendMessageW(list, LB_GETTEXT, 1, (LPARAM)text) == 3 &&
              k32t_weq(text, L"two"), "list box keeps its strings");
    }
    if (combo) {
        SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)L"alpha");
        SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)L"beta");
        SendMessageW(combo, CB_SETCURSEL, 1, 0);
        CHECK(SendMessageW(combo, CB_GETCOUNT, 0, 0) == 2 && GetWindowTextW(combo, text, 128) && k32t_weq(text, L"beta"),
              "combo box selects a string");
    }
    if (button) {
        SendMessageW(button, BM_CLICK, 0, 0);
        CHECK(SendMessageW(button, BM_GETCHECK, 0, 0) == BST_CHECKED, "check box toggles on a click");
    }

    CHECK(InitCommonControlsEx(&init), "InitCommonControlsEx");
    view = make(top, WC_LISTVIEWW, LVS_REPORT, 7);
    tree = make(top, WC_TREEVIEWW, TVS_HASLINES, 8);
    trackbar = make(top, TRACKBAR_CLASSW, TBS_HORZ, 9);
    updown = make(top, UPDOWN_CLASSW, UDS_SETBUDDYINT, 10);
    progress = make(top, PROGRESS_CLASSW, 0, 11);
    tab = make(top, WC_TABCONTROLW, 0, 12);
    CHECK(view != NULL, "list view");
    CHECK(tree != NULL, "tree view");
    CHECK(trackbar != NULL, "track bar");
    CHECK(updown != NULL, "up-down");
    CHECK(progress != NULL, "progress bar");
    CHECK(tab != NULL, "tab control");
    if (view) {
        memset(&column, 0, sizeof column);
        column.mask = LVCF_TEXT | LVCF_WIDTH;
        column.pszText = (WCHAR *)L"name";
        column.cx = 120;
        CHECK(SendMessageW(view, LVM_INSERTCOLUMNW, 0, (LPARAM)&column) == 0, "list view column");
        memset(&item, 0, sizeof item);
        item.mask = LVIF_TEXT;
        item.pszText = (WCHAR *)L"row";
        CHECK(SendMessageW(view, LVM_INSERTITEMW, 0, (LPARAM)&item) == 0 &&
              SendMessageW(view, LVM_GETITEMCOUNT, 0, 0) == 1, "list view row");
    }
    if (tree) {
        memset(&insert, 0, sizeof insert);
        insert.hParent = TVI_ROOT;
        insert.hInsertAfter = TVI_LAST;
        insert.item.mask = TVIF_TEXT;
        insert.item.pszText = (WCHAR *)L"root";
        CHECK(SendMessageW(tree, TVM_INSERTITEMW, 0, (LPARAM)&insert) != 0 && SendMessageW(tree, TVM_GETCOUNT, 0, 0) == 1,
              "tree view item");
    }
    if (trackbar) {
        SendMessageW(trackbar, TBM_SETPOS, TRUE, 40);
        CHECK(SendMessageW(trackbar, TBM_GETPOS, 0, 0) == 40, "track bar position");
    }
    if (progress) {
        SendMessageW(progress, PBM_SETPOS, 30, 0);
        CHECK(SendMessageW(progress, PBM_GETPOS, 0, 0) == 30, "progress position");
    }
    UpdateWindow(top);
    CHECK(DestroyWindow(top), "destroy the window and its controls");
    ansi_dialogs();
    return k32t_finish("T_GUI_COMCTL");
}
