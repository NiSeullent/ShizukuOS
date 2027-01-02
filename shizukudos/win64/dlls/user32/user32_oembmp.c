/* SPDX-License-Identifier: GPL-2.0-only
 * The system bitmaps (OBM_*) that LoadBitmap(NULL, ...) returns. Windows ships them as resources inside user32; here
 * they are painted on demand with DrawFrameControl and a few lines, so no bitmap files are needed. comctl32's combo box
 * refuses to be created without OBM_COMBO.
 */
#include "user32_int.h"

#define OBM_LFARROWI 32734
#define OBM_RGARROWI 32735
#define OBM_DNARROWI 32736
#define OBM_UPARROWI 32737
#define OBM_COMBO_ 32738
#define OBM_MNARROW_ 32739
#define OBM_LFARROWD 32740
#define OBM_RGARROWD 32741
#define OBM_DNARROWD 32742
#define OBM_UPARROWD 32743
#define OBM_RESTORED 32744
#define OBM_ZOOMD 32745
#define OBM_REDUCED 32746
#define OBM_RESTORE_ 32747
#define OBM_ZOOM_ 32748
#define OBM_REDUCE_ 32749
#define OBM_LFARROW_ 32750
#define OBM_RGARROW_ 32751
#define OBM_DNARROW_ 32752
#define OBM_UPARROW_ 32753
#define OBM_CLOSE_ 32754
#define OBM_CHECKBOXES_ 32759
#define OBM_CHECK_ 32760
#define OBM_SIZE_ 32766

static void solid(HDC dc, int x, int y, int w, int h, int color)
{
    RECT r = { x, y, x + w, y + h };
    FillRect(dc, &r, GetSysColorBrush(color));
}

static void frame(HDC dc, int x, int y, int w, int h, UINT type, UINT state)
{
    RECT r = { x, y, x + w, y + h };
    DrawFrameControl(dc, &r, type, state);
}

HBITMAP u32_oem_bitmap(UINT id)
{
    int w = 16, h = 16, i, row, col;
    UINT type = DFC_SCROLL, state = 0;
    HDC screen, dc;
    HBITMAP bmp;
    HGDIOBJ old;

    switch (id) {
    case OBM_CHECKBOXES_: w = 13 * 4; h = 13 * 3; break;
    case OBM_CHECK_: case OBM_MNARROW_: w = h = 13; break;
    case OBM_COMBO_: case OBM_SIZE_: break;
    case OBM_UPARROW_: case OBM_UPARROWD: case OBM_UPARROWI: state = DFCS_SCROLLUP; break;
    case OBM_DNARROW_: case OBM_DNARROWD: case OBM_DNARROWI: state = DFCS_SCROLLDOWN; break;
    case OBM_LFARROW_: case OBM_LFARROWD: case OBM_LFARROWI: state = DFCS_SCROLLLEFT; break;
    case OBM_RGARROW_: case OBM_RGARROWD: case OBM_RGARROWI: state = DFCS_SCROLLRIGHT; break;
    case OBM_CLOSE_: type = DFC_CAPTION; state = DFCS_CAPTIONCLOSE; break;
    case OBM_REDUCE_: case OBM_REDUCED: type = DFC_CAPTION; state = DFCS_CAPTIONMIN; break;
    case OBM_ZOOM_: case OBM_ZOOMD: type = DFC_CAPTION; state = DFCS_CAPTIONMAX; break;
    case OBM_RESTORE_: case OBM_RESTORED: type = DFC_CAPTION; state = DFCS_CAPTIONRESTORE; break;
    default: return 0;
    }
    if ((id >= OBM_LFARROWD && id <= OBM_UPARROWD) || id == OBM_RESTORED || id == OBM_ZOOMD || id == OBM_REDUCED)
        state |= DFCS_PUSHED;
    if (id >= OBM_LFARROWI && id <= OBM_UPARROWI) state |= DFCS_INACTIVE;

    screen = GetDC(0);
    dc = CreateCompatibleDC(screen);
    bmp = CreateCompatibleBitmap(screen, w, h);
    ReleaseDC(0, screen);
    if (!dc || !bmp) { if (dc) DeleteDC(dc); if (bmp) DeleteObject(bmp); return 0; }
    old = SelectObject(dc, bmp);
    solid(dc, 0, 0, w, h, COLOR_WINDOW);

    switch (id) {
    case OBM_CHECKBOXES_:
        /* columns: clear, checked, clear pressed, checked pressed; rows: check box, radio button, third state */
        for (row = 0; row < 3; row++)
            for (col = 0; col < 4; col++) {
                UINT s = row == 0 ? DFCS_BUTTONCHECK : row == 1 ? DFCS_BUTTONRADIO : DFCS_BUTTON3STATE;
                if (col & 1) s |= DFCS_CHECKED;
                if (col & 2) s |= DFCS_PUSHED;
                frame(dc, col * 13, row * 13, 13, 13, DFC_BUTTON, s);
            }
        break;
    case OBM_CHECK_:
        for (i = 0; i < 7; i++) solid(dc, 3 + i, (i < 3 ? 5 + i : 9 - i) , 1, 3, COLOR_WINDOWTEXT);
        break;
    case OBM_MNARROW_:
        for (i = 0; i < 4; i++) solid(dc, 5 + i, 3 + i, 1, 7 - 2 * i, COLOR_WINDOWTEXT);
        break;
    case OBM_COMBO_:
        for (i = 0; i < 4; i++) solid(dc, 4 + i, 6 + i, 7 - 2 * i, 1, COLOR_WINDOWTEXT);
        break;
    case OBM_SIZE_:
        for (i = 0; i < 3; i++)
            for (col = 0; col <= i; col++) solid(dc, 12 - col * 4, 4 + i * 4, 2, 2, COLOR_BTNSHADOW);
        break;
    default:
        frame(dc, 0, 0, w, h, type, state);
        break;
    }
    SelectObject(dc, old);
    DeleteDC(dc);
    return bmp;
}
