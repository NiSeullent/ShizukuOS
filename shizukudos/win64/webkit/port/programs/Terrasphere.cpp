/*
 * SPDX-License-Identifier: GPL-2.0-only
 * TERRASPHERE.EXE: the ShizukuOS web browser, a window around the Shizuku WebKit port (port/shizuku/ShizukuBrowser.h).
 *
 *   Terrasphere [address ...]                    open each address in a tab (none: the start page)
 *   Terrasphere --snapshot <out.bmp> [address]   load, write the window's client area as a BMP, print one line and exit
 *                [--wait <seconds>]              (the guest test's evidence that a page really rendered)
 *
 * Keys: Ctrl+T new tab, Ctrl+W close tab, Ctrl+Tab next tab, Ctrl+L address, F5 / Ctrl+R reload, Escape stop,
 * Alt+Left / Alt+Right back / forward, Ctrl+D bookmark, Alt+Home start page.
 */
#include "ShizukuConfig.h"
#include "ShizukuBrowser.h"
#include "ShizukuWebKit.h"

#include <cstdio>
#include <memory>
#include <string>
#include <vector>
#include <windows.h>
#include <windowsx.h>
#include <wtf/MainThread.h>
#include <wtf/URL.h>
#include <wtf/text/CString.h>
#include <wtf/text/MakeString.h>
#include <wtf/text/StringBuilder.h>

WTF_IGNORE_WARNINGS_IN_THIRD_PARTY_CODE_BEGIN
#include <skia/core/SkCanvas.h>
#include <skia/core/SkPaint.h>
#include <skia/core/SkPath.h>
#include <skia/core/SkPathBuilder.h>
#include <skia/core/SkRRect.h>
#include <skia/core/SkSurface.h>
WTF_IGNORE_WARNINGS_IN_THIRD_PARTY_CODE_END

using Shizuku::BrowserPage;
using Shizuku::Pointer;

namespace {

constexpr int tabHeight = 36;
constexpr int toolbarHeight = 44;
constexpr int chromeHeight = tabHeight + toolbarHeight;
constexpr int buttonSize = 32;
constexpr UINT_PTR frameTimer = 1;

enum class Hit { None, Tab, TabClose, NewTab, Back, Forward, Reload, Home, Address, Bookmark };

// ------------------------------------------------------------------ text helpers
std::wstring wide(const String& text)
{
    auto characters = text.wideCharacters();
    return std::wstring(characters.span().data());
}

String narrow(const std::wstring& text)
{
    return String(std::span { reinterpret_cast<const char16_t*>(text.data()), text.size() });
}

String percentEncodeQuery(const String& text)
{
    auto utf8 = text.utf8();
    StringBuilder out;
    for (size_t i = 0; i < utf8.length(); ++i) {
        unsigned char c = utf8.data()[i];
        if (isASCIIAlphanumeric(c) || c == '-' || c == '.' || c == '_' || c == '~')
            out.append(static_cast<char>(c));
        else if (c == ' ')
            out.append('+');
        else
            out.append('%', upperNibbleToASCIIHexDigit(c), lowerNibbleToASCIIHexDigit(c));
    }
    return out.toString();
}

// What the person typed -> what to load.
String addressToURL(const String& typed)
{
    String text = typed.trim(isASCIIWhitespace<char16_t>);
    if (text.isEmpty())
        return "about:home"_s;
    if (text.contains("://"_s) || text.startsWith("about:"_s) || text.startsWith("data:"_s))
        return text;
    if (text.length() > 2 && isASCIIAlpha(text[0]) && text[1] == ':' && (text[2] == '\\' || text[2] == '/'))
        return URL::fileURLWithFileSystemPath(text).string();
    bool hasSpace = text.contains(' ');
    size_t slash = text.find('/');
    String host = slash == notFound ? text : text.left(slash);
    if (!hasSpace && (host.contains('.') || host.startsWith("localhost"_s) || host.contains(':'))) {
        bool local = host.startsWith("localhost"_s) || host.startsWith("127."_s) || host.startsWith("10."_s) || host.startsWith("192.168."_s);
        return makeString(local ? "http://"_s : "https://"_s, text);
    }
    return makeString("https://duckduckgo.com/html/?q="_s, percentEncodeQuery(text));
}

String escapeHTML(const String& text)
{
    return makeStringByReplacingAll(makeStringByReplacingAll(makeStringByReplacingAll(text, '&', "&amp;"_s), '<', "&lt;"_s), '"', "&quot;"_s);
}

// ------------------------------------------------------------------ bookmarks
struct Bookmark {
    String url;
    String title;
};

std::wstring bookmarkFile()
{
    wchar_t folder[MAX_PATH];
    DWORD length = GetEnvironmentVariableW(L"APPDATA", folder, MAX_PATH);
    if (!length || length >= MAX_PATH)
        return L"C:\\terrasphere-bookmarks.txt";
    CreateDirectoryW(folder, nullptr);
    return std::wstring(folder) + L"\\terrasphere-bookmarks.txt";
}

std::vector<Bookmark> loadBookmarks()
{
    std::vector<Bookmark> list;
    FILE* file = _wfopen(bookmarkFile().c_str(), L"rb");
    if (!file)
        return list;
    std::string bytes;
    char chunk[4096];
    for (size_t n; (n = std::fread(chunk, 1, sizeof chunk, file)) > 0 && bytes.size() < (1 << 20);)
        bytes.append(chunk, n);
    std::fclose(file);
    String all = String::fromUTF8(std::span { reinterpret_cast<const char8_t*>(bytes.data()), bytes.size() });
    for (auto& line : all.split('\n')) {
        size_t tab = line.find('\t');
        if (tab != notFound)
            list.push_back({ line.left(tab), line.substring(tab + 1) });
    }
    return list;
}

void saveBookmarks(const std::vector<Bookmark>& list)
{
    FILE* file = _wfopen(bookmarkFile().c_str(), L"wb");
    if (!file)
        return;
    for (auto& bookmark : list) {
        auto line = makeString(bookmark.url, '\t', makeStringByReplacingAll(bookmark.title, '\n', " "_s), '\n').utf8();
        std::fwrite(line.data(), 1, line.length(), file);
    }
    std::fclose(file);
}

// ------------------------------------------------------------------ built-in pages
const char* pageStyle = "<style>"
    "*{box-sizing:border-box;margin:0;padding:0}"
    "body{font-family:'Noto Sans',sans-serif;background:linear-gradient(160deg,#f5f7ff 0%,#f7f5fb 50%,#fdf6f3 100%);color:#1d1d1f;min-height:100vh}"
    "main{max-width:860px;margin:0 auto;padding:56px 24px}"
    "h1{font-size:34px;letter-spacing:-.5px;text-align:center;margin-bottom:6px}"
    ".sub{text-align:center;color:#6e6e73;margin-bottom:28px}"
    "form{display:flex;gap:8px;margin-bottom:36px}"
    "input[type=text]{flex:1;font:16px 'Noto Sans';padding:13px 20px;border-radius:24px;border:1px solid #d2d2d7;background:#fff;outline:none}"
    "input[type=text]:focus{border-color:#0a84ff;box-shadow:0 0 0 4px rgba(10,132,255,.18)}"
    "button{font:15px 'Noto Sans';border:0;border-radius:24px;padding:0 26px;background:#0a84ff;color:#fff;cursor:pointer}"
    "h2{font-size:15px;color:#6e6e73;margin:0 0 12px}"
    ".grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:14px;margin-bottom:32px}"
    ".tile{display:block;background:#fff;border-radius:16px;padding:18px;text-decoration:none;color:inherit;box-shadow:0 4px 18px rgba(0,0,0,.06);transition:transform .15s,box-shadow .15s}"
    ".tile:hover{transform:translateY(-3px);box-shadow:0 10px 26px rgba(0,0,0,.12)}"
    ".icon{width:42px;height:42px;border-radius:12px;display:flex;align-items:center;justify-content:center;color:#fff;font-weight:700;font-size:19px;margin-bottom:10px}"
    ".name{font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}"
    "</style>";

String tile(const String& url, const String& title, unsigned color)
{
    static const char* colors[] = { "#0a84ff", "#30a14e", "#ff9f0a", "#bf5af2", "#ff375f", "#5e5ce6" };
    String initial = title.isEmpty() ? String(String::fromUTF8("•")) : title.left(1);
    return makeString("<a class=tile href=\""_s, escapeHTML(url), "\"><div class=icon style='background:"_s,
        String::fromLatin1(colors[color % 6]), "'>"_s, escapeHTML(initial), "</div><div class=name>"_s, escapeHTML(title), "</div></a>"_s);
}

String homePage(const std::vector<Bookmark>& bookmarks)
{
    StringBuilder html;
    html.append(String::fromUTF8("<!doctype html><html lang=ko><head><meta charset=utf-8><title>새 탭</title>"), String::fromUTF8(pageStyle),
        String::fromUTF8("</head><body><main><h1>Terrasphere</h1><p class=sub>ShizukuOS 웹 브라우저</p>"
        "<form action='https://duckduckgo.com/html/' method=get><input type=text name=q placeholder='검색어 또는 주소를 입력하세요' autofocus><button>검색</button></form>"
        "<h2>바로 가기</h2><div class=grid>"));
    unsigned color = 0;
    html.append(tile("https://ko.wikipedia.org/"_s, String::fromUTF8("위키백과"), color++));
    html.append(tile("https://duckduckgo.com/html/"_s, "DuckDuckGo"_s, color++));
    html.append(tile("https://github.com/NiSeullent/ShizukuOS"_s, String::fromUTF8("ShizukuOS 저장소"), color++));
    html.append(tile("about:test"_s, String::fromUTF8("렌더링 시험"), color++));
    html.append("</div>"_s);
    if (!bookmarks.empty()) {
        html.append(String::fromUTF8("<h2>즐겨찾기</h2><div class=grid>"));
        for (auto& bookmark : bookmarks)
            html.append(tile(bookmark.url, bookmark.title.isEmpty() ? bookmark.url : bookmark.title, color++));
        html.append("</div>"_s);
    }
    html.append("</main></body></html>"_s);
    return html.toString();
}

// A page that exercises the renderer offline: flex, grid, gradients, shadows, transforms, tables, SVG, canvas, forms,
// web fonts fallbacks, Korean text and script.
const char* testPage = R"HTML(<!doctype html><html lang=ko><head><meta charset=utf-8><title>렌더링 시험</title><style>
body{font-family:'Noto Sans',sans-serif;margin:0;padding:24px;background:#fafafc;color:#222}
h1{font-size:26px;margin:0 0 16px}
.row{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:16px}
.card{flex:1 1 200px;background:#fff;border-radius:14px;padding:16px;box-shadow:0 6px 20px rgba(0,0,0,.08)}
.g{height:64px;border-radius:10px;background:linear-gradient(90deg,#0a84ff,#bf5af2,#ff375f)}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}
.grid div{background:#e8f0ff;border-radius:8px;padding:10px;text-align:center}
.spin{width:44px;height:44px;border-radius:10px;background:#30a14e;transform:rotate(20deg)}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:6px 10px;text-align:left}
</style></head><body>
<h1>Terrasphere 렌더링 시험 — 한글, English, 123</h1>
<div class=row><div class=card><b>Gradient</b><div class=g></div></div>
<div class=card><b>Grid</b><div class=grid><div>1</div><div>2</div><div>3</div><div>4</div><div>5</div><div>6</div><div>7</div><div>8</div></div></div>
<div class=card><b>Transform</b><div class=spin></div></div></div>
<div class=row><div class=card><b>SVG</b><br><svg width=180 height=70><circle cx=35 cy=35 r=28 fill="#ff9f0a"/><path d="M80 60 L110 10 L140 60 Z" fill="#5e5ce6"/></svg></div>
<div class=card><b>Canvas</b><br><canvas id=c width=180 height=70></canvas></div>
<div class=card><b>Form</b><br><input value="입력해 보세요"> <select><option>첫째</option><option>둘째</option></select><br><input type=checkbox checked> 확인 <button id=b>누르기</button> <span id=n>0</span></div></div>
<div class=card><table><tr><th>항목</th><th>결과</th></tr><tr><td>JavaScript</td><td id=js>실행 안 됨</td></tr><tr><td>Viewport</td><td id=vp></td></tr></table></div>
<script>
const x=document.getElementById('c').getContext('2d');
for(let i=0;i<9;i++){x.fillStyle='hsl('+(i*40)+',80%,55%)';x.fillRect(i*20,70-8-i*7,16,8+i*7);}
document.getElementById('js').textContent='정상 ('+[1,2,3,4].map(v=>v*v).reduce((a,b)=>a+b,0)+')';
document.getElementById('vp').textContent=innerWidth+' × '+innerHeight;
let n=0;document.getElementById('b').onclick=()=>document.getElementById('n').textContent=++n;
console.log('render-test ready');
</script></body></html>)HTML";

// ------------------------------------------------------------------ the window
class Browser;

struct Tab final : Shizuku::BrowserPageClient {
    Browser& browser;
    std::unique_ptr<BrowserPage> page;
    String status;
    Pointer pointer { Pointer::Arrow };

    explicit Tab(Browser& owner)
        : browser(owner)
    {
    }

    HWND pageWindow() override;
    POINT pageOrigin() override { return { 0, chromeHeight }; }
    void pageInvalidated(const RECT&) override;
    void pageStateChanged() override;
    void pageStatus(const String&) override;
    void pageCursor(Pointer) override;
    void pageOpenTab(const String&) override;
    void pageAlert(const String&) override;
    bool pageConfirm(const String&) override;
    String pageInternalHTML(const String&) override;
};

class Browser {
public:
    HWND window { nullptr };
    std::vector<std::unique_ptr<Tab>> tabs;
    int active { 0 };
    int width { 1024 };
    int height { 700 };
    std::vector<Bookmark> bookmarks;

    // address field
    bool editing { false };
    std::wstring address;
    size_t caret { 0 };
    bool allSelected { false };

    Hit hover { Hit::None };
    int hoverTab { -1 };
    bool pageCapture { false };
    DWORD lastClick { 0 };
    POINT lastClickAt { 0, 0 };
    int clickCount { 1 };

    // snapshot mode
    std::wstring snapshotPath;
    DWORD waitMs { 0 };
    DWORD loadedAt { 0 };
    DWORD startedAt { 0 };

    HBITMAP bitmap { nullptr };
    uint32_t* pixels { nullptr };
    HDC memory { nullptr };
    HFONT font { nullptr };
    HFONT smallFont { nullptr };

    Tab* current() { return tabs.empty() ? nullptr : tabs[active].get(); }
    BrowserPage* page() { return current() ? current()->page.get() : nullptr; }
    int pageHeight() const { return std::max(1, height - chromeHeight); }

    void invalidate(const RECT* rect = nullptr) { InvalidateRect(window, rect, FALSE); }
    void invalidateChrome()
    {
        RECT r { 0, 0, width, chromeHeight };
        invalidate(&r);
    }

    void createBuffer()
    {
        if (bitmap) {
            SelectObject(memory, GetStockObject(BLACK_PEN));
            DeleteDC(memory);
            DeleteObject(bitmap);
        }
        BITMAPINFO info { };
        info.bmiHeader.biSize = sizeof info.bmiHeader;
        info.bmiHeader.biWidth = width;
        info.bmiHeader.biHeight = -height;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        HDC screen = GetDC(window);
        void* bits = nullptr;
        bitmap = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
        memory = CreateCompatibleDC(screen);
        ReleaseDC(window, screen);
        SelectObject(memory, bitmap);
        pixels = static_cast<uint32_t*>(bits);
    }

    void newTab(const String& url, bool focusAddress = false)
    {
        if (tabs.size() >= 16)
            return;
        auto tab = std::make_unique<Tab>(*this);
        tab->page = std::make_unique<BrowserPage>(*tab, width, pageHeight());
        Tab* raw = tab.get();
        tabs.push_back(std::move(tab));
        select(static_cast<int>(tabs.size()) - 1);
        raw->page->navigate(url);
        if (focusAddress)
            focusAddressField(L"");
    }

    void select(int index)
    {
        if (index < 0 || index >= static_cast<int>(tabs.size()))
            return;
        editing = false;
        active = index;
        page()->resize(width, pageHeight());
        page()->setFocused(true);
        updateTitle();
        invalidate();
    }

    void closeTab(int index)
    {
        if (index < 0 || index >= static_cast<int>(tabs.size()))
            return;
        if (tabs.size() == 1) {
            DestroyWindow(window);
            return;
        }
        tabs.erase(tabs.begin() + index);
        select(std::min(active > index ? active - 1 : active, static_cast<int>(tabs.size()) - 1));
    }

    void updateTitle()
    {
        BrowserPage* p = page();
        if (!p)
            return;
        String title = p->title().isEmpty() ? String("Terrasphere"_s) : makeString(p->title(), String::fromUTF8(" — Terrasphere"));
        SetWindowTextW(window, wide(title).c_str());
    }

    void focusAddressField(const std::wstring& initial)
    {
        editing = true;
        address = initial;
        caret = address.size();
        allSelected = !address.empty();
        if (page())
            page()->setFocused(false);
        invalidateChrome();
    }

    std::wstring shownAddress()
    {
        if (editing)
            return address;
        BrowserPage* p = page();
        if (!p || p->url() == "about:home"_s)
            return L"";
        return wide(p->url());
    }

    void commitAddress()
    {
        editing = false;
        if (BrowserPage* p = page()) {
            p->setFocused(true);
            p->navigate(addressToURL(narrow(address)));
        }
        invalidateChrome();
    }

    void toggleBookmark()
    {
        BrowserPage* p = page();
        if (!p || p->url().startsWith("about:"_s))
            return;
        for (size_t i = 0; i < bookmarks.size(); ++i) {
            if (bookmarks[i].url == p->url()) {
                bookmarks.erase(bookmarks.begin() + i);
                saveBookmarks(bookmarks);
                invalidateChrome();
                return;
            }
        }
        bookmarks.push_back({ p->url(), p->title() });
        saveBookmarks(bookmarks);
        invalidateChrome();
    }

    bool isBookmarked()
    {
        BrowserPage* p = page();
        for (auto& bookmark : bookmarks) {
            if (p && bookmark.url == p->url())
                return true;
        }
        return false;
    }

    // ---------------------------------------------------------- layout of the chrome
    int tabWidth() const
    {
        int count = std::max<int>(1, tabs.size());
        return std::max(60, std::min(220, (width - 48) / count));
    }
    RECT tabRect(int index) const { return { 8 + index * tabWidth(), 6, 8 + (index + 1) * tabWidth() - 4, tabHeight }; }
    RECT closeRect(int index) const
    {
        RECT r = tabRect(index);
        return { r.right - 24, r.top + 6, r.right - 6, r.top + 24 };
    }
    RECT newTabRect() const
    {
        int x = 8 + static_cast<int>(tabs.size()) * tabWidth() + 2;
        return { x, 8, x + 28, 34 };
    }
    static RECT button(int index)
    {
        int x = 8 + index * (buttonSize + 4);
        return { x, tabHeight + 6, x + buttonSize, tabHeight + 6 + buttonSize };
    }
    RECT addressRect() const { return { 8 + 4 * (buttonSize + 4) + 4, tabHeight + 6, width - buttonSize - 16, tabHeight + 38 }; }
    RECT bookmarkRect() const { return { width - buttonSize - 8, tabHeight + 6, width - 8, tabHeight + 38 }; }

    Hit hitTest(POINT at, int* tabIndex)
    {
        for (int i = 0; i < static_cast<int>(tabs.size()); ++i) {
            RECT r = tabRect(i), c = closeRect(i);
            if (PtInRect(&r, at)) {
                *tabIndex = i;
                return PtInRect(&c, at) ? Hit::TabClose : Hit::Tab;
            }
        }
        RECT r = newTabRect();
        if (PtInRect(&r, at))
            return Hit::NewTab;
        const Hit buttons[] = { Hit::Back, Hit::Forward, Hit::Reload, Hit::Home };
        for (int i = 0; i < 4; ++i) {
            r = button(i);
            if (PtInRect(&r, at))
                return buttons[i];
        }
        r = addressRect();
        if (PtInRect(&r, at))
            return Hit::Address;
        r = bookmarkRect();
        return PtInRect(&r, at) ? Hit::Bookmark : Hit::None;
    }

    // ---------------------------------------------------------- painting
    static SkRect sk(const RECT& r) { return SkRect::MakeLTRB(r.left, r.top, r.right, r.bottom); }

    static void fillRound(SkCanvas& canvas, const SkRect& rect, float radius, SkColor color)
    {
        SkPaint paint;
        paint.setAntiAlias(true);
        paint.setColor(color);
        canvas.drawRRect(SkRRect::MakeRectXY(rect, radius, radius), paint);
    }

    static void stroke(SkCanvas& canvas, const SkPath& path, SkColor color, float width = 1.8f)
    {
        SkPaint paint;
        paint.setAntiAlias(true);
        paint.setStyle(SkPaint::kStroke_Style);
        paint.setStrokeWidth(width);
        paint.setStrokeCap(SkPaint::kRound_Cap);
        paint.setStrokeJoin(SkPaint::kRound_Join);
        paint.setColor(color);
        canvas.drawPath(path, paint);
    }

    void icon(SkCanvas& canvas, Hit kind, const RECT& r, bool enabled)
    {
        float cx = (r.left + r.right) / 2.f, cy = (r.top + r.bottom) / 2.f;
        SkColor color = enabled ? SkColorSetRGB(0x3a, 0x3a, 0x3c) : SkColorSetRGB(0xbb, 0xbb, 0xc0);
        SkPathBuilder path;
        switch (kind) {
        case Hit::Back:
            path.moveTo(cx + 3, cy - 7).lineTo(cx - 4, cy).lineTo(cx + 3, cy + 7);
            break;
        case Hit::Forward:
            path.moveTo(cx - 3, cy - 7).lineTo(cx + 4, cy).lineTo(cx - 3, cy + 7);
            break;
        case Hit::Reload:
            if (page() && page()->isLoading()) {
                path.moveTo(cx - 6, cy - 6).lineTo(cx + 6, cy + 6);
                path.moveTo(cx + 6, cy - 6).lineTo(cx - 6, cy + 6);
            } else {
                path.addArc(SkRect::MakeLTRB(cx - 7, cy - 7, cx + 7, cy + 7), -30, 300);
                path.moveTo(cx + 7, cy - 8).lineTo(cx + 6, cy - 3).lineTo(cx + 1, cy - 4);
            }
            break;
        case Hit::Home:
            path.moveTo(cx - 8, cy - 1).lineTo(cx, cy - 8).lineTo(cx + 8, cy - 1);
            path.moveTo(cx - 6, cy - 2).lineTo(cx - 6, cy + 7).lineTo(cx + 6, cy + 7).lineTo(cx + 6, cy - 2);
            break;
        case Hit::NewTab:
            path.moveTo(cx - 6, cy).lineTo(cx + 6, cy);
            path.moveTo(cx, cy - 6).lineTo(cx, cy + 6);
            break;
        case Hit::TabClose:
            path.moveTo(cx - 3.5f, cy - 3.5f).lineTo(cx + 3.5f, cy + 3.5f);
            path.moveTo(cx + 3.5f, cy - 3.5f).lineTo(cx - 3.5f, cy + 3.5f);
            break;
        case Hit::Bookmark: {
            const float points[][2] = { { 0, -9 }, { 2.6f, -3 }, { 9, -2.6f }, { 4, 1.8f }, { 5.6f, 8 }, { 0, 4.4f }, { -5.6f, 8 }, { -4, 1.8f }, { -9, -2.6f }, { -2.6f, -3 } };
            for (int i = 0; i < 10; ++i) {
                if (i)
                    path.lineTo(cx + points[i][0], cy + points[i][1]);
                else
                    path.moveTo(cx + points[i][0], cy + points[i][1]);
            }
            path.close();
            if (isBookmarked()) {
                SkPaint fill;
                fill.setAntiAlias(true);
                fill.setColor(SkColorSetRGB(0xff, 0x9f, 0x0a));
                canvas.drawPath(path.snapshot(), fill);
                color = SkColorSetRGB(0xff, 0x9f, 0x0a);
            }
            break;
        }
        default:
            return;
        }
        stroke(canvas, path.detach(), color);
    }

    void text(const std::wstring& value, RECT r, COLORREF color, HFONT use, UINT flags)
    {
        SetBkMode(memory, TRANSPARENT);
        SetTextColor(memory, color);
        SelectObject(memory, use);
        DrawTextW(memory, value.c_str(), static_cast<int>(value.size()), &r, flags | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
    }

    int textWidth(const std::wstring& value)
    {
        SIZE size { };
        SelectObject(memory, font);
        GetTextExtentPoint32W(memory, value.c_str(), static_cast<int>(value.size()), &size);
        return size.cx;
    }

    void paintChrome()
    {
        auto info = SkImageInfo::MakeN32Premul(width, chromeHeight);
        auto surface = SkSurfaces::WrapPixels(info, pixels, static_cast<size_t>(width) * 4);
        if (!surface)
            return;
        SkCanvas& canvas = *surface->getCanvas();
        SkPaint paint;
        paint.setColor(SkColorSetRGB(0xe3, 0xe3, 0xe8));
        canvas.drawRect(SkRect::MakeWH(width, tabHeight), paint);
        paint.setColor(SkColorSetRGB(0xf7, 0xf7, 0xf9));
        canvas.drawRect(SkRect::MakeXYWH(0, tabHeight, width, toolbarHeight), paint);
        paint.setColor(SkColorSetRGB(0xd1, 0xd1, 0xd6));
        canvas.drawRect(SkRect::MakeXYWH(0, chromeHeight - 1, width, 1), paint);

        for (int i = 0; i < static_cast<int>(tabs.size()); ++i) {
            SkRect r = sk(tabRect(i));
            bool isActive = i == active;
            if (isActive || (hoverTab == i && (hover == Hit::Tab || hover == Hit::TabClose))) {
                SkColor color = isActive ? SkColorSetRGB(0xf7, 0xf7, 0xf9) : SkColorSetRGB(0xed, 0xed, 0xf1);
                fillRound(canvas, SkRect::MakeLTRB(r.left(), r.top(), r.right(), r.bottom() + 8), 9, color);
            }
            if (tabs[i]->page && tabs[i]->page->isLoading()) {
                SkPaint dot;
                dot.setAntiAlias(true);
                dot.setColor(SkColorSetRGB(0x0a, 0x84, 0xff));
                canvas.drawCircle(r.left() + 12, r.centerY(), 3.5f, dot);
            }
            if (hover == Hit::TabClose && hoverTab == i)
                fillRound(canvas, sk(closeRect(i)), 5, SkColorSetRGB(0xd4, 0xd4, 0xda));
            icon(canvas, Hit::TabClose, closeRect(i), true);
        }
        if (hover == Hit::NewTab)
            fillRound(canvas, sk(newTabRect()), 7, SkColorSetRGB(0xd4, 0xd4, 0xda));
        icon(canvas, Hit::NewTab, newTabRect(), true);

        const Hit buttons[] = { Hit::Back, Hit::Forward, Hit::Reload, Hit::Home };
        for (int i = 0; i < 4; ++i) {
            bool enabled = i == 0 ? page() && page()->canGoBack() : i == 1 ? page() && page()->canGoForward() : true;
            if (hover == buttons[i] && enabled)
                fillRound(canvas, sk(button(i)), 8, SkColorSetRGB(0xe6, 0xe6, 0xeb));
            icon(canvas, buttons[i], button(i), enabled);
        }

        SkRect field = sk(addressRect());
        fillRound(canvas, field.makeOutset(1, 1), 17, editing ? SkColorSetRGB(0x0a, 0x84, 0xff) : SkColorSetRGB(0xd8, 0xd8, 0xde));
        if (editing)
            field = field.makeInset(1, 1);
        fillRound(canvas, field, 16, SK_ColorWHITE);

        BrowserPage* p = page();
        bool secure = !editing && p && p->url().startsWith("https:"_s);
        if (secure) {
            float x = field.left() + 14, y = field.centerY();
            fillRound(canvas, SkRect::MakeXYWH(x, y - 1, 11, 8), 2, SkColorSetRGB(0x30, 0xa1, 0x4e));
            SkPathBuilder shackle;
            shackle.addArc(SkRect::MakeXYWH(x + 2, y - 7, 7, 10), 180, 180);
            stroke(canvas, shackle.detach(), SkColorSetRGB(0x30, 0xa1, 0x4e), 1.6f);
        }
        if (hover == Hit::Bookmark)
            fillRound(canvas, sk(bookmarkRect()), 8, SkColorSetRGB(0xe6, 0xe6, 0xeb));
        icon(canvas, Hit::Bookmark, bookmarkRect(), true);

        // Text goes through GDI, on top of the shapes.
        for (int i = 0; i < static_cast<int>(tabs.size()); ++i) {
            RECT r = tabRect(i);
            r.left += tabs[i]->page && tabs[i]->page->isLoading() ? 22 : 12;
            r.right -= 26;
            String title = tabs[i]->page ? tabs[i]->page->title() : String();
            if (title.isEmpty())
                title = tabs[i]->page && tabs[i]->page->isLoading() ? String::fromUTF8("불러오는 중…") : String::fromUTF8("새 탭");
            text(wide(title), r, i == active ? RGB(0x1d, 0x1d, 0x1f) : RGB(0x6e, 0x6e, 0x73), smallFont, DT_LEFT | DT_END_ELLIPSIS);
        }

        RECT r = addressRect();
        r.left += secure ? 32 : 16;
        r.right -= 12;
        std::wstring value = shownAddress();
        if (value.empty() && !editing)
            text(L"검색어 또는 주소를 입력하세요", r, RGB(0x8e, 0x8e, 0x93), font, DT_LEFT);
        else if (editing) {
            int caretX = textWidth(value.substr(0, caret));
            int scroll = std::max(0, caretX - static_cast<int>(r.right - r.left - 4));
            if (allSelected) {
                RECT selection { r.left, r.top + 6, std::min<LONG>(r.right, r.left + textWidth(value)), r.bottom - 6 };
                HBRUSH brush = CreateSolidBrush(RGB(0xb4, 0xd5, 0xfe));
                FillRect(memory, &selection, brush);
                DeleteObject(brush);
            }
            SaveDC(memory);
            IntersectClipRect(memory, r.left, r.top, r.right, r.bottom);
            RECT moved = r;
            moved.left -= scroll;
            text(value, moved, RGB(0x1d, 0x1d, 0x1f), font, DT_LEFT | DT_NOCLIP);
            RECT cursor { r.left + caretX - scroll, r.top + 7, r.left + caretX - scroll + 1, r.bottom - 7 };
            FillRect(memory, &cursor, static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
            RestoreDC(memory, -1);
        } else
            text(value, r, RGB(0x1d, 0x1d, 0x1f), font, DT_LEFT | DT_END_ELLIPSIS);

        if (p && p->isLoading()) {
            RECT progress { 0, chromeHeight - 3, width * 2 / 3, chromeHeight - 1 };
            HBRUSH brush = CreateSolidBrush(RGB(0x0a, 0x84, 0xff));
            FillRect(memory, &progress, brush);
            DeleteObject(brush);
        }
    }

    void paintPage(const RECT& dirty)
    {
        BrowserPage* p = page();
        RECT inPage { dirty.left, std::max<LONG>(0, dirty.top - chromeHeight), dirty.right, dirty.bottom - chromeHeight };
        if (!p || inPage.bottom <= inPage.top || height <= chromeHeight)
            return;
        p->paint(pixels + static_cast<size_t>(width) * chromeHeight, width, pageHeight(), inPage);
        if (!current()->status.isEmpty()) {
            std::wstring status = wide(current()->status.left(200));
            int w = std::min(width * 2 / 3, textWidth(status) + 20);
            RECT bubble { 0, height - 24, w, height };
            HBRUSH brush = CreateSolidBrush(RGB(0xee, 0xee, 0xf2));
            FillRect(memory, &bubble, brush);
            DeleteObject(brush);
            bubble.left += 8;
            text(status, bubble, RGB(0x3a, 0x3a, 0x3c), smallFont, DT_LEFT | DT_END_ELLIPSIS);
        }
    }

    void paint()
    {
        RECT dirty;
        if (!GetUpdateRect(window, &dirty, FALSE))
            return;
        PAINTSTRUCT state;
        HDC dc = BeginPaint(window, &state);
        dirty = state.rcPaint;
        if (pixels && width > 0 && height > 0) {
            if (dirty.bottom > chromeHeight)
                paintPage(dirty);
            paintChrome();
            GdiFlush();
            BitBlt(dc, dirty.left, dirty.top, dirty.right - dirty.left, dirty.bottom - dirty.top, memory, dirty.left, dirty.top, SRCCOPY);
        }
        EndPaint(window, &state);
    }

    bool writeSnapshot()
    {
        RECT all { 0, 0, width, height };
        paintPage(all);
        paintChrome();
        GdiFlush();
        FILE* file = _wfopen(snapshotPath.c_str(), L"wb");
        if (!file)
            return false;
        BITMAPFILEHEADER head { };
        BITMAPINFOHEADER info { };
        const DWORD bytes = static_cast<DWORD>(width) * height * 4;
        head.bfType = 0x4d42;
        head.bfOffBits = sizeof head + sizeof info;
        head.bfSize = head.bfOffBits + bytes;
        info.biSize = sizeof info;
        info.biWidth = width;
        info.biHeight = -height;
        info.biPlanes = 1;
        info.biBitCount = 32;
        bool ok = std::fwrite(&head, sizeof head, 1, file) == 1 && std::fwrite(&info, sizeof info, 1, file) == 1
            && std::fwrite(pixels, 1, bytes, file) == bytes;
        return !std::fclose(file) && ok;
    }

    void tick()
    {
        BrowserPage* p = page();
        if (p && p->needsRenderingUpdate())
            p->updateRendering();
        if (snapshotPath.empty() || !p)
            return;
        DWORD now = GetTickCount();
        if (p->isLoading() || p->url().isEmpty()) {
            loadedAt = 0;
            if (now - startedAt < 180000)
                return;
        } else if (!loadedAt) {
            loadedAt = now;
            return;
        } else if (now - loadedAt < waitMs)
            return;
        bool wrote = writeSnapshot();
        std::printf("TERRASPHERE snapshot=%s url=\"%s\" title=\"%s\" loading=%d ms=%lu size=%dx%d\n", wrote ? "ok" : "failed",
            reinterpret_cast<const char*>(p->url().utf8().data()), reinterpret_cast<const char*>(p->title().utf8().data()), p->isLoading(), static_cast<unsigned long>(now - startedAt), width, height);
        std::fflush(stdout);
        ExitProcess(wrote ? 0 : 4);
    }

    // ---------------------------------------------------------- input
    void click(Hit hit, int tabIndex)
    {
        BrowserPage* p = page();
        switch (hit) {
        case Hit::Tab:
            select(tabIndex);
            break;
        case Hit::TabClose:
            closeTab(tabIndex);
            break;
        case Hit::NewTab:
            newTab("about:home"_s, true);
            break;
        case Hit::Back:
            if (p)
                p->back();
            break;
        case Hit::Forward:
            if (p)
                p->forward();
            break;
        case Hit::Reload:
            if (p && p->isLoading())
                p->stop();
            else if (p)
                p->reload();
            break;
        case Hit::Home:
            if (p)
                p->navigate("about:home"_s);
            break;
        case Hit::Address:
            if (editing)
                allSelected = false;
            else
                focusAddressField(shownAddress());
            break;
        case Hit::Bookmark:
            toggleBookmark();
            break;
        default:
            break;
        }
        invalidateChrome();
    }

    void mouse(UINT message, WPARAM keys, POINT at)
    {
        bool down = message == WM_LBUTTONDOWN || message == WM_RBUTTONDOWN || message == WM_MBUTTONDOWN || message == WM_LBUTTONDBLCLK;
        bool up = message == WM_LBUTTONUP || message == WM_RBUTTONUP || message == WM_MBUTTONUP;
        if (down) {
            DWORD now = GetTickCount();
            bool again = now - lastClick <= GetDoubleClickTime() && std::abs(at.x - lastClickAt.x) < 5 && std::abs(at.y - lastClickAt.y) < 5;
            clickCount = again ? clickCount + 1 : 1;
            lastClick = now;
            lastClickAt = at;
        }
        if (at.y < chromeHeight && !pageCapture) {
            int tabIndex = -1;
            Hit hit = hitTest(at, &tabIndex);
            if (hit != hover || tabIndex != hoverTab) {
                hover = hit;
                hoverTab = tabIndex;
                invalidateChrome();
            }
            if (message == WM_LBUTTONDOWN || message == WM_LBUTTONDBLCLK)
                click(hit, tabIndex);
            else if (message == WM_MBUTTONUP && (hit == Hit::Tab || hit == Hit::TabClose))
                closeTab(tabIndex);
            if (message == WM_MOUSEMOVE)
                SetCursor(LoadCursorW(nullptr, hover == Hit::Address ? IDC_IBEAM : IDC_ARROW));
            return;
        }
        if (hover != Hit::None) {
            hover = Hit::None;
            invalidateChrome();
        }
        BrowserPage* p = page();
        if (!p)
            return;
        if (down) {
            if (editing) {
                editing = false;
                invalidateChrome();
            }
            p->setFocused(true);
            SetCapture(window);
            pageCapture = true;
        }
        POINT inPage { at.x, at.y - chromeHeight };
        p->mouse(message, inPage, keys, clickCount);
        if (up) {
            pageCapture = false;
            ReleaseCapture();
        }
    }

    bool shortcut(WPARAM key)
    {
        bool control = GetKeyState(VK_CONTROL) & 0x8000;
        bool alt = GetKeyState(VK_MENU) & 0x8000;
        bool shift = GetKeyState(VK_SHIFT) & 0x8000;
        BrowserPage* p = page();
        if (control && !alt) {
            switch (key) {
            case 'T':
                newTab("about:home"_s, true);
                return true;
            case 'W':
                closeTab(active);
                return true;
            case 'L':
                focusAddressField(shownAddress());
                return true;
            case 'R':
                if (p)
                    p->reload();
                return true;
            case 'D':
                toggleBookmark();
                return true;
            case VK_TAB:
                select((active + (shift ? tabs.size() - 1 : 1)) % tabs.size());
                return true;
            }
        }
        if (alt && !control) {
            if (key == VK_LEFT && p) {
                p->back();
                return true;
            }
            if (key == VK_RIGHT && p) {
                p->forward();
                return true;
            }
            if (key == VK_HOME && p) {
                p->navigate("about:home"_s);
                return true;
            }
        }
        if (key == VK_F5 && p) {
            p->reload();
            return true;
        }
        if (key == VK_ESCAPE && !editing && p && p->isLoading()) {
            p->stop();
            return true;
        }
        return false;
    }

    void copySelection()
    {
        if (!OpenClipboard(window))
            return;
        EmptyClipboard();
        if (HGLOBAL memoryHandle = GlobalAlloc(GMEM_MOVEABLE, (address.size() + 1) * sizeof(wchar_t))) {
            std::memcpy(GlobalLock(memoryHandle), address.c_str(), (address.size() + 1) * sizeof(wchar_t));
            GlobalUnlock(memoryHandle);
            SetClipboardData(CF_UNICODETEXT, memoryHandle);
        }
        CloseClipboard();
    }

    void paste()
    {
        if (!OpenClipboard(window))
            return;
        if (HANDLE data = GetClipboardData(CF_UNICODETEXT)) {
            if (auto* value = static_cast<const wchar_t*>(GlobalLock(data))) {
                if (allSelected) {
                    address.clear();
                    caret = 0;
                    allSelected = false;
                }
                for (const wchar_t* c = value; *c && *c != L'\r' && *c != L'\n' && address.size() < 8192; ++c)
                    address.insert(address.begin() + caret++, *c);
                GlobalUnlock(data);
            }
        }
        CloseClipboard();
    }

    void addressKey(WPARAM key)
    {
        bool control = GetKeyState(VK_CONTROL) & 0x8000;
        if (control && key == 'A') {
            allSelected = !address.empty();
            caret = address.size();
        } else if (control && (key == 'C' || key == 'X')) {
            if (allSelected) {
                copySelection();
                if (key == 'X') {
                    address.clear();
                    caret = 0;
                    allSelected = false;
                }
            }
        } else if (control && key == 'V')
            paste();
        else if (key == VK_RETURN) {
            commitAddress();
            return;
        } else if (key == VK_ESCAPE) {
            editing = false;
            if (page())
                page()->setFocused(true);
        } else if (key == VK_DELETE && allSelected) {
            address.clear();
            caret = 0;
            allSelected = false;
        } else if (key == VK_DELETE && caret < address.size())
            address.erase(caret, 1);
        else if (key == VK_LEFT) {
            caret = allSelected ? 0 : caret ? caret - 1 : 0;
            allSelected = false;
        } else if (key == VK_RIGHT) {
            caret = std::min(address.size(), caret + 1);
            allSelected = false;
        } else if (key == VK_HOME || key == VK_END) {
            caret = key == VK_HOME ? 0 : address.size();
            allSelected = false;
        }
        invalidateChrome();
    }

    void addressBackspace()
    {
        if (allSelected) {
            address.clear();
            caret = 0;
            allSelected = false;
        } else if (caret)
            address.erase(--caret, 1);
        invalidateChrome();
    }

    bool keyboard(UINT message, WPARAM wParam, LPARAM lParam)
    {
        bool down = message == WM_KEYDOWN || message == WM_SYSKEYDOWN;
        if (down && shortcut(wParam))
            return true;
        if (editing) {
            if (message == WM_KEYDOWN)
                addressKey(wParam);
            else if (message == WM_CHAR && wParam == '\b')
                addressBackspace();                 // from the Backspace key or the input method's recomposition
            else if (message == WM_CHAR && wParam >= 0x20 && wParam != 0x7f && address.size() < 8192) {
                if (allSelected) {
                    address.clear();
                    caret = 0;
                    allSelected = false;
                }
                address.insert(address.begin() + caret++, static_cast<wchar_t>(wParam));
                invalidateChrome();
            }
            return message != WM_SYSKEYDOWN && message != WM_SYSCHAR;
        }
        BrowserPage* p = page();
        return p && p->key(message, wParam, lParam);
    }

    LRESULT handle(UINT message, WPARAM wParam, LPARAM lParam)
    {
        switch (message) {
        case WM_SIZE:
            if (wParam != SIZE_MINIMIZED && LOWORD(lParam) && HIWORD(lParam)) {
                width = LOWORD(lParam);
                height = HIWORD(lParam);
                createBuffer();
                if (page())
                    page()->resize(width, pageHeight());
                invalidate();
            }
            return 0;
        case WM_PAINT:
            paint();
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_TIMER:
            if (wParam == frameTimer)
                tick();
            return 0;
        case WM_SETFOCUS:
        case WM_KILLFOCUS:
            if (page() && !editing)
                page()->setFocused(message == WM_SETFOCUS);
            return 0;
        case WM_MOUSEMOVE:
        case WM_LBUTTONDOWN:
        case WM_LBUTTONUP:
        case WM_LBUTTONDBLCLK:
        case WM_RBUTTONDOWN:
        case WM_RBUTTONUP:
        case WM_MBUTTONDOWN:
        case WM_MBUTTONUP:
            mouse(message, wParam, { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) });
            return 0;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT)
                return TRUE;
            break;
        case WM_MOUSEWHEEL:
        case WM_MOUSEHWHEEL:
            if (BrowserPage* p = page()) {
                POINT at { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
                ScreenToClient(window, &at);
                at.y -= chromeHeight;
                p->wheel(at, GET_WHEEL_DELTA_WPARAM(wParam), message == WM_MOUSEHWHEEL, GET_KEYSTATE_WPARAM(wParam));
            }
            return 0;
        case WM_KEYDOWN:
        case WM_KEYUP:
        case WM_CHAR:
        case WM_SYSKEYDOWN:
        case WM_SYSKEYUP:
        case WM_SYSCHAR:
            if (keyboard(message, wParam, lParam))
                return 0;
            break;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(window, message, wParam, lParam);
    }
};

HWND Tab::pageWindow() { return browser.window; }

void Tab::pageInvalidated(const RECT& rect)
{
    if (browser.current() != this)
        return;
    RECT r { rect.left, rect.top + chromeHeight, rect.right, rect.bottom + chromeHeight };
    r.top = std::max<LONG>(r.top, chromeHeight);
    browser.invalidate(&r);
}

void Tab::pageStateChanged()
{
    if (browser.current() == this)
        browser.updateTitle();
    browser.invalidateChrome();
}

void Tab::pageStatus(const String& value)
{
    if (status == value)
        return;
    status = value;
    if (browser.current() == this) {
        RECT r { 0, browser.height - 24, browser.width, browser.height };
        browser.invalidate(&r);
    }
}

void Tab::pageCursor(Pointer value)
{
    pointer = value;
    LPCWSTR id = IDC_ARROW;
    switch (value) {
    case Pointer::Hand:
        id = IDC_HAND;
        break;
    case Pointer::Text:
        id = IDC_IBEAM;
        break;
    case Pointer::Wait:
        id = IDC_WAIT;
        break;
    case Pointer::Cross:
        id = IDC_CROSS;
        break;
    case Pointer::Move:
        id = IDC_SIZEALL;
        break;
    case Pointer::NotAllowed:
        id = IDC_NO;
        break;
    case Pointer::ResizeColumn:
        id = IDC_SIZEWE;
        break;
    case Pointer::ResizeRow:
        id = IDC_SIZENS;
        break;
    case Pointer::Arrow:
        break;
    }
    if (browser.current() == this)
        SetCursor(LoadCursorW(nullptr, id));
}

void Tab::pageOpenTab(const String& url)
{
    // Called from inside a navigation decision: open the tab afterwards.
    callOnMainThread([&browser = browser, url = url] {
        browser.newTab(url);
    });
}

void Tab::pageAlert(const String& message)
{
    if (!browser.snapshotPath.empty()) {
        std::printf("TERRASPHERE alert=\"%s\"\n", reinterpret_cast<const char*>(message.utf8().data()));
        return;
    }
    MessageBoxW(browser.window, wide(message).c_str(), L"웹 페이지의 알림", MB_OK | MB_ICONINFORMATION);
}

bool Tab::pageConfirm(const String& message)
{
    if (!browser.snapshotPath.empty())
        return false;
    return MessageBoxW(browser.window, wide(message).c_str(), L"웹 페이지의 확인", MB_OKCANCEL | MB_ICONQUESTION) == IDOK;
}

String Tab::pageInternalHTML(const String& url)
{
    if (url == "about:test"_s)
        return String::fromUTF8(testPage);
    return homePage(browser.bookmarks);
}

Browser* theBrowser;

LRESULT CALLBACK windowProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (!theBrowser || !theBrowser->window)
        return DefWindowProcW(window, message, wParam, lParam);
    return theBrowser->handle(message, wParam, lParam);
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
    static Browser browser;
    std::vector<String> addresses;
    browser.waitMs = 1500;
    for (int i = 1; i < argc; ++i) {
        if (!wcscmp(argv[i], L"--snapshot") && i + 1 < argc)
            browser.snapshotPath = argv[++i];
        else if (!wcscmp(argv[i], L"--wait") && i + 1 < argc)
            browser.waitMs = static_cast<DWORD>(_wtoi(argv[++i])) * 1000;
        else
            addresses.push_back(addressToURL(narrow(argv[i])));
    }

    browser.startedAt = GetTickCount();
    Shizuku::initialize();
    browser.bookmarks = loadBookmarks();

    WNDCLASSEXW type { };
    type.cbSize = sizeof type;
    type.style = CS_DBLCLKS;
    type.lpfnWndProc = windowProcedure;
    type.hInstance = GetModuleHandleW(nullptr);
    type.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    type.lpszClassName = L"ShizukuTerrasphere";
    RegisterClassExW(&type);

    int screenWidth = GetSystemMetrics(SM_CXSCREEN);
    int screenHeight = GetSystemMetrics(SM_CYSCREEN);
    int w = screenWidth > 0 ? std::min(1180, screenWidth - 40) : 1000;
    int h = screenHeight > 0 ? std::min(820, screenHeight - 110) : 660;
    HWND window = CreateWindowExW(0, type.lpszClassName, L"Terrasphere", WS_OVERLAPPEDWINDOW,
        std::max(0, (screenWidth - w) / 2), std::max(0, (screenHeight - h) / 2 - 20), w, h, nullptr, nullptr, type.hInstance, nullptr);
    if (!window) {
        std::fprintf(stderr, "TERRASPHERE: cannot create the window (%lu)\n", static_cast<unsigned long>(GetLastError()));
        return 3;
    }
    theBrowser = &browser;
    browser.window = window;
    browser.font = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Noto Sans");
    browser.smallFont = CreateFontW(-12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Noto Sans");
    RECT client;
    GetClientRect(window, &client);
    browser.width = std::max<LONG>(320, client.right);
    browser.height = std::max<LONG>(240, client.bottom);
    browser.createBuffer();

    if (addresses.empty())
        addresses.push_back("about:home"_s);
    for (auto& address : addresses)
        browser.newTab(address);
    browser.select(0);

    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);
    SetTimer(window, frameTimer, 30, nullptr);

    MSG message;
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    ExitProcess(0); // as browsers do: no static destructors (they abort in CRT teardown with this engine)
}
