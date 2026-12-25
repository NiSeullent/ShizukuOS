/*
 * SPDX-License-Identifier: GPL-2.0-only
 * ShizukuDOS "Shizuku" WebKit port: a browsable page for a windowed host (the Terrasphere browser).
 *
 * The host owns the window. It gives the page a size, forwards input in page coordinates, asks it to paint into a
 * 32-bit top-down buffer and receives the callbacks below on the main thread.
 */
#pragma once

#include <cstdint>
#include <memory>
#include <windows.h>
#include <wtf/TZoneMalloc.h>
#include <wtf/Vector.h>
#include <wtf/text/WTFString.h>

namespace WebCore {
class Page;
class LocalFrame;
}

namespace Shizuku {

enum class Pointer { Arrow, Hand, Text, Wait, Cross, Move, NotAllowed, ResizeColumn, ResizeRow };

class BrowserPageClient {
public:
    virtual ~BrowserPageClient() = default;
    virtual HWND pageWindow() = 0;
    virtual POINT pageOrigin() = 0;                         // of the page inside the window's client area
    virtual void pageInvalidated(const RECT&) = 0;          // page coordinates
    virtual void pageStateChanged() = 0;                    // title, address, loading or history changed
    virtual void pageStatus(const String&) = 0;             // the link under the pointer, or empty
    virtual void pageCursor(Pointer) = 0;
    virtual void pageOpenTab(const String& url) = 0;
    virtual void pageAlert(const String&) = 0;
    virtual bool pageConfirm(const String&) = 0;
    virtual String pageInternalHTML(const String& url) = 0; // the document of an about: page
};

class BrowserPage {
    WTF_DEPRECATED_MAKE_FAST_ALLOCATED(BrowserPage);
public:
    BrowserPage(BrowserPageClient&, int width, int height);
    ~BrowserPage();

    void navigate(const String& url);                       // an absolute URL
    void showHTML(const String& html, const String& url);   // a page the program generates itself
    void back();
    void forward();
    void reload();
    void stop();

    bool canGoBack() const { return m_index > 0; }
    bool canGoForward() const { return m_index + 1 < static_cast<int>(m_history.size()); }
    bool isLoading() const { return m_loading; }
    String title() const { return m_title; }
    String url() const { return m_url; }

    void resize(int width, int height);
    void updateRendering();                                 // animations, requestAnimationFrame, observers
    bool needsRenderingUpdate() const { return m_renderingScheduled; }
    void paint(uint32_t* pixels, int width, int height, const RECT& dirty);

    void mouse(UINT message, POINT, WPARAM keys, int clickCount);
    void wheel(POINT, int delta, bool horizontal, WPARAM keys);
    bool key(UINT message, WPARAM, LPARAM);                 // WM_KEYDOWN, WM_KEYUP, WM_CHAR and the WM_SYS forms
    void setFocused(bool);

    // Callbacks from the WebCore clients (ShizukuBrowser.cpp).
    BrowserPageClient& client() { return m_client; }
    WebCore::Page* page() { return m_page.get(); }
    void didStartLoad();
    void didCommit(const String& url);
    void didPushState(const String& url, bool replace);
    void didFinishLoad();
    void didFailLoad(const String& url, const String& reason);
    void setTitle(const String&);
    void historyStep(int delta);
    void navigateLater(const String& url);
    void scheduleRenderingUpdate() { m_renderingScheduled = true; }

private:
    // Outstanding main-thread tasks hold a weak_ptr of this; it expires with the page.
    std::shared_ptr<bool> m_alive { std::make_shared<bool>(true) };
    void load(const String& url);
    WebCore::LocalFrame* mainFrame() const;

    BrowserPageClient& m_client;
    RefPtr<WebCore::Page> m_page;
    Vector<String> m_history;
    int m_index { -1 };
    int m_pendingIndex { -1 };
    bool m_loading { false };
    bool m_renderingScheduled { false };
    bool m_keyHandled { false };
    String m_title;
    String m_url;
    String m_errorPageFor;
    int m_width;
    int m_height;
};

} // namespace Shizuku
