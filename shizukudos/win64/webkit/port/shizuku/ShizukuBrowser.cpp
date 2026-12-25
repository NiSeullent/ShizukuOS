/*
 * SPDX-License-Identifier: GPL-2.0-only
 * ShizukuDOS "Shizuku" WebKit port: a browsable page (ShizukuBrowser.h).
 *
 * WebCore does the loading (documents and their resources go through ShizukuLoader), parsing, style, layout, script and
 * painting. This file supplies the clients a single-process embedder has to provide: the frame loader client (commit
 * documents, decide navigations, iframes), the chrome client (repaint, cursor, dialogs, <select> menus), the editor
 * client (typing) and input delivery.
 */
#include "ShizukuConfig.h"
#include "ShizukuBrowser.h"

#include "ShizukuLoader.h"
#include <WebCore/BackForwardClient.h>
#include <WebCore/ChromeClient.h>
#include <WebCore/Color.h>
#include <WebCore/CookieJar.h>
#include <WebCore/Cursor.h>
#include <WebCore/Document.h>
#include <WebCore/DocumentLoader.h>
#include <WebCore/DocumentView.h>
#include <WebCore/DocumentWriter.h>
#include <WebCore/Editor.h>
#include <WebCore/EditorClient.h>
#include <WebCore/EmptyClients.h>
#include <WebCore/EmptyFrameLoaderClient.h>
#include <WebCore/EventHandler.h>
#include <WebCore/EventNames.h>
#include <WebCore/FocusController.h>
#include <WebCore/FrameIdentifier.h>
#include <WebCore/FrameLoadRequest.h>
#include <WebCore/FrameLoader.h>
#include <WebCore/FrameSelection.h>
#include <WebCore/FrameTree.h>
#include <WebCore/FrameTreeSyncData.h>
#include <WebCore/GraphicsContextSkia.h>
#include <WebCore/HTMLFrameOwnerElement.h>
#include <WebCore/HandleUserInputEventResult.h>
#include <WebCore/HitTestResult.h>
#include <WebCore/KeyboardEvent.h>
#include <WebCore/LocalFrame.h>
#include <WebCore/LocalFrameInlines.h>
#include <WebCore/LocalFrameView.h>
#include <WebCore/MIMETypeRegistry.h>
#include <WebCore/MouseEventTypes.h>
#include <WebCore/Page.h>
#include <WebCore/PageConfiguration.h>
#include <WebCore/PlatformKeyboardEvent.h>
#include <WebCore/PlatformMouseEvent.h>
#include <WebCore/PlatformWheelEvent.h>
#include <WebCore/PopupMenu.h>
#include <WebCore/PopupMenuClient.h>
#include <WebCore/ResourceError.h>
#include <WebCore/ResourceResponse.h>
#include <WebCore/ScrollingCoordinatorTypes.h>
#include <WebCore/Settings.h>
#include <WebCore/SharedBuffer.h>
#include <WebCore/SubstituteData.h>
#include <WebCore/TextCheckerClient.h>
#include <WebCore/TextChecking.h>
#include <WebCore/UndoStep.h>
#include <WebCore/WindowsKeyNames.h>
#include <pal/SessionID.h>
#include <wtf/Deque.h>
#include <wtf/MainThread.h>
#include <wtf/MonotonicTime.h>
#include <wtf/TZoneMallocInlines.h>
#include <wtf/URL.h>
#include <wtf/text/MakeString.h>

WTF_IGNORE_WARNINGS_IN_THIRD_PARTY_CODE_BEGIN
#include <skia/core/SkCanvas.h>
#include <skia/core/SkSurface.h>
WTF_IGNORE_WARNINGS_IN_THIRD_PARTY_CODE_END

namespace Shizuku {
using namespace WebCore;

static void handleEditingKey(BrowserPage&, KeyboardEvent&);

#include "ShizukuEditorClient.inc"

// The program's own pages are shown to the user as about:name. WebCore cancels every about: URL except about:blank and
// about:srcdoc ("cannot show URL"), so their documents are loaded as shizuku-page:name and mapped back for display.
static constexpr auto internalScheme = "shizuku-page:"_s;

static bool isInternalAddress(const String& url) { return url.startsWith("about:"_s) && url != "about:blank"_s && url != "about:srcdoc"_s; }
static String loadAddress(const String& url) { return isInternalAddress(url) ? makeString(internalScheme, url.substring(6)) : url; }
static String displayAddress(const String& url) { return url.startsWith(internalScheme) ? makeString("about:"_s, url.substring(internalScheme.length())) : url; }

// ------------------------------------------------------------------ frames
class FrameClient final : public EmptyFrameLoaderClient {
public:
    FrameClient(FrameLoader& loader, BrowserPage& page, bool isMainFrame)
        : EmptyFrameLoaderClient(loader)
        , m_page(page)
        , m_loader(loader)
        , m_isMainFrame(isMainFrame)
    {
    }

private:
    bool hasWebView() const final { return true; }
    void makeRepresentation(DocumentLoader*) final { }

    void transitionToCommittedForNewPage(InitializingIframe) final
    {
        Ref frame = m_loader.frame();
        IntSize size;
        if (m_isMainFrame) {
            if (RefPtr view = frame->view())
                size = view->size();
        }
        frame->createView(size, m_isMainFrame ? std::optional<Color> { Color::white } : std::nullopt, { });
    }

    void committedLoad(DocumentLoader* loader, const SharedBuffer& data) final { loader->commitData(data); }
    void finishedLoading(DocumentLoader*) final { }

    bool canHandleRequest(const ResourceRequest&) const final { return true; }
    bool canShowMIMEType(const String& type) const final { return MIMETypeRegistry::canShowMIMEType(type); }
    bool canShowMIMETypeAsHTML(const String& type) const final { return MIMETypeRegistry::canShowMIMEType(type); }
    String userAgent(const URL&) const final { return userAgentString(); }

    void dispatchDecidePolicyForResponse(const ResourceResponse& response, const ResourceRequest&, const String&, FramePolicyFunction&& decide) final
    {
        if (MIMETypeRegistry::canShowMIMEType(response.mimeType())) {
            decide(PolicyAction::Use);
            return;
        }
        decide(PolicyAction::Ignore);
        if (m_isMainFrame)
            m_page.didFailLoad(response.url().string(), makeString("This file type cannot be shown yet: "_s, response.mimeType()));
    }

    void dispatchDecidePolicyForNavigationAction(const NavigationAction&, const ResourceRequest& request, const ResourceResponse&, FormState*, const String&, std::optional<NavigationIdentifier>, std::optional<HitTestResult>&&, bool, NavigationUpgradeToHTTPSBehavior, SandboxFlags, PolicyDecisionMode, FramePolicyFunction&& decide) final
    {
        const URL& url = request.url();
        // A link to one of the program's own pages: show it through navigate(), which serves its document.
        if (m_isMainFrame && isInternalAddress(url.string())) {
            decide(PolicyAction::Ignore);
            m_page.navigateLater(url.string());
            return;
        }
        bool supported = url.protocolIsInHTTPFamily() || url.protocolIsFile() || url.protocolIsData() || url.protocolIsAbout() || url.protocolIsBlob()
            || url.string().startsWith(internalScheme);
        decide(supported ? PolicyAction::Use : PolicyAction::Ignore);
    }

    void dispatchDecidePolicyForNewWindowAction(const NavigationAction&, const ResourceRequest& request, FormState*, const String&, std::optional<HitTestResult>&&, FramePolicyFunction&& decide) final
    {
        // target=_blank and friends open a tab of the browser.
        String url = request.url().string();
        decide(PolicyAction::Ignore);
        if (request.url().protocolIsInHTTPFamily() || request.url().protocolIsFile())
            m_page.client().pageOpenTab(url);
    }

    void dispatchDidStartProvisionalLoad() final
    {
        if (m_isMainFrame)
            m_page.didStartLoad();
    }
    void dispatchDidCommitLoad(const std::optional<BackForwardCacheCommitData>&) final
    {
        if (m_isMainFrame) {
            if (RefPtr document = m_loader.frame().document())
                m_page.didCommit(displayAddress(document->url().string()));
        }
    }
    void dispatchDidFinishLoad() final
    {
        if (m_isMainFrame)
            m_page.didFinishLoad();
    }
    void dispatchDidFailProvisionalLoad(const ResourceError& error, WillContinueLoading, WillInternallyHandleFailure) final { failed(error); }
    void dispatchDidFailLoad(const ResourceError& error) final { failed(error); }
    void failed(const ResourceError& error)
    {
        if (!m_isMainFrame)
            return;
        // A cancelled load (the user pressed stop, or another navigation replaced it) keeps the current page.
        if (error.isCancellation() || (error.domain() == "ShizukuWebKit"_s && error.errorCode() == 5))
            m_page.didFinishLoad();
        else
            m_page.didFailLoad(displayAddress(error.failingURL().string()), error.localizedDescription());
    }

    void dispatchDidReceiveTitle(const StringWithDirection& title) final
    {
        if (m_isMainFrame)
            m_page.setTitle(title.string);
    }

    void dispatchDidPushStateWithinPage() final { sameDocument(false); }
    void dispatchDidReplaceStateWithinPage() final { sameDocument(true); }
    void dispatchDidChangeLocationWithinPage() final { sameDocument(false); }
    void dispatchDidPopStateWithinPage() final { sameDocument(true); }
    void sameDocument(bool replace)
    {
        if (!m_isMainFrame)
            return;
        if (RefPtr document = m_loader.frame().document())
            m_page.didPushState(displayAddress(document->url().string()), replace);
    }
    void dispatchGoToBackForwardItemAtIndex(int steps) final { m_page.historyStep(steps); }
    void dispatchEnqueueHistoryTraversalDelta(int delta) final { m_page.historyStep(delta); }

    RefPtr<LocalFrame> createFrame(const AtomString& name, HTMLFrameOwnerElement& owner) final
    {
        Page* page = m_page.page();
        if (!page)
            return nullptr;
        auto& browserPage = m_page;
        Ref frame = LocalFrame::createSubframe(*page, [&browserPage](auto&, auto& loader) {
            return makeUniqueRefWithoutRefCountedCheck<FrameClient>(loader, browserPage, false);
        }, generateFrameIdentifier(), owner.sandboxFlags(), ReferrerPolicy::EmptyString, owner, FrameTreeSyncData::create());
        frame->tree().setSpecifiedName(name);
        frame->init();
        return frame;
    }

    BrowserPage& m_page;
    FrameLoader& m_loader;
    bool m_isMainFrame;
};

// ------------------------------------------------------------------ <select>
class PopupMenuShizuku final : public PopupMenu {
public:
    static Ref<PopupMenuShizuku> create(BrowserPage& page, PopupMenuClient& client) { return adoptRef(*new PopupMenuShizuku(page, client)); }

private:
    PopupMenuShizuku(BrowserPage& page, PopupMenuClient& client)
        : m_page(page)
        , m_client(&client)
    {
    }

    void show(const IntRect& rect, LocalFrameView& view, int selected) final
    {
        if (!m_client)
            return;
        HMENU menu = CreatePopupMenu();
        if (!menu)
            return;
        int count = std::min(m_client->listSize(), 500);
        for (int i = 0; i < count; ++i) {
            if (m_client->itemIsSeparator(i)) {
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                continue;
            }
            UINT flags = MF_STRING;
            if (!m_client->itemIsEnabled(i) || m_client->itemIsLabel(i))
                flags |= MF_GRAYED;
            if (i == selected)
                flags |= MF_CHECKED;
            auto text = m_client->itemText(i).wideCharacters();
            AppendMenuW(menu, flags, i + 1, text.span().data());
        }
        IntRect inWindow = view.contentsToWindow(rect);
        POINT origin = m_page.client().pageOrigin();
        POINT at { origin.x + inWindow.x(), origin.y + inWindow.maxY() };
        HWND window = m_page.client().pageWindow();
        ClientToScreen(window, &at);
        int chosen = TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD | TPM_NONOTIFY, at.x, at.y, 0, window, nullptr);
        DestroyMenu(menu);
        if (!m_client)
            return;
        if (chosen > 0)
            m_client->valueChanged(chosen - 1);
        if (m_client)
            m_client->popupDidHide();
    }
    void hide() final { }
    void updateFromElement() final { }
    void disconnectClient() final { m_client = nullptr; }

    BrowserPage& m_page;
    PopupMenuClient* m_client;
};

// ------------------------------------------------------------------ chrome
class ChromeClientShizuku final : public EmptyChromeClient {
    WTF_DEPRECATED_MAKE_FAST_ALLOCATED(ChromeClientShizuku);
public:
    ChromeClientShizuku(BrowserPage& page, const int& width, const int& height)
        : m_page(page)
        , m_width(width)
        , m_height(height)
    {
    }

private:
    FloatRect windowRect() const final { return FloatRect(0, 0, m_width, m_height); }
    FloatRect pageRect() const final { return FloatRect(0, 0, m_width, m_height); }

    void invalidate(const IntRect& rect) const
    {
        RECT r { rect.x(), rect.y(), rect.maxX(), rect.maxY() };
        m_page.client().pageInvalidated(r);
    }
    void invalidateRootView(const IntRect& rect) final { invalidate(rect); }
    void invalidateContentsAndRootView(const IntRect& rect) final { invalidate(rect); }
    void invalidateContentsForSlowScroll(const IntRect& rect) final { invalidate(rect); }
    void scroll(const IntSize&, const IntRect& rectToScroll, const IntRect&) final { invalidate(rectToScroll); }

    void triggerRenderingUpdate() final { m_page.scheduleRenderingUpdate(); }
    bool scheduleRenderingUpdate() final
    {
        m_page.scheduleRenderingUpdate();
        return true;
    }

    void setCursor(const WebCore::Cursor& cursor) final
    {
        Pointer pointer = Pointer::Arrow;
        switch (cursor.type()) {
        case WebCore::Cursor::Type::Hand:
            pointer = Pointer::Hand;
            break;
        case WebCore::Cursor::Type::IBeam:
            pointer = Pointer::Text;
            break;
        case WebCore::Cursor::Type::Wait:
            pointer = Pointer::Wait;
            break;
        case WebCore::Cursor::Type::Cross:
            pointer = Pointer::Cross;
            break;
        case WebCore::Cursor::Type::Move:
            pointer = Pointer::Move;
            break;
        case WebCore::Cursor::Type::NotAllowed:
            pointer = Pointer::NotAllowed;
            break;
        case WebCore::Cursor::Type::ColumnResize:
            pointer = Pointer::ResizeColumn;
            break;
        case WebCore::Cursor::Type::RowResize:
            pointer = Pointer::ResizeRow;
            break;
        default:
            break;
        }
        m_page.client().pageCursor(pointer);
    }

    void mouseDidMoveOverElement(const HitTestResult& result, OptionSet<PlatformEventModifier>, const String&, TextDirection) final
    {
        m_page.client().pageStatus(result.absoluteLinkURL().string());
    }

    void runJavaScriptAlert(LocalFrame&, const String& message) final { m_page.client().pageAlert(message); }
    bool runJavaScriptConfirm(LocalFrame&, const String& message) final { return m_page.client().pageConfirm(message); }
    void addMessageToConsole(JSC::MessageSource, JSC::MessageLevel, const String& message, unsigned line, unsigned, const String& source) final
    {
        WTFLogAlways("console: %s (%s:%u)", reinterpret_cast<const char*>(message.utf8().data()), reinterpret_cast<const char*>(source.utf8().data()), line);
    }

    RefPtr<PopupMenu> createPopupMenu(PopupMenuClient& client) const final { return PopupMenuShizuku::create(m_page, client); }

    BrowserPage& m_page;
    const int& m_width;
    const int& m_height;
};

// ------------------------------------------------------------------ typing
static ASCIILiteral editingCommand(int key, bool control, bool shift)
{
    switch (key) {
    case VK_BACK:
        // A plain Backspace deletes on its WM_CHAR (see BrowserPage::key), as a Win32 edit control does: the input
        // method erases the syllable it is composing with a WM_CHAR backspace that has no VK_BACK keydown.
        return control ? "DeleteWordBackward"_s : ASCIILiteral { };
    case VK_DELETE:
        return control ? "DeleteWordForward"_s : "DeleteForward"_s;
    case VK_LEFT:
        if (control)
            return shift ? "MoveWordLeftAndModifySelection"_s : "MoveWordLeft"_s;
        return shift ? "MoveLeftAndModifySelection"_s : "MoveLeft"_s;
    case VK_RIGHT:
        if (control)
            return shift ? "MoveWordRightAndModifySelection"_s : "MoveWordRight"_s;
        return shift ? "MoveRightAndModifySelection"_s : "MoveRight"_s;
    case VK_UP:
        return shift ? "MoveUpAndModifySelection"_s : "MoveUp"_s;
    case VK_DOWN:
        return shift ? "MoveDownAndModifySelection"_s : "MoveDown"_s;
    case VK_HOME:
        if (control)
            return shift ? "MoveToBeginningOfDocumentAndModifySelection"_s : "MoveToBeginningOfDocument"_s;
        return shift ? "MoveToBeginningOfLineAndModifySelection"_s : "MoveToBeginningOfLine"_s;
    case VK_END:
        if (control)
            return shift ? "MoveToEndOfDocumentAndModifySelection"_s : "MoveToEndOfDocument"_s;
        return shift ? "MoveToEndOfLineAndModifySelection"_s : "MoveToEndOfLine"_s;
    case 'A':
        return control ? "SelectAll"_s : ASCIILiteral { };
    case 'C':
        return control ? "Copy"_s : ASCIILiteral { };
    case 'V':
        return control ? "Paste"_s : ASCIILiteral { };
    case 'X':
        return control ? "Cut"_s : ASCIILiteral { };
    case 'Z':
        return control ? (shift ? "Redo"_s : "Undo"_s) : ASCIILiteral { };
    case 'Y':
        return control ? "Redo"_s : ASCIILiteral { };
    default:
        return { };
    }
}

static void handleEditingKey(BrowserPage& page, KeyboardEvent& event)
{
    auto* platformEvent = event.underlyingPlatformEvent();
    if (!platformEvent || !page.page())
        return;
    RefPtr frame = page.page()->focusController().focusedOrMainFrame();
    RefPtr document = frame ? frame->document() : nullptr;
    if (!document)
        return;
    Editor& editor = document->editor();

    if (event.type() == eventNames().keydownEvent) {
        ASCIILiteral name = editingCommand(event.keyCode(), event.ctrlKey() && !event.altKey(), event.shiftKey());
        if (name.isNull())
            return;
        if (editor.command(String { name }).execute(&event))
            event.setDefaultHandled();
        return;
    }
    if (event.type() != eventNames().keypressEvent || !editor.canEdit())
        return;
    String text = platformEvent->text();
    if (text.isEmpty())
        return;
    char16_t c = text[0];
    if (c == '\r') {
        if (editor.command(event.shiftKey() ? "InsertLineBreak"_s : "InsertNewline"_s).execute(&event))
            event.setDefaultHandled();
    } else if (c >= 0x20 && c != 0x7f) {
        if (editor.insertText(text, &event))
            event.setDefaultHandled();
    }
}

static String keyIdentifierFor(WPARAM key)
{
    switch (key) {
    case VK_TAB:
        return "U+0009"_s;
    case VK_BACK:
        return "U+0008"_s;
    case VK_ESCAPE:
        return "U+001B"_s;
    case VK_DELETE:
        return "U+007F"_s;
    case VK_RETURN:
        return "Enter"_s;
    case VK_LEFT:
        return "Left"_s;
    case VK_RIGHT:
        return "Right"_s;
    case VK_UP:
        return "Up"_s;
    case VK_DOWN:
        return "Down"_s;
    case VK_PRIOR:
        return "PageUp"_s;
    case VK_NEXT:
        return "PageDown"_s;
    case VK_HOME:
        return "Home"_s;
    case VK_END:
        return "End"_s;
    default:
        return makeString("U+"_s, hex(static_cast<unsigned>(key), 4));
    }
}

static OptionSet<PlatformEvent::Modifier> keyboardModifiers()
{
    OptionSet<PlatformEvent::Modifier> modifiers;
    if (GetKeyState(VK_SHIFT) & 0x8000)
        modifiers.add(PlatformEvent::Modifier::ShiftKey);
    if (GetKeyState(VK_CONTROL) & 0x8000)
        modifiers.add(PlatformEvent::Modifier::ControlKey);
    if (GetKeyState(VK_MENU) & 0x8000)
        modifiers.add(PlatformEvent::Modifier::AltKey);
    return modifiers;
}

// ------------------------------------------------------------------ BrowserPage
BrowserPage::BrowserPage(BrowserPageClient& client, int width, int height)
    : m_client(client)
    , m_width(width)
    , m_height(height)
{
    auto configuration = pageConfigurationWithEmptyClients(std::nullopt, PAL::SessionID::defaultSessionID());
    configuration.chromeClient = makeUniqueRef<ChromeClientShizuku>(*this, m_width, m_height);
    configuration.editorClient = makeUniqueRef<EditorClientShizuku>(*this);
    configuration.cookieJar = createCookieJar();
    configuration.mainFrameCreationParameters = PageConfiguration::LocalMainFrameCreationParameters {
        CompletionHandler<UniqueRef<LocalFrameLoaderClient>(LocalFrame&, FrameLoader&)> { [this](auto&, auto& loader) {
            return makeUniqueRefWithoutRefCountedCheck<FrameClient>(loader, *this, true);
        } },
        SandboxFlags { },
        ReferrerPolicy::EmptyString
    };
    m_page = Page::create(WTF::move(configuration));

    Ref settings = m_page->settings();
    settings->setScriptEnabled(true);
    settings->setAcceleratedCompositingEnabled(false);
    settings->setAcceleratedDrawingEnabled(false);
    settings->setLoadsImagesAutomatically(true);
    settings->setLocalStorageEnabled(true);
    settings->setDefaultFontSize(16);
    settings->setDefaultFixedFontSize(13);
    settings->setStandardFontFamily("Noto Sans"_s);
    settings->setSansSerifFontFamily("Noto Sans"_s);
    settings->setSerifFontFamily("Noto Serif"_s);
    settings->setFixedFontFamily("Noto Sans Mono"_s);

    RefPtr frame = mainFrame();
    frame->setView(LocalFrameView::create(*frame, IntSize(width, height)));
    frame->init();
    m_page->focusController().setActive(true);
}

BrowserPage::~BrowserPage()
{
    if (RefPtr frame = mainFrame())
        frame->loader().stopAllLoaders();
    m_page = nullptr;
}

LocalFrame* BrowserPage::mainFrame() const
{
    return m_page ? m_page->localMainFrame() : nullptr;
}

void BrowserPage::load(const String& url)
{
    if (url.startsWith("about:"_s) && url != "about:blank"_s) {
        showHTML(m_client.pageInternalHTML(url), url);
        return;
    }
    RefPtr frame = mainFrame();
    URL target { url };
    if (!frame || !target.isValid()) {
        didFailLoad(url, "The address is not valid"_s);
        return;
    }
    ResourceRequest request { WTF::move(target) };
    frame->loader().load(FrameLoadRequest(*frame, WTF::move(request)));
}

void BrowserPage::navigateLater(const String& url)
{
    // Called while WebCore is deciding about a navigation: start the new one after it returns.
    callOnMainThread([this, alive = std::weak_ptr<bool>(m_alive), url = url.isolatedCopy()] {
        if (!alive.expired())
            navigate(url);
    });
}

void BrowserPage::navigate(const String& url)
{
    m_errorPageFor = String();
    m_pendingIndex = -1;
    m_url = url;
    load(url);
    m_client.pageStateChanged();
}

void BrowserPage::showHTML(const String& html, const String& url)
{
    RefPtr frame = mainFrame();
    if (!frame)
        return;
    auto bytes = html.utf8();
    URL target { loadAddress(url) };
    ResourceResponse response(URL { target }, "text/html"_s, bytes.length(), "UTF-8"_s);
    SubstituteData substitute(SharedBuffer::create(byteCast<uint8_t>(bytes.span())), URL { target }, WTF::move(response), SessionHistoryVisibility::Hidden);
    ResourceRequest request { WTF::move(target) };
    frame->loader().load(FrameLoadRequest(*frame, WTF::move(request), WTF::move(substitute)));
}

void BrowserPage::historyStep(int delta)
{
    int index = m_index + delta;
    if (!delta || index < 0 || index >= static_cast<int>(m_history.size()))
        return;
    // Called from script too: navigate after the current call returns.
    callOnMainThread([this, alive = std::weak_ptr<bool>(m_alive), index] {
        if (alive.expired() || index >= static_cast<int>(m_history.size()))
            return;
        m_pendingIndex = index;
        load(m_history[index]);
    });
}

void BrowserPage::back() { historyStep(-1); }
void BrowserPage::forward() { historyStep(1); }

void BrowserPage::reload()
{
    if (m_index < 0)
        return;
    m_pendingIndex = m_index;
    load(m_history[m_index]);
}

void BrowserPage::stop()
{
    if (RefPtr frame = mainFrame())
        frame->loader().stopAllLoaders();
    m_pendingIndex = -1;
    didFinishLoad();
}

void BrowserPage::didStartLoad()
{
    m_loading = true;
    m_client.pageStateChanged();
}

void BrowserPage::didCommit(const String& url)
{
    if (url == "about:blank"_s && m_index < 0)
        return;
    if (m_pendingIndex >= 0 && m_pendingIndex < static_cast<int>(m_history.size())) {
        m_index = m_pendingIndex;
        m_history[m_index] = url;
    } else if (m_index < 0 || m_history[m_index] != url) {
        m_history.shrink(m_index + 1);
        m_history.append(url);
        ++m_index;
    }
    m_pendingIndex = -1;
    m_url = url;
    m_title = String();
    m_client.pageStateChanged();
}

void BrowserPage::didPushState(const String& url, bool replace)
{
    if (replace && m_index >= 0)
        m_history[m_index] = url;
    else if (m_index < 0 || m_history[m_index] != url) {
        m_history.shrink(m_index + 1);
        m_history.append(url);
        ++m_index;
    }
    m_url = url;
    m_client.pageStateChanged();
}

void BrowserPage::didFinishLoad()
{
    m_loading = false;
    m_client.pageStateChanged();
}

static String escapeHTML(const String& text)
{
    return makeStringByReplacingAll(makeStringByReplacingAll(makeStringByReplacingAll(text, '&', "&amp;"_s), '<', "&lt;"_s), '"', "&quot;"_s);
}

void BrowserPage::didFailLoad(const String& url, const String& reason)
{
    m_loading = false;
    if (url == m_errorPageFor)
        return;                 // the error page itself failed: show nothing rather than loop
    m_errorPageFor = url;
    callOnMainThread([this, alive = std::weak_ptr<bool>(m_alive), url = url, reason = reason] {
        if (alive.expired())
            return;
        String html = makeString(
            String::fromUTF8("<!doctype html><meta charset=utf-8><title>페이지를 열 수 없음</title><style>"
            "body{font:15px 'Noto Sans',sans-serif;background:#f5f5f7;color:#1d1d1f;display:flex;justify-content:center}"
            "main{background:#fff;border-radius:14px;box-shadow:0 8px 30px rgba(0,0,0,.08);padding:32px 40px;margin-top:80px;max-width:560px}"
            "h1{font-size:22px;margin:0 0 12px}p{color:#6e6e73;word-break:break-all}"
            "a{display:inline-block;margin-top:12px;background:#0a84ff;color:#fff;text-decoration:none;padding:8px 20px;border-radius:8px}"
            "</style><main><h1>페이지를 열 수 없습니다</h1><p>"),
            escapeHTML(reason), "</p><p>"_s, escapeHTML(url), "</p><a href=\""_s, escapeHTML(url), String::fromUTF8("\">다시 시도</a></main>"));
        showHTML(html, url);
    });
    m_client.pageStateChanged();
}

void BrowserPage::setTitle(const String& title)
{
    m_title = title;
    m_client.pageStateChanged();
}

void BrowserPage::resize(int width, int height)
{
    m_width = width;
    m_height = height;
    if (RefPtr frame = mainFrame()) {
        if (RefPtr view = frame->view())
            view->resize(IntSize(width, height));
    }
    m_renderingScheduled = true;
}

void BrowserPage::updateRendering()
{
    m_renderingScheduled = false;
    if (!m_page)
        return;
    m_page->updateRendering();
    m_page->finalizeRenderingUpdate({ });
}

void BrowserPage::paint(uint32_t* pixels, int width, int height, const RECT& dirty)
{
    IntRect rect(dirty.left, dirty.top, dirty.right - dirty.left, dirty.bottom - dirty.top);
    rect.intersect(IntRect(0, 0, width, height));
    if (rect.isEmpty())
        return;
    RefPtr frame = mainFrame();
    RefPtr view = frame ? frame->view() : nullptr;
    if (view)
        view->updateLayoutAndStyleIfNeededRecursive();

    auto info = SkImageInfo::MakeN32Premul(width, height);
    auto surface = SkSurfaces::WrapPixels(info, pixels, static_cast<size_t>(width) * 4);
    if (!surface)
        return;
    GraphicsContextSkia context(*surface->getCanvas(), RenderingMode::Unaccelerated, RenderingPurpose::Unspecified);
    context.save();
    context.clip(rect);
    context.fillRect(FloatRect(rect), Color::white);
    if (view)
        view->paint(context, rect);
    context.restore();
}

void BrowserPage::mouse(UINT message, POINT point, WPARAM keys, int clickCount)
{
    RefPtr frame = mainFrame();
    if (!frame || !frame->view())
        return;
    MouseButton button = MouseButton::None;
    PlatformEvent::Type type = PlatformEvent::Type::MouseMoved;
    switch (message) {
    case WM_LBUTTONDOWN:
    case WM_LBUTTONDBLCLK:
        button = MouseButton::Left;
        type = PlatformEvent::Type::MousePressed;
        break;
    case WM_MBUTTONDOWN:
        button = MouseButton::Middle;
        type = PlatformEvent::Type::MousePressed;
        break;
    case WM_RBUTTONDOWN:
        button = MouseButton::Right;
        type = PlatformEvent::Type::MousePressed;
        break;
    case WM_LBUTTONUP:
        button = MouseButton::Left;
        type = PlatformEvent::Type::MouseReleased;
        break;
    case WM_MBUTTONUP:
        button = MouseButton::Middle;
        type = PlatformEvent::Type::MouseReleased;
        break;
    case WM_RBUTTONUP:
        button = MouseButton::Right;
        type = PlatformEvent::Type::MouseReleased;
        break;
    default:
        if (keys & MK_LBUTTON)
            button = MouseButton::Left;
        break;
    }
    POINT screen = point;
    POINT origin = m_client.pageOrigin();
    screen.x += origin.x;
    screen.y += origin.y;
    ClientToScreen(m_client.pageWindow(), &screen);
    PlatformMouseEvent event(IntPoint(point.x, point.y), IntPoint(screen.x, screen.y), button, type,
        type == PlatformEvent::Type::MouseMoved ? 0 : clickCount, keyboardModifiers(), MonotonicTime::now(), 0,
        SyntheticClickType::NoTap, MouseEventInputSource::UserDriven);
    if (type == PlatformEvent::Type::MousePressed)
        frame->eventHandler().handleMousePressEvent(event);
    else if (type == PlatformEvent::Type::MouseReleased)
        frame->eventHandler().handleMouseReleaseEvent(event);
    else
        frame->eventHandler().mouseMoved(event);
}

void BrowserPage::wheel(POINT point, int delta, bool horizontal, WPARAM keys)
{
    RefPtr frame = mainFrame();
    if (!frame || !frame->view())
        return;
    float ticks = static_cast<float>(delta) / WHEEL_DELTA;
    float pixels = ticks * 100;
    PlatformWheelEvent event(IntPoint(point.x, point.y), IntPoint(point.x, point.y), horizontal ? -pixels : 0, horizontal ? 0 : pixels,
        horizontal ? -ticks : 0, horizontal ? 0 : ticks, PlatformWheelEventGranularity::ScrollByPixelWheelEvent,
        keys & MK_SHIFT, keys & MK_CONTROL, false, false);
    frame->eventHandler().handleWheelEvent(event, { WheelEventProcessingSteps::SynchronousScrolling, WheelEventProcessingSteps::BlockingDOMEventDispatch });
}

bool BrowserPage::key(UINT message, WPARAM wParam, LPARAM lParam)
{
    if (!m_page)
        return false;
    RefPtr frame = m_page->focusController().focusedOrMainFrame();
    if (!frame)
        return false;
    static NeverDestroyed<WindowsKeyNames> names;
    bool system = message == WM_SYSKEYDOWN || message == WM_SYSKEYUP || message == WM_SYSCHAR;
    bool repeat = lParam & (1 << 30);
    auto modifiers = keyboardModifiers();

    if (message == WM_CHAR || message == WM_SYSCHAR) {
        // A keydown the page consumed must not also type its character.
        if (m_keyHandled)
            return true;
        char16_t character = static_cast<char16_t>(wParam);
        if (character == '\b') {
            RefPtr document = frame->document();
            return document && document->editor().canEdit() && document->editor().command("DeleteBackward"_s).execute();
        }
        if (character < 0x20 && character != '\r')
            return false;
        String text(std::span { &character, 1 });
        PlatformKeyboardEvent event(PlatformEvent::Type::Char, text, text, names->domKeyFromChar(character),
            names->domCodeFromLParam(lParam), String(), character, repeat, false, system, modifiers, MonotonicTime::now());
        return frame->eventHandler().keyEvent(event);
    }

    bool down = message == WM_KEYDOWN || message == WM_SYSKEYDOWN;
    PlatformKeyboardEvent event(down ? PlatformEvent::Type::RawKeyDown : PlatformEvent::Type::KeyUp, String(), String(),
        names->domKeyFromParams(wParam, lParam), names->domCodeFromLParam(lParam), keyIdentifierFor(wParam),
        static_cast<int>(wParam), repeat, false, system, modifiers, MonotonicTime::now());
    bool handled = frame->eventHandler().keyEvent(event);
    if (down)
        m_keyHandled = handled && wParam != VK_RETURN && wParam != VK_SPACE;
    return handled;
}

void BrowserPage::setFocused(bool focused)
{
    if (m_page)
        m_page->focusController().setFocused(focused);
}

} // namespace Shizuku
