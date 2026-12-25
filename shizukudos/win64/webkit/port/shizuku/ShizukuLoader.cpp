/*
 * SPDX-License-Identifier: GPL-2.0-only
 * ShizukuDOS "Shizuku" WebKit port: network loading (ShizukuLoader.h).
 *
 * WebCore hands every resource (documents, style sheets, scripts, images, fetch and XMLHttpRequest) to the loader
 * strategy. Each load is a Job: http(s) requests run on a small pool of worker threads that block in WinHTTP and post
 * the response, data and completion back to the main thread; redirects are reported to the ResourceLoader first, so
 * WebCore applies its redirect rules (CORS, CSP, mixed content) before the next request is sent. WinHTTP's own
 * redirect and cookie handling are off: cookies are shared with document.cookie through CookieStore below.
 */
#include "ShizukuConfig.h"
#include "ShizukuLoader.h"

#include <WebCore/CachedResource.h>
#include <WebCore/Document.h>
#include <WebCore/FormData.h>
#include <WebCore/HTTPHeaderMap.h>
#include <WebCore/LocalFrame.h>
#include <WebCore/MIMETypeRegistry.h>
#include <WebCore/NetworkLoadMetrics.h>
#include <WebCore/ResourceError.h>
#include <WebCore/ResourceLoader.h>
#include <WebCore/ResourceRequest.h>
#include <WebCore/ResourceResponse.h>
#include <WebCore/SharedBuffer.h>
#include <WebCore/StorageSessionProvider.h>
#include <WebCore/SubresourceLoader.h>
#include <windows.h>
#include <winhttp.h>
#include <wtf/Condition.h>
#include <wtf/Deque.h>
#include <wtf/FileSystem.h>
#include <wtf/Lock.h>
#include <wtf/MainThread.h>
#include <wtf/NeverDestroyed.h>
#include <wtf/ThreadSafeRefCounted.h>
#include <wtf/Threading.h>
#include <wtf/URL.h>
#include <wtf/WallTime.h>
#include <wtf/text/StringBuilder.h>
#include <wtf/text/WTFString.h>
#include <wtf/text/StringToIntegerConversion.h>

namespace Shizuku {
using namespace WebCore;

static constexpr auto errorDomain = "ShizukuWebKit"_s;
static constexpr unsigned workerCount = 6;
static constexpr unsigned maximumRedirects = 20;
static constexpr size_t maximumResponseBytes = 256 * 1024 * 1024;

const String& userAgentString()
{
    static NeverDestroyed<String> agent { "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15 ShizukuOS/10 Terrasphere/1.0"_s };
    return agent;
}

// ------------------------------------------------------------------ cookies
namespace {

struct StoredCookie {
    String name;
    String value;
    String domain;          // lower case, without a leading dot
    String path;
    double expires { 0 };   // seconds since the epoch, 0 = session cookie
    bool hostOnly { true };
    bool secure { false };
    bool httpOnly { false };
};

class CookieStore {
public:
    static CookieStore& singleton()
    {
        static NeverDestroyed<CookieStore> store;
        return store;
    }

    String headerFor(const URL& url, bool forScript)
    {
        Locker locker { m_lock };
        String host = url.host().convertToASCIILowercase();
        String path = url.path().toString();
        if (path.isEmpty())
            path = "/"_s;
        bool secure = url.protocolIs("https"_s);
        double now = WallTime::now().secondsSinceEpoch().value();
        StringBuilder header;
        for (auto& cookie : m_cookies) {
            if (cookie.expires && cookie.expires <= now)
                continue;
            if ((cookie.secure && !secure) || (cookie.httpOnly && forScript))
                continue;
            if (!domainMatches(host, cookie) || !pathMatches(path, cookie.path))
                continue;
            if (!header.isEmpty())
                header.append("; "_s);
            if (!cookie.name.isEmpty())
                header.append(cookie.name, '=');
            header.append(cookie.value);
        }
        return header.toString();
    }

    // One Set-Cookie header, or one document.cookie assignment (fromScript).
    void set(const URL& url, const String& line, bool fromScript)
    {
        auto parts = line.split(';');
        if (parts.isEmpty())
            return;
        StoredCookie cookie;
        String first = parts[0].trim(isASCIIWhitespace<char16_t>);
        size_t equals = first.find('=');
        if (equals == notFound)
            cookie.value = first;
        else {
            cookie.name = first.left(equals).trim(isASCIIWhitespace<char16_t>);
            cookie.value = first.substring(equals + 1).trim(isASCIIWhitespace<char16_t>);
        }
        if (cookie.name.isEmpty() && cookie.value.isEmpty())
            return;

        String host = url.host().convertToASCIILowercase();
        cookie.domain = host;
        String urlPath = url.path().toString();
        size_t slash = urlPath.reverseFind('/');
        cookie.path = (slash == notFound || !slash) ? String("/"_s) : urlPath.left(slash);

        double now = WallTime::now().secondsSinceEpoch().value();
        bool maxAgeSeen = false;
        for (size_t i = 1; i < parts.size(); ++i) {
            String attribute = parts[i].trim(isASCIIWhitespace<char16_t>);
            size_t at = attribute.find('=');
            String key = (at == notFound ? attribute : attribute.left(at)).trim(isASCIIWhitespace<char16_t>).convertToASCIILowercase();
            String value = at == notFound ? String(emptyString()) : attribute.substring(at + 1).trim(isASCIIWhitespace<char16_t>);
            if (key == "domain"_s && !value.isEmpty()) {
                if (value.startsWith('.'))
                    value = value.substring(1);
                value = value.convertToASCIILowercase();
                // A site may widen a cookie to a parent of its own host, never to another site or a bare label.
                if (value != host && !(host.endsWith(makeString('.', value)) && value.contains('.')))
                    return;
                cookie.domain = value;
                cookie.hostOnly = false;
            } else if (key == "path"_s && value.startsWith('/'))
                cookie.path = value;
            else if (key == "secure"_s)
                cookie.secure = true;
            else if (key == "httponly"_s)
                cookie.httpOnly = true;
            else if (key == "max-age"_s) {
                if (auto seconds = parseInteger<int64_t>(value)) {
                    maxAgeSeen = true;
                    cookie.expires = *seconds <= 0 ? 1 : now + static_cast<double>(*seconds);
                }
            } else if (key == "expires"_s && !maxAgeSeen) {
                SYSTEMTIME time;
                FILETIME file;
                auto wide = value.wideCharacters();
                if (WinHttpTimeToSystemTime(wide.span().data(), &time) && SystemTimeToFileTime(&time, &file)) {
                    ULARGE_INTEGER ticks { { file.dwLowDateTime, file.dwHighDateTime } };
                    cookie.expires = std::max(1.0, static_cast<double>(ticks.QuadPart) / 1e7 - 11644473600.0);
                }
            }
        }
        if (fromScript && cookie.httpOnly)
            return;

        Locker locker { m_lock };
        for (size_t i = 0; i < m_cookies.size(); ++i) {
            auto& old = m_cookies[i];
            if (old.name == cookie.name && old.domain == cookie.domain && old.path == cookie.path) {
                if (fromScript && old.httpOnly)
                    return;
                m_cookies.removeAt(i);
                break;
            }
        }
        if (cookie.expires && cookie.expires <= now)
            return;
        if (m_cookies.size() >= 3000)
            m_cookies.removeAt(0);
        m_cookies.append(WTF::move(cookie));
    }

private:
    static bool domainMatches(const String& host, const StoredCookie& cookie)
    {
        if (host == cookie.domain)
            return true;
        return !cookie.hostOnly && host.endsWith(makeString('.', cookie.domain));
    }

    static bool pathMatches(const String& path, const String& cookiePath)
    {
        if (path == cookiePath)
            return true;
        if (!path.startsWith(cookiePath))
            return false;
        return cookiePath.endsWith('/') || path[cookiePath.length()] == '/';
    }

    Lock m_lock;
    Vector<StoredCookie> m_cookies;
};

class NoStorageSessionProvider final : public StorageSessionProvider {
    CookieStorageSession* storageSession() const final { return nullptr; }
};

class ScriptCookieJar final : public CookieJar {
public:
    ScriptCookieJar()
        : CookieJar(adoptRef(*new NoStorageSessionProvider))
    {
    }
    String cookies(Document&, const URL& url) const final { return CookieStore::singleton().headerFor(url, true); }
    void setCookies(Document&, const URL& url, const String& cookie) final { CookieStore::singleton().set(url, cookie, true); }
    bool cookiesEnabled(Document&) final { return true; }
    std::pair<String, SecureCookiesAccessed> cookieRequestHeaderFieldValue(const URL&, const SameSiteInfo&, const URL& url, IncludeSecureCookies) const final
    {
        return { CookieStore::singleton().headerFor(url, false), SecureCookiesAccessed::No };
    }
};

// ------------------------------------------------------------------ WinHTTP
struct HTTPRequestData {
    Vector<wchar_t> url;
    Vector<wchar_t> method;
    Vector<wchar_t> headers;
    Vector<uint8_t> body;
    String plainURL;            // isolated copy, for cookies
    bool useCookies { true };
};

struct HTTPResponseData {
    int status { 0 };
    String statusText;
    Vector<std::pair<String, String>> headers;
};

static HINTERNET httpSession()
{
    static HINTERNET session = [] {
        auto agent = userAgentString().wideCharacters();
        HINTERNET handle = WinHttpOpen(agent.span().data(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!handle)
            return handle;
        // The environment variable http_proxy (host:port) selects a proxy, as curl and test rigs expect.
        wchar_t proxy[256];
        DWORD length = GetEnvironmentVariableW(L"http_proxy", proxy, 256);
        if (length && length < 256) {
            wchar_t* name = proxy;
            if (!wcsncmp(name, L"http://", 7))
                name += 7;
            size_t end = wcslen(name);
            if (end && name[end - 1] == L'/')
                name[end - 1] = 0;
            WINHTTP_PROXY_INFO info { WINHTTP_ACCESS_TYPE_NAMED_PROXY, name, nullptr };
            WinHttpSetOption(handle, WINHTTP_OPTION_PROXY, &info, sizeof info);
        }
        WinHttpSetTimeouts(handle, 30000, 30000, 60000, 90000);
        return handle;
    }();
    return session;
}

struct HTTPHandles {
    HINTERNET connection { nullptr };
    HINTERNET request { nullptr };
    ~HTTPHandles()
    {
        if (request)
            WinHttpCloseHandle(request);
        if (connection)
            WinHttpCloseHandle(connection);
    }
};

// Sends one request and reads the response head. Returns 0 or the Win32 error.
static DWORD sendRequest(const HTTPRequestData& data, HTTPHandles& handles, HTTPResponseData& response)
{
    URL_COMPONENTS parts { };
    parts.dwStructSize = sizeof parts;
    wchar_t host[512];
    Vector<wchar_t> path(data.url.size() + 2);
    parts.lpszHostName = host;
    parts.dwHostNameLength = 512;
    parts.lpszUrlPath = path.mutableSpan().data();
    parts.dwUrlPathLength = path.size();
    if (!WinHttpCrackUrl(data.url.span().data(), 0, 0, &parts))
        return GetLastError();

    HINTERNET session = httpSession();
    if (!session)
        return ERROR_WINHTTP_INTERNAL_ERROR;
    if (!(handles.connection = WinHttpConnect(session, host, parts.nPort, 0)))
        return GetLastError();
    DWORD flags = parts.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0;
    if (!(handles.request = WinHttpOpenRequest(handles.connection, data.method.span().data(), path.span().data(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags)))
        return GetLastError();

    DWORD disable = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES;
    WinHttpSetOption(handles.request, WINHTTP_OPTION_DISABLE_FEATURE, &disable, sizeof disable);
    DWORD decompression = WINHTTP_DECOMPRESSION_FLAG_ALL;
    WinHttpSetOption(handles.request, WINHTTP_OPTION_DECOMPRESSION, &decompression, sizeof decompression);

    if (!data.headers.isEmpty() && data.headers[0])
        WinHttpAddRequestHeaders(handles.request, data.headers.span().data(), static_cast<DWORD>(-1), WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
    if (data.useCookies) {
        URL url { data.plainURL };
        String cookies = CookieStore::singleton().headerFor(url, false);
        if (!cookies.isEmpty()) {
            auto line = makeString("Cookie: "_s, cookies).wideCharacters();
            WinHttpAddRequestHeaders(handles.request, line.span().data(), static_cast<DWORD>(-1), WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
        }
    }

    void* body = data.body.isEmpty() ? nullptr : const_cast<uint8_t*>(data.body.span().data());
    DWORD length = static_cast<DWORD>(data.body.size());
    if (!WinHttpSendRequest(handles.request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, body, length, length, 0))
        return GetLastError();
    if (!WinHttpReceiveResponse(handles.request, nullptr))
        return GetLastError();

    DWORD size = 0;
    WinHttpQueryHeaders(handles.request, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &size, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return ERROR_WINHTTP_INVALID_SERVER_RESPONSE;
    Vector<wchar_t> raw(size / sizeof(wchar_t) + 1);
    raw.fill(0);
    if (!WinHttpQueryHeaders(handles.request, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, raw.mutableSpan().data(), &size, WINHTTP_NO_HEADER_INDEX))
        return GetLastError();

    String head { raw.span().data(), static_cast<unsigned>(wcslen(raw.span().data())) };
    auto lines = head.split('\n');
    URL url { data.plainURL };
    for (size_t i = 0; i < lines.size(); ++i) {
        String line = lines[i].trim(isASCIIWhitespace<char16_t>);
        if (line.isEmpty())
            continue;
        if (!i && line.startsWith("HTTP/"_s)) {
            size_t first = line.find(' ');
            size_t second = first == notFound ? notFound : line.find(' ', first + 1);
            if (first != notFound)
                response.status = parseInteger<int>(StringView(line).substring(first + 1, second == notFound ? line.length() : second - first - 1)).value_or(0);
            if (second != notFound)
                response.statusText = line.substring(second + 1);
            continue;
        }
        size_t colon = line.find(':');
        if (colon == notFound)
            continue;
        String name = line.left(colon);
        String value = line.substring(colon + 1).trim(isASCIIWhitespace<char16_t>);
        if (data.useCookies && equalLettersIgnoringASCIICase(name, "set-cookie"_s))
            CookieStore::singleton().set(url, value, false);
        response.headers.append({ WTF::move(name), WTF::move(value) });
    }
    return response.status ? 0 : ERROR_WINHTTP_INVALID_SERVER_RESPONSE;
}

// Reads the next piece of the body; an empty chunk with 0 is the end.
static DWORD readChunk(HINTERNET request, Vector<uint8_t>& chunk)
{
    chunk.resize(32768);
    DWORD got = 0;
    if (!WinHttpReadData(request, chunk.mutableSpan().data(), static_cast<DWORD>(chunk.size()), &got))
        return GetLastError();
    chunk.shrink(got);
    return 0;
}

static String errorText(DWORD error)
{
    switch (error) {
    case ERROR_WINHTTP_NAME_NOT_RESOLVED:
        return "The server name could not be found"_s;
    case ERROR_WINHTTP_CANNOT_CONNECT:
        return "Cannot connect to the server"_s;
    case ERROR_WINHTTP_TIMEOUT:
        return "The server did not answer in time"_s;
    case ERROR_WINHTTP_SECURE_FAILURE:
        return "The server's certificate is not trusted"_s;
    case ERROR_WINHTTP_CONNECTION_ERROR:
        return "The connection was interrupted"_s;
    default:
        return makeString("Network error "_s, error);
    }
}

static HTTPRequestData requestData(const ResourceRequest& request, bool useCookies)
{
    HTTPRequestData data;
    URL url = request.url();
    url.removeFragmentIdentifier();
    data.plainURL = url.string().isolatedCopy();
    data.url = url.string().wideCharacters();
    data.method = request.httpMethod().wideCharacters();
    StringBuilder headers;
    bool userAgent = false;
    for (auto& header : request.httpHeaderFields()) {
        if (equalLettersIgnoringASCIICase(header.key, "accept-encoding"_s) || equalLettersIgnoringASCIICase(header.key, "cookie"_s))
            continue;
        userAgent |= equalLettersIgnoringASCIICase(header.key, "user-agent"_s);
        headers.append(header.key, ": "_s, header.value, "\r\n"_s);
    }
    if (!userAgent)
        headers.append("User-Agent: "_s, userAgentString(), "\r\n"_s);
    headers.append("Accept-Language: ko-KR,ko;q=0.9,en;q=0.8\r\n"_s);
    data.headers = headers.toString().wideCharacters();
    if (RefPtr body = request.httpBody())
        data.body = body->flatten();
    data.useCookies = useCookies;
    return data;
}

static ResourceResponse makeResponse(const URL& url, const HTTPResponseData& data)
{
    String contentType;
    String length;
    for (auto& [name, value] : data.headers) {
        if (equalLettersIgnoringASCIICase(name, "content-type"_s))
            contentType = value;
        else if (equalLettersIgnoringASCIICase(name, "content-length"_s))
            length = value;
    }
    auto parts = contentType.split(';');
    String mime = parts.isEmpty() ? String() : parts[0].trim(isASCIIWhitespace<char16_t>).convertToASCIILowercase();
    String charset;
    for (size_t i = 1; i < parts.size(); ++i) {
        String parameter = parts[i].trim(isASCIIWhitespace<char16_t>);
        if (parameter.startsWithIgnoringASCIICase("charset="_s))
            charset = parameter.substring(8).removeCharacters([](char16_t c) { return c == '"' || c == '\''; });
    }
    if (mime.isEmpty())
        mime = MIMETypeRegistry::mimeTypeForPath(url.path());
    ResourceResponse response(URL { url }, WTF::move(mime), parseInteger<long long>(length).value_or(-1), WTF::move(charset));
    response.setHTTPStatusCode(data.status);
    response.setHTTPStatusText(String { data.statusText });
    for (auto& [name, value] : data.headers) {
        if (!equalLettersIgnoringASCIICase(name, "set-cookie"_s))
            response.addHTTPHeaderField(name, value);
    }
    return response;
}

static ResourceError networkError(const URL& url, DWORD code)
{
    return ResourceError(errorDomain, static_cast<int>(code), url, errorText(code), ResourceError::Type::General);
}

// ------------------------------------------------------------------ jobs
// A job belongs to the main thread (it holds the ResourceLoader); workers only see its request data.
class Job final : public ThreadSafeRefCounted<Job, WTF::DestructionThread::Main> {
public:
    static Ref<Job> create(ResourceLoader& loader) { return adoptRef(*new Job(loader)); }

    RefPtr<ResourceLoader> loader;          // main thread
    std::atomic<bool> cancelled { false };
    HTTPRequestData request;                // written on the main thread before the job is queued
    URL url;                                // main thread
    unsigned redirects { 0 };

private:
    explicit Job(ResourceLoader& resourceLoader)
        : loader(&resourceLoader)
    {
    }
};

class WorkerPool {
public:
    static WorkerPool& singleton()
    {
        static NeverDestroyed<WorkerPool> pool;
        return pool;
    }

    void post(Ref<Job>&& job)
    {
        {
            Locker locker { m_lock };
            m_queue.append(WTF::move(job));
            if (!m_idle && m_threads < workerCount) {
                ++m_threads;
                Thread::create("Shizuku network"_s, [this] { run(); })->detach();
            }
        }
        m_condition.notifyOne();
    }

private:
    void run();

    Lock m_lock;
    Condition m_condition;
    Deque<Ref<Job>> m_queue;
    unsigned m_threads { 0 };
    unsigned m_idle { 0 };
};

static HashMap<ResourceLoader*, Ref<Job>>& activeJobs()
{
    static NeverDestroyed<HashMap<ResourceLoader*, Ref<Job>>> jobs;
    return jobs;
}

static void finishJob(Job& job)
{
    if (job.loader)
        activeJobs().remove(job.loader.get());
}

static bool isAlive(Job& job)
{
    return !job.cancelled && job.loader && !job.loader->reachedTerminalState();
}

static void failJob(Ref<Job>&& job, DWORD error)
{
    callOnMainThread([job = WTF::move(job), error] {
        if (!isAlive(job))
            return;
        finishJob(job);
        Ref loader = *job->loader;
        loader->didFail(networkError(job->url, error));
    });
}

static void startHTTP(Ref<Job>&& job);

static void redirectJob(Ref<Job>&& job, HTTPResponseData&& response, String&& location)
{
    callOnMainThread([job = WTF::move(job), response = crossThreadCopy(WTF::move(response.headers)), status = response.status, statusText = WTF::move(response.statusText).isolatedCopy(), location = WTF::move(location).isolatedCopy()]() mutable {
        if (!isAlive(job))
            return;
        Ref loader = *job->loader;
        URL target { job->url, location };
        if (!target.isValid() || !target.protocolIsInHTTPFamily() || ++job->redirects > maximumRedirects) {
            finishJob(job);
            loader->didFail(networkError(job->url, ERROR_WINHTTP_REDIRECT_FAILED));
            return;
        }
        if (!target.hasFragmentIdentifier() && job->url.hasFragmentIdentifier())
            target.setFragmentIdentifier(job->url.fragmentIdentifier());

        HTTPResponseData head;
        head.status = status;
        head.statusText = statusText;
        head.headers = WTF::move(response);
        ResourceResponse redirectResponse = makeResponse(job->url, head);

        ResourceRequest next = loader->request();
        next.setURL(URL { target });
        if (status == 303 || ((status == 301 || status == 302) && equalLettersIgnoringASCIICase(next.httpMethod(), "post"_s))) {
            next.setHTTPMethod("GET"_s);
            next.setHTTPBody(nullptr);
            next.clearHTTPContentType();
        }
        if (!protocolHostAndPortAreEqual(job->url, target))
            next.clearHTTPAuthorization();
        loader->willSendRequest(WTF::move(next), redirectResponse, [job](ResourceRequest&& approved) mutable {
            if (approved.isNull() || !isAlive(job))
                return;
            job->url = approved.url();
            job->request = requestData(approved, approved.allowCookies());
            startHTTP(Ref { job.get() });
        });
    });
}

void WorkerPool::run()
{
    while (true) {
        RefPtr<Job> next;
        {
            Locker locker { m_lock };
            ++m_idle;
            while (m_queue.isEmpty())
                m_condition.wait(m_lock);
            --m_idle;
            next = m_queue.takeFirst().ptr();
        }
        Ref job = next.releaseNonNull();
        // Every path below hands the last reference to the main thread.
        if (job->cancelled) {
            callOnMainThread([job = WTF::move(job)] { });
            continue;
        }

        HTTPHandles handles;
        HTTPResponseData response;
        if (DWORD error = sendRequest(job->request, handles, response)) {
            failJob(WTF::move(job), error);
            continue;
        }

        if (response.status == 301 || response.status == 302 || response.status == 303 || response.status == 307 || response.status == 308) {
            String location;
            for (auto& [name, value] : response.headers) {
                if (equalLettersIgnoringASCIICase(name, "location"_s))
                    location = value;
            }
            if (!location.isEmpty()) {
                redirectJob(WTF::move(job), WTF::move(response), WTF::move(location));
                continue;
            }
        }

        callOnMainThread([job = Ref { job.get() }, headers = crossThreadCopy(WTF::move(response.headers)), status = response.status, statusText = WTF::move(response.statusText).isolatedCopy()]() mutable {
            if (!isAlive(job))
                return;
            HTTPResponseData head;
            head.status = status;
            head.statusText = statusText;
            head.headers = WTF::move(headers);
            Ref loader = *job->loader;
            loader->didReceiveResponse(makeResponse(job->url, head), [] { });
        });

        size_t total = 0;
        DWORD error = 0;
        while (!job->cancelled) {
            Vector<uint8_t> chunk;
            if ((error = readChunk(handles.request, chunk)) || chunk.isEmpty())
                break;
            total += chunk.size();
            if (total > maximumResponseBytes) {
                error = ERROR_NOT_ENOUGH_MEMORY;
                break;
            }
            callOnMainThread([job = Ref { job.get() }, chunk = WTF::move(chunk)] {
                if (!isAlive(job))
                    return;
                Ref loader = *job->loader;
                Ref buffer = SharedBuffer::create(chunk.span());
                loader->didReceiveData(buffer.get(), buffer->size(), DataPayloadBytes);
            });
        }
        if (error) {
            failJob(WTF::move(job), error);
            continue;
        }
        callOnMainThread([job = WTF::move(job)] {
            if (!isAlive(job))
                return;
            finishJob(job);
            Ref loader = *job->loader;
            loader->didFinishLoading(NetworkLoadMetrics { });
        });
    }
}

static void startHTTP(Ref<Job>&& job)
{
    WorkerPool::singleton().post(WTF::move(job));
}

static void loadFile(Ref<Job>&& job)
{
    callOnMainThread([job = WTF::move(job)] {
        if (!isAlive(job))
            return;
        finishJob(job);
        Ref loader = *job->loader;
        auto bytes = FileSystem::readEntireFile(job->url.fileSystemPath());
        if (!bytes) {
            loader->didFail(networkError(job->url, ERROR_FILE_NOT_FOUND));
            return;
        }
        String mime = MIMETypeRegistry::mimeTypeForPath(job->url.path());
        ResourceResponse response(URL { job->url }, String { mime }, bytes->size(), String());
        response.setHTTPStatusCode(200);
        loader->didReceiveResponse(WTF::move(response), [] { });
        if (!isAlive(job))
            return;
        Ref buffer = SharedBuffer::create(bytes->span());
        loader->didReceiveData(buffer.get(), buffer->size(), DataPayloadBytes);
        if (isAlive(job))
            loader->didFinishLoading(NetworkLoadMetrics { });
    });
}

static void startLoader(ResourceLoader& loader)
{
    URL url = loader.request().url();
    if (url.protocolIsData()) {
        loader.start();             // WebCore decodes data: itself
        return;
    }
    Ref job = Job::create(loader);
    job->url = url;
    activeJobs().add(&loader, job.copyRef());
    if (url.protocolIsInHTTPFamily()) {
        job->request = requestData(loader.request(), loader.request().allowCookies());
        startHTTP(WTF::move(job));
    } else if (url.protocolIsFile())
        loadFile(WTF::move(job));
    else {
        callOnMainThread([job = WTF::move(job)] {
            if (!isAlive(job))
                return;
            finishJob(job);
            Ref loader = *job->loader;
            loader->didFail(ResourceError(errorDomain, 4, job->url, "Cannot show this URL"_s, ResourceError::Type::General));
        });
    }
}

// ------------------------------------------------------------------ the strategy
class Loader final : public LoaderStrategy {
    WTF_DEPRECATED_MAKE_FAST_ALLOCATED(Loader);
public:
    static ResourceError error(const URL& url, int code, ASCIILiteral text, ResourceError::Type type = ResourceError::Type::General)
    {
        return ResourceError(errorDomain, code, url, String(text), type);
    }

    void loadResource(LocalFrame& frame, CachedResource& resource, ResourceRequest&& request, const ResourceLoaderOptions& options, CompletionHandler<void(RefPtr<SubresourceLoader>&&)>&& completion) final
    {
        SubresourceLoader::create(frame, resource, WTF::move(request), options, [completion = WTF::move(completion)](RefPtr<SubresourceLoader>&& loader) mutable {
            RefPtr<ResourceLoader> scheduled = loader.get();
            completion(WTF::move(loader));
            // Data must not arrive before the caller has stored the loader.
            if (scheduled) {
                callOnMainThread([scheduled = WTF::move(scheduled)] {
                    if (!scheduled->reachedTerminalState())
                        startLoader(*scheduled);
                });
            }
        });
    }

    void loadResourceSynchronously(FrameLoader&, ResourceLoaderIdentifier, const ResourceRequest& request, ClientCredentialPolicy, const FetchOptions&, const HTTPHeaderMap& headers, ResourceError& outError, ResourceResponse& outResponse, Vector<uint8_t>& outData) final
    {
        URL url = request.url();
        ResourceRequest current = request;
        for (auto& header : headers)
            current.setHTTPHeaderField(header.key, header.value);
        if (url.protocolIsFile()) {
            if (auto bytes = FileSystem::readEntireFile(url.fileSystemPath())) {
                outResponse = ResourceResponse(URL { url }, MIMETypeRegistry::mimeTypeForPath(url.path()), bytes->size(), String());
                outResponse.setHTTPStatusCode(200);
                outData = WTF::move(*bytes);
            } else
                outError = networkError(url, ERROR_FILE_NOT_FOUND);
            return;
        }
        if (!url.protocolIsInHTTPFamily()) {
            outError = error(url, 4, "Cannot show this URL"_s);
            return;
        }
        for (unsigned hop = 0; hop <= maximumRedirects; ++hop) {
            HTTPHandles handles;
            HTTPResponseData response;
            if (DWORD failure = sendRequest(requestData(current, current.allowCookies()), handles, response)) {
                outError = networkError(url, failure);
                return;
            }
            String location;
            for (auto& [name, value] : response.headers) {
                if (equalLettersIgnoringASCIICase(name, "location"_s))
                    location = value;
            }
            if (response.status >= 300 && response.status < 400 && !location.isEmpty()) {
                URL target { url, location };
                // Synchronous requests follow same-origin redirects only (no CORS checks are possible here).
                if (!target.isValid() || !protocolHostAndPortAreEqual(url, target))
                    break;
                url = target;
                current.setURL(URL { target });
                if (response.status == 301 || response.status == 302 || response.status == 303) {
                    current.setHTTPMethod("GET"_s);
                    current.setHTTPBody(nullptr);
                }
                continue;
            }
            outResponse = makeResponse(url, response);
            while (true) {
                Vector<uint8_t> chunk;
                if (DWORD failure = readChunk(handles.request, chunk)) {
                    outError = networkError(url, failure);
                    return;
                }
                if (chunk.isEmpty() || outData.size() + chunk.size() > maximumResponseBytes)
                    return;
                outData.appendVector(chunk);
            }
        }
        outError = networkError(url, ERROR_WINHTTP_REDIRECT_FAILED);
    }

    void pageLoadCompleted(Page&) final { }
    void browsingContextRemoved(LocalFrame&) final { }
    void remove(ResourceLoader* loader) final
    {
        auto it = activeJobs().find(loader);
        if (it == activeJobs().end())
            return;
        it->value->cancelled = true;
        activeJobs().remove(it);
    }
    void setDefersLoading(ResourceLoader&, bool) final { }
    void crossOriginRedirectReceived(ResourceLoader*, const URL&) final { }
    void servePendingRequests(ResourceLoadPriority) final { }
    void suspendPendingRequests() final { }
    void resumePendingRequests() final { }
    void preconnectTo(FrameLoader&, ResourceRequest&& request, StoredCredentialsPolicy, ShouldPreconnectAsFirstParty, PreconnectCompletionHandler&& completion) final
    {
        if (completion)
            completion(cancelledError(request));
    }
    void setCaptureExtraNetworkLoadMetricsEnabled(bool) final { }
    bool isOnLine() const final { return true; }
    void addOnlineStateChangeListener(Function<void(bool)>&&) final { }
    void isResourceLoadFinished(CachedResource&, CompletionHandler<void(bool)>&& callback) final { callback(true); }

    ResourceError cancelledError(const ResourceRequest& r) const final { return error(r.url(), 1, "Cancelled"_s, ResourceError::Type::Cancellation); }
    ResourceError blockedError(const ResourceRequest& r) const final { return error(r.url(), 2, "Blocked"_s); }
    bool isBlockedError(const ResourceError& e) const final { return e.domain() == errorDomain && e.errorCode() == 2; }
    ResourceError blockedByContentBlockerError(const ResourceRequest& r) const final { return error(r.url(), 3, "Blocked by a content blocker"_s); }
    ResourceError cannotShowURLError(const ResourceRequest& r) const final { return error(r.url(), 4, "Cannot show this URL"_s); }
    ResourceError interruptedForPolicyChangeError(const ResourceRequest& r) const final { return error(r.url(), 5, "Interrupted by a policy change"_s); }
#if ENABLE(CONTENT_FILTERING)
    ResourceError blockedByContentFilterError(const ResourceRequest& r) const final { return error(r.url(), 6, "Blocked by a content filter"_s); }
#endif
    ResourceError cannotShowMIMETypeError(const ResourceResponse& r) const final { return error(r.url(), 7, "Cannot show this content type"_s); }
    ResourceError fileDoesNotExistError(const ResourceResponse& r) const final { return error(r.url(), 8, "File does not exist"_s); }
    ResourceError httpsUpgradeRedirectLoopError(const ResourceRequest& r) const final { return error(r.url(), 9, "HTTPS upgrade redirect loop"_s); }
    ResourceError httpNavigationWithHTTPSOnlyError(const ResourceRequest& r) const final { return error(r.url(), 10, "HTTP navigation in HTTPS-only mode"_s); }
    bool isHttpNavigationWithHTTPSOnlyError(const ResourceError& e) const final { return e.domain() == errorDomain && e.errorCode() == 10; }
    ResourceError pluginWillHandleLoadError(const ResourceResponse& r) const final { return error(r.url(), 11, "Plug-in will handle the load"_s); }
};

} // namespace

LoaderStrategy& shizukuLoaderStrategy()
{
    static NeverDestroyed<Loader> loader;
    return loader;
}

Ref<CookieJar> createCookieJar()
{
    return adoptRef(*new ScriptCookieJar);
}

} // namespace Shizuku
