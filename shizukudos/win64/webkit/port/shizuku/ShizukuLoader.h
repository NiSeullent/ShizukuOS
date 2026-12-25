/*
 * SPDX-License-Identifier: GPL-2.0-only
 * ShizukuDOS "Shizuku" WebKit port: network loading for the single-process port. http and https go through the
 * system's WinHTTP (Schannel TLS and the system root store); file: is read from disk; data: is decoded by WebCore.
 */
#pragma once

#include <WebCore/CookieJar.h>
#include <WebCore/LoaderStrategy.h>
#include <wtf/Forward.h>

namespace Shizuku {

// The process-wide loader strategy (installed by installPlatformStrategies()).
WebCore::LoaderStrategy& shizukuLoaderStrategy();

// One cookie store for HTTP headers and document.cookie (kept in memory for the life of the process).
Ref<WebCore::CookieJar> createCookieJar();

// The user agent sent with every request and reported to scripts.
const String& userAgentString();

} // namespace Shizuku
