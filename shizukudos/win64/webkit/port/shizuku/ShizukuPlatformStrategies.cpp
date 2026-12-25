/*
 * SPDX-License-Identifier: GPL-2.0-only
 * ShizukuDOS "Shizuku" WebKit port: WebCore's platform strategies for the single-process port.
 *
 * Loading is in ShizukuLoader.cpp; the pasteboard strategy is empty (editing uses WebCore's Win32 clipboard) and
 * blobs are not supported yet.
 */
#include "ShizukuConfig.h"
#include "ShizukuPlatformStrategies.h"
#include "ShizukuLoader.h"

#include <WebCore/BlobRegistry.h>
#include <WebCore/LoaderStrategy.h>
#include <WebCore/MediaStrategy.h>
#include <WebCore/PasteboardItemInfo.h>
#include <WebCore/PasteboardStrategy.h>
#include <WebCore/SharedBuffer.h>
#include <wtf/NeverDestroyed.h>
#include <wtf/URL.h>

namespace Shizuku {
using namespace WebCore;

class PasteboardStrategyEmpty final : public PasteboardStrategy {
    WTF_DEPRECATED_MAKE_FAST_ALLOCATED(PasteboardStrategyEmpty);
public:
    String readStringFromPasteboard(size_t, const String&, const String&, const PasteboardContext*) final { return { }; }
    RefPtr<SharedBuffer> readBufferFromPasteboard(std::optional<size_t>, const String&, const String&, const PasteboardContext*) final { return nullptr; }
    URL readURLFromPasteboard(size_t, const String&, String&, const PasteboardContext*) final { return { }; }
    std::optional<PasteboardItemInfo> informationForItemAtIndex(size_t, const String&, int64_t, const PasteboardContext*) final { return std::nullopt; }
    std::optional<Vector<PasteboardItemInfo>> allPasteboardItemInfo(const String&, int64_t, const PasteboardContext*) final { return std::nullopt; }
    int getPasteboardItemsCount(const String&, const PasteboardContext*) final { return 0; }
    Vector<String> typesSafeForDOMToReadAndWrite(const String&, const String&, const PasteboardContext*) final { return { }; }
    int64_t writeCustomData(const Vector<PasteboardCustomData>&, const String&, const PasteboardContext*) final { return 0; }
    bool containsStringSafeForDOMToReadForType(const String&, const String&, const PasteboardContext*) final { return false; }
    int64_t changeCount(const String&) final { return 0; }
};

class MediaStrategyNone final : public MediaStrategy {
    WTF_DEPRECATED_MAKE_FAST_ALLOCATED(MediaStrategyNone);
};

class BlobRegistryNone final : public BlobRegistry {
    WTF_DEPRECATED_MAKE_FAST_ALLOCATED(BlobRegistryNone);
public:
    void registerInternalFileBlobURL(const URL&, Ref<BlobDataFileReference>&&, const String&, const String&) final { }
    void registerInternalBlobURL(const URL&, Vector<BlobPart>&&, const String&) final { }
    void registerBlobURL(const URL&, const URL&, const PolicyContainer&, const std::optional<SecurityOriginData>&) final { }
    void registerInternalBlobURLOptionallyFileBacked(const URL&, const URL&, RefPtr<BlobDataFileReference>&&, const String&) final { }
    void registerInternalBlobURLForSlice(const URL&, const URL&, long long, long long, const String&) final { }
    void unregisterBlobURL(const URL&, const std::optional<SecurityOriginData>&) final { }
    void registerBlobURLHandle(const URL&, const std::optional<SecurityOriginData>&) final { }
    void unregisterBlobURLHandle(const URL&, const std::optional<SecurityOriginData>&) final { }
    String blobType(const URL&) final { return { }; }
    unsigned long long blobSize(const URL&) final { return 0; }
    void writeBlobsToTemporaryFilesForIndexedDB(const Vector<String>&, CompletionHandler<void(Vector<String>&&)>&& completion) final { completion({ }); }
};

class ShizukuPlatformStrategies final : public PlatformStrategies {
private:
    LoaderStrategy* createLoaderStrategy() final { return &shizukuLoaderStrategy(); }
    PasteboardStrategy* createPasteboardStrategy() final { return new PasteboardStrategyEmpty; }
    MediaStrategy* createMediaStrategy() final { return new MediaStrategyNone; }
    BlobRegistry* createBlobRegistry() final { return new BlobRegistryNone; }
#if ENABLE(DECLARATIVE_WEB_PUSH)
    PushStrategy* createPushStrategy() final { return nullptr; }
#endif
};

void installPlatformStrategies()
{
    static NeverDestroyed<ShizukuPlatformStrategies> strategies;
    static bool installed;
    if (installed)
        return;
    installed = true;
    setPlatformStrategies(&strategies.get());
}

} // namespace Shizuku
