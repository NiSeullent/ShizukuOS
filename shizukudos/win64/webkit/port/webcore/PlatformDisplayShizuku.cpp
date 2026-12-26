/*
 * SPDX-License-Identifier: GPL-2.0-only
 * ShizukuDOS "Shizuku" WebKit port: there is no GPU, so no EGL display is ever created (replaces the Windows port's
 * ANGLE display, PlatformDisplayWin.cpp). WebCore paints with Skia's CPU raster backend.
 */
#include "config.h"
#include "PlatformDisplayWin.h"

#include "GLContext.h"
#include "GraphicsLayer.h"
#include "GraphicsLayerClient.h"
#include <wtf/TZoneMallocInlines.h>

namespace WebCore {

std::unique_ptr<PlatformDisplayWin> PlatformDisplayWin::create()
{
    return nullptr;
}

PlatformDisplayWin::PlatformDisplayWin(Ref<GLDisplay>&& glDisplay)
    : PlatformDisplay(WTF::move(glDisplay))
{
}

// Accelerated compositing is switched off (no GPU), so layers are never composited; WebCore still refers to the
// platform's layer factory, which returns a layer that records nothing and is painted by the normal paint path.
class GraphicsLayerShizuku final : public GraphicsLayer {
    WTF_DEPRECATED_MAKE_FAST_ALLOCATED(GraphicsLayerShizuku);
public:
    GraphicsLayerShizuku(Type type, GraphicsLayerClient& client)
        : GraphicsLayer(type, client)
    {
    }

    ~GraphicsLayerShizuku() final
    {
        willBeDestroyed();
    }

    void setNeedsDisplay() final { }
    void setNeedsDisplayInRect(const FloatRect&, ShouldClipToLayer) final { }
};

Ref<GraphicsLayer> GraphicsLayer::create(GraphicsLayerFactory*, GraphicsLayerClient& client, Type type)
{
    return adoptRef(*new GraphicsLayerShizuku(type, client));
}

} // namespace WebCore
