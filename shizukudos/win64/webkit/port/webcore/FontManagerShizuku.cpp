/*
 * SPDX-License-Identifier: GPL-2.0-only
 * ShizukuDOS "Shizuku" WebKit port: FreeType fonts from the system font directory for Skia (replaces the Windows
 * port's DirectWrite font manager, FontCacheSkiaWin.cpp).
 *
 * Skia's directory font manager only knows the exact family names of the files and has no fallback for a character the
 * requested font lacks. Pages ask for "Arial", "sans-serif" or "Malgun Gothic" and mix Hangul into Latin fonts, so this
 * adds the two missing pieces: aliases for the common family names, and a character fallback over the installed fonts.
 */
#include "config.h"
#include "FontManagerShizuku.h"

#include <windows.h>
#include <wtf/text/CString.h>
#include <wtf/text/MakeString.h>
#include <wtf/text/WTFString.h>

WTF_IGNORE_WARNINGS_IN_THIRD_PARTY_CODE_BEGIN
#include <skia/core/SkStream.h>
#include <skia/core/SkString.h>
#include <skia/core/SkTypeface.h>
#include <skia/ports/SkFontMgr_directory.h>
WTF_IGNORE_WARNINGS_IN_THIRD_PARTY_CODE_END

namespace WebCore {

static CString<char> fontDirectory()
{
    char buffer[MAX_PATH + 16];
    DWORD size = GetEnvironmentVariableA("WEBKIT_TESTFONTS", buffer, MAX_PATH);
    if (size && size < MAX_PATH)
        return CString<char>(buffer);
    UINT length = GetWindowsDirectoryA(buffer, MAX_PATH);
    if (!length || length >= MAX_PATH)
        return CString<char>("C:\\SHZ\\FONTS");
    auto path = makeString(String::fromLatin1(buffer), "\\fonts"_s).utf8();
    return CString<char>(reinterpret_cast<const char*>(path.data()));
}

struct FamilyAlias {
    const char* name; // lower case (ASCII); non-ASCII names are compared byte for byte
    const char* family;
};

static constexpr const char* sans = "Noto Sans";
static constexpr const char* serif = "Noto Serif";
static constexpr const char* mono = "Noto Sans Mono";
static constexpr const char* korean = "Noto Sans KR";

static constexpr FamilyAlias familyAliases[] = {
    { "noto sans", sans }, { "noto serif", serif }, { "noto sans mono", mono }, { "noto sans kr", korean },
    { "sans-serif", sans }, { "system-ui", sans }, { "ui-sans-serif", sans }, { "-webkit-system-font", sans },
    { "-apple-system", sans }, { "blinkmacsystemfont", sans }, { "arial", sans }, { "helvetica", sans },
    { "helvetica neue", sans }, { "segoe ui", sans }, { "roboto", sans }, { "verdana", sans }, { "tahoma", sans },
    { "cursive", sans }, { "fantasy", sans },
    { "serif", serif }, { "ui-serif", serif }, { "times", serif }, { "times new roman", serif }, { "georgia", serif },
    { "monospace", mono }, { "ui-monospace", mono }, { "courier", mono }, { "courier new", mono }, { "consolas", mono },
    { "menlo", mono }, { "monaco", mono },
    { "malgun gothic", korean }, { "apple sd gothic neo", korean }, { "nanum gothic", korean }, { "nanumgothic", korean },
    { "noto sans cjk kr", korean }, { "pretendard", korean }, { "gulim", korean }, { "dotum", korean },
    { "\xeb\xa7\x91\xec\x9d\x80 \xea\xb3\xa0\xeb\x94\x95", korean },   // 맑은 고딕
    { "\xea\xb5\xb4\xeb\xa6\xbc", korean },                             // 굴림
    { "\xeb\x8f\x8b\xec\x9b\x80", korean },                             // 돋움
};

static const char* aliasedFamily(const char* name)
{
    if (!name)
        return name;
    for (auto& alias : familyAliases) {
        if (!_stricmp(name, alias.name))
            return alias.family;
    }
    return name;
}

class ShizukuFontManager final : public SkFontMgr {
public:
    explicit ShizukuFontManager(sk_sp<SkFontMgr>&& fonts)
        : m_fonts(WTF::move(fonts))
    {
    }

private:
    int onCountFamilies() const final { return m_fonts->countFamilies(); }
    void onGetFamilyName(int index, SkString* name) const final { m_fonts->getFamilyName(index, name); }
    sk_sp<SkFontStyleSet> onCreateStyleSet(int index) const final { return m_fonts->createStyleSet(index); }
    sk_sp<SkFontStyleSet> onMatchFamily(const char family[]) const final { return m_fonts->matchFamily(aliasedFamily(family)); }
    sk_sp<SkTypeface> onMatchFamilyStyle(const char family[], const SkFontStyle& style) const final
    {
        return m_fonts->matchFamilyStyle(aliasedFamily(family), style);
    }

    sk_sp<SkTypeface> onMatchFamilyStyleCharacter(const char family[], const SkFontStyle& style, const char*[], int,
        SkUnichar character) const final
    {
        auto withCharacter = [&](const char* name) -> sk_sp<SkTypeface> {
            auto typeface = m_fonts->matchFamilyStyle(name, style);
            if (typeface && typeface->unicharToGlyph(character))
                return typeface;
            return nullptr;
        };
        if (family) {
            if (auto typeface = withCharacter(aliasedFamily(family)))
                return typeface;
        }
        for (auto* preferred : { sans, korean, mono, serif }) {
            if (auto typeface = withCharacter(preferred))
                return typeface;
        }
        int count = m_fonts->countFamilies();
        for (int i = 0; i < count; ++i) {
            SkString name;
            m_fonts->getFamilyName(i, &name);
            if (auto typeface = withCharacter(name.c_str()))
                return typeface;
        }
        return nullptr;
    }

    sk_sp<SkTypeface> onMakeFromData(sk_sp<SkData> data, int index) const final { return m_fonts->makeFromData(WTF::move(data), index); }
    sk_sp<SkTypeface> onMakeFromStreamIndex(std::unique_ptr<SkStreamAsset> stream, int index) const final { return m_fonts->makeFromStream(std::move(stream), index); }
    sk_sp<SkTypeface> onMakeFromStreamArgs(std::unique_ptr<SkStreamAsset> stream, const SkFontArguments& arguments) const final { return m_fonts->makeFromStream(std::move(stream), arguments); }
    sk_sp<SkTypeface> onMakeFromFile(const char path[], int index) const final { return m_fonts->makeFromFile(path, index); }
    sk_sp<SkTypeface> onLegacyMakeTypeface(const char family[], SkFontStyle style) const final
    {
        return m_fonts->legacyMakeTypeface(aliasedFamily(family), style);
    }

    sk_sp<SkFontMgr> m_fonts;
};

sk_sp<SkFontMgr> shizukuCreateFontManager()
{
    return sk_make_sp<ShizukuFontManager>(SkFontMgr_New_Custom_Directory(fontDirectory().data()));
}

} // namespace WebCore
