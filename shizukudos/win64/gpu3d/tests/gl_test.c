/* SPDX-License-Identifier: GPL-2.0-only
 * OpenGL through WGL: a legacy context (fixed function) and a 3.3 core context (shaders, buffers, textures, depth
 * test, framebuffer object), each verified with glReadPixels. */
#include "common.h"
#include <GL/gl.h>
#include <GL/glext.h>
#include <GL/wglext.h>

#define PROC(type, name) type name = (type)(void *)wglGetProcAddress(#name); check(name != NULL, "wglGetProcAddress " #name)

/* glReadPixels has its origin at the bottom left. Coordinates here are top-left like the window's. */
static unsigned pixel(int x, int y)
{
    unsigned char p[4] = {0};
    glReadPixels(x, H - 1 - y, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, p);
    return (unsigned)p[0] << 16 | (unsigned)p[1] << 8 | p[2];
}

static void legacy(HDC dc)
{
    HGLRC rc = wglCreateContext(dc);
    if (!check(rc != NULL, "wglCreateContext") || !check(wglMakeCurrent(dc, rc), "wglMakeCurrent")) return;
    say("renderer: %s | version %s", (const char *)glGetString(GL_RENDERER), (const char *)glGetString(GL_VERSION));
    glViewport(0, 0, W, H);
    glClearColor(0.0f, 0.0f, 0.5f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glBegin(GL_TRIANGLES);
    glColor3f(1.0f, 0.0f, 0.0f);
    glVertex2f(-0.8f, -0.8f);
    glVertex2f(0.8f, -0.8f);
    glVertex2f(0.0f, 0.8f);
    glEnd();
    glFinish();
    check_pixel("fixed function: triangle", pixel(W / 2, H / 2), 0xff0000, 2);
    check_pixel("fixed function: clear colour", pixel(5, 5), 0x000080, 2);
    check(glGetError() == GL_NO_ERROR, "no GL error (legacy)");
    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(rc);
}

static const char *VS =
    "#version 330 core\n"
    "layout(location=0) in vec3 pos; layout(location=1) in vec2 uv; out vec2 t;\n"
    "void main() { t = uv; gl_Position = vec4(pos, 1.0); }\n";
static const char *FS =
    "#version 330 core\n"
    "in vec2 t; out vec4 c; uniform sampler2D tex; uniform vec3 tint;\n"
    "void main() { c = vec4(texture(tex, t).rgb * tint, 1.0); }\n";

static void core(HDC dc)
{
    HGLRC boot = wglCreateContext(dc);
    if (!check(boot != NULL, "wglCreateContext (bootstrap)")) return;
    wglMakeCurrent(dc, boot);
    PROC(PFNWGLCREATECONTEXTATTRIBSARBPROC, wglCreateContextAttribsARB);
    if (!wglCreateContextAttribsARB) return;
    const int attribs[] = {WGL_CONTEXT_MAJOR_VERSION_ARB, 3, WGL_CONTEXT_MINOR_VERSION_ARB, 3,
                           WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_CORE_PROFILE_BIT_ARB, 0};
    HGLRC rc = wglCreateContextAttribsARB(dc, NULL, attribs);
    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(boot);
    if (!check(rc != NULL, "3.3 core context") || !wglMakeCurrent(dc, rc)) return;

    PROC(PFNGLCREATESHADERPROC, glCreateShader);
    PROC(PFNGLSHADERSOURCEPROC, glShaderSource);
    PROC(PFNGLCOMPILESHADERPROC, glCompileShader);
    PROC(PFNGLGETSHADERIVPROC, glGetShaderiv);
    PROC(PFNGLGETSHADERINFOLOGPROC, glGetShaderInfoLog);
    PROC(PFNGLCREATEPROGRAMPROC, glCreateProgram);
    PROC(PFNGLATTACHSHADERPROC, glAttachShader);
    PROC(PFNGLLINKPROGRAMPROC, glLinkProgram);
    PROC(PFNGLGETPROGRAMIVPROC, glGetProgramiv);
    PROC(PFNGLUSEPROGRAMPROC, glUseProgram);
    PROC(PFNGLGENVERTEXARRAYSPROC, glGenVertexArrays);
    PROC(PFNGLBINDVERTEXARRAYPROC, glBindVertexArray);
    PROC(PFNGLGENBUFFERSPROC, glGenBuffers);
    PROC(PFNGLBINDBUFFERPROC, glBindBuffer);
    PROC(PFNGLBUFFERDATAPROC, glBufferData);
    PROC(PFNGLVERTEXATTRIBPOINTERPROC, glVertexAttribPointer);
    PROC(PFNGLENABLEVERTEXATTRIBARRAYPROC, glEnableVertexAttribArray);
    PROC(PFNGLGETUNIFORMLOCATIONPROC, glGetUniformLocation);
    PROC(PFNGLUNIFORM3FPROC, glUniform3f);
    PROC(PFNGLGENFRAMEBUFFERSPROC, glGenFramebuffers);
    PROC(PFNGLBINDFRAMEBUFFERPROC, glBindFramebuffer);
    PROC(PFNGLFRAMEBUFFERTEXTURE2DPROC, glFramebufferTexture2D);
    PROC(PFNGLCHECKFRAMEBUFFERSTATUSPROC, glCheckFramebufferStatus);
    PROC(PFNGLGENRENDERBUFFERSPROC, glGenRenderbuffers);
    PROC(PFNGLBINDRENDERBUFFERPROC, glBindRenderbuffer);
    PROC(PFNGLRENDERBUFFERSTORAGEPROC, glRenderbufferStorage);
    PROC(PFNGLFRAMEBUFFERRENDERBUFFERPROC, glFramebufferRenderbuffer);
    PROC(PFNGLBLITFRAMEBUFFERPROC, glBlitFramebuffer);
    if (g_failed) return;

    GLuint prog = glCreateProgram();
    const char *src[2] = {VS, FS};
    const GLenum kind[2] = {GL_VERTEX_SHADER, GL_FRAGMENT_SHADER};
    for (int i = 0; i < 2; ++i) {
        GLint ok = 0;
        GLuint s = glCreateShader(kind[i]);
        glShaderSource(s, 1, &src[i], NULL);
        glCompileShader(s);
        glGetShaderiv(s, GL_COMPILE_STATUS, &ok);
        if (!check(ok, "shader compiles")) {
            char log[512];
            glGetShaderInfoLog(s, sizeof log, NULL, log);
            say("%s", log);
        }
        glAttachShader(prog, s);
    }
    GLint linked = 0;
    glLinkProgram(prog);
    glGetProgramiv(prog, GL_LINK_STATUS, &linked);
    if (!check(linked, "program links")) return;

    /* Two quads: the near one (z=-0.5) on the left two thirds, the far one (z=0.5) on the right two thirds, drawn far
     * last so only the depth test keeps the near one in front. */
    static const float v[] = {
        -0.9f, -0.5f, -0.5f, 0, 0,  0.3f, -0.5f, -0.5f, 1, 0,  0.3f, 0.5f, -0.5f, 1, 1,
        -0.9f, -0.5f, -0.5f, 0, 0,  0.3f, 0.5f, -0.5f, 1, 1,  -0.9f, 0.5f, -0.5f, 0, 1,
        -0.3f, -0.8f, 0.5f, 0, 0,  0.9f, -0.8f, 0.5f, 1, 0,  0.9f, 0.8f, 0.5f, 1, 1,
        -0.3f, -0.8f, 0.5f, 0, 0,  0.9f, 0.8f, 0.5f, 1, 1,  -0.3f, 0.8f, 0.5f, 0, 1,
    };
    GLuint vao, vbo, tex, fbo, color, depth;
    glGenVertexArrays(1, &vao);
    glBindVertexArray(vao);
    glGenBuffers(1, &vbo);
    glBindBuffer(GL_ARRAY_BUFFER, vbo);
    glBufferData(GL_ARRAY_BUFFER, sizeof v, v, GL_STATIC_DRAW);
    glVertexAttribPointer(0, 3, GL_FLOAT, GL_FALSE, 5 * sizeof(float), (void *)0);
    glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, 5 * sizeof(float), (void *)(3 * sizeof(float)));
    glEnableVertexAttribArray(0);
    glEnableVertexAttribArray(1);
    /* 2x2 texture: white, black / black, white */
    static const unsigned char texels[] = {255, 255, 255, 255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255, 255};
    glGenTextures(1, &tex);
    glBindTexture(GL_TEXTURE_2D, tex);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, 2, 2, 0, GL_RGBA, GL_UNSIGNED_BYTE, texels);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);

    glGenFramebuffers(1, &fbo);
    glBindFramebuffer(GL_FRAMEBUFFER, fbo);
    GLuint target;
    glGenTextures(1, &target);
    glBindTexture(GL_TEXTURE_2D, target);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, W, H, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, target, 0);
    glGenRenderbuffers(1, &depth);
    glBindRenderbuffer(GL_RENDERBUFFER, depth);
    glRenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH_COMPONENT24, W, H);
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_ATTACHMENT, GL_RENDERBUFFER, depth);
    (void)color;
    check(glCheckFramebufferStatus(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE, "framebuffer complete");
    glBindTexture(GL_TEXTURE_2D, tex);
    glViewport(0, 0, W, H);
    glEnable(GL_DEPTH_TEST);
    glClearColor(0.25f, 0.25f, 0.25f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
    glUseProgram(prog);
    GLint tint = glGetUniformLocation(prog, "tint");
    glUniform3f(tint, 0.0f, 1.0f, 0.0f);
    glDrawArrays(GL_TRIANGLES, 0, 6);
    glUniform3f(tint, 1.0f, 0.5f, 0.0f);
    glDrawArrays(GL_TRIANGLES, 6, 6);
    glFinish();
    /* near quad: x 16..208, y 60..180; its lower-left and upper-right texel quadrants are white */
    check_pixel("core: near quad, textured", pixel(64, 150), 0x00ff00, 2);
    check_pixel("core: near quad, dark texel", pixel(64, 90), 0x000000, 2);
    check_pixel("core: depth test keeps the near quad", pixel(180, 90), 0x00ff00, 2);
    check_pixel("core: far quad outside the near one", pixel(270, 70), 0xff8000, 3);
    check_pixel("core: background", pixel(8, 8), 0x404040, 2);
    check(glGetError() == GL_NO_ERROR, "no GL error (core)");

    glBindFramebuffer(GL_READ_FRAMEBUFFER, fbo);
    glBindFramebuffer(GL_DRAW_FRAMEBUFFER, 0);
    glBlitFramebuffer(0, 0, W, H, 0, 0, W, H, GL_COLOR_BUFFER_BIT, GL_NEAREST);
    check(SwapBuffers(dc), "SwapBuffers");
    pump();
    wglMakeCurrent(NULL, NULL);
    /* the context stays alive until exit so the window keeps its contents */
}

int main(int argc, char **argv)
{
    g_api = "opengl";
    HWND w = make_window("OpenGL test");
    HDC dc = GetDC(w);
    PIXELFORMATDESCRIPTOR pfd = {0};
    pfd.nSize = sizeof pfd;
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    pfd.cDepthBits = 24;
    int fmt = ChoosePixelFormat(dc, &pfd);
    check(fmt > 0, "ChoosePixelFormat");
    check(SetPixelFormat(dc, fmt, &pfd), "SetPixelFormat");
    pump();
    legacy(dc);
    core(dc);
    return finish(argc, argv);
}
