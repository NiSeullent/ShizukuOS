/* SPDX-License-Identifier: GPL-2.0-only
 * Vulkan through vulkan-1.dll: a compute dispatch, an offscreen triangle read back to host memory, and the same image
 * presented to a window through VK_KHR_swapchain. */
#include "common.h"
#define VK_USE_PLATFORM_WIN32_KHR
#include <vulkan/vulkan.h>
#include "vk_tri_vert.h"
#include "vk_tri_frag.h"
#include "vk_fill_comp.h"

#define VK(call) check((call) == VK_SUCCESS, #call)

static VkPhysicalDevice phys;
static VkDevice dev;
static VkQueue queue;
static uint32_t family;
static VkCommandPool pool;

static uint32_t memory_type(uint32_t bits, VkMemoryPropertyFlags want)
{
    VkPhysicalDeviceMemoryProperties mp;
    vkGetPhysicalDeviceMemoryProperties(phys, &mp);
    for (uint32_t i = 0; i < mp.memoryTypeCount; ++i)
        if ((bits & 1u << i) && (mp.memoryTypes[i].propertyFlags & want) == want) return i;
    check(0, "a matching memory type");
    return 0;
}

static VkBuffer host_buffer(VkDeviceSize size, VkBufferUsageFlags usage, void **map)
{
    VkBuffer b = VK_NULL_HANDLE;
    VkDeviceMemory m = VK_NULL_HANDLE;
    VkBufferCreateInfo bi = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, 0, 0, size, usage, VK_SHARING_MODE_EXCLUSIVE, 0, 0};
    VK(vkCreateBuffer(dev, &bi, 0, &b));
    VkMemoryRequirements r;
    vkGetBufferMemoryRequirements(dev, b, &r);
    VkMemoryAllocateInfo ai = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, 0, r.size,
                               memory_type(r.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                                             VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)};
    VK(vkAllocateMemory(dev, &ai, 0, &m));
    VK(vkBindBufferMemory(dev, b, m, 0));
    VK(vkMapMemory(dev, m, 0, VK_WHOLE_SIZE, 0, map));
    return b;
}

static VkShaderModule module(const uint32_t *code, size_t size)
{
    VkShaderModuleCreateInfo ci = {VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, 0, 0, size, code};
    VkShaderModule m = VK_NULL_HANDLE;
    VK(vkCreateShaderModule(dev, &ci, 0, &m));
    return m;
}

static VkCommandBuffer begin(void)
{
    VkCommandBufferAllocateInfo ai = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, 0, pool,
                                      VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1};
    VkCommandBuffer c = VK_NULL_HANDLE;
    VK(vkAllocateCommandBuffers(dev, &ai, &c));
    VkCommandBufferBeginInfo bi = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, 0,
                                   VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, 0};
    VK(vkBeginCommandBuffer(c, &bi));
    return c;
}

static void submit(VkCommandBuffer c, VkSemaphore wait, VkSemaphore signal)
{
    VK(vkEndCommandBuffer(c));
    VkPipelineStageFlags stage = VK_PIPELINE_STAGE_TRANSFER_BIT;
    VkSubmitInfo si = {VK_STRUCTURE_TYPE_SUBMIT_INFO, 0, wait ? 1u : 0u, &wait, &stage, 1, &c, signal ? 1u : 0u, &signal};
    VK(vkQueueSubmit(queue, 1, &si, VK_NULL_HANDLE));
    VK(vkQueueWaitIdle(queue));
}

static void barrier(VkCommandBuffer c, VkImage image, VkImageLayout from, VkImageLayout to)
{
    VkImageMemoryBarrier b = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, 0, VK_ACCESS_MEMORY_WRITE_BIT,
                              VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT, from, to,
                              VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, image,
                              {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
    vkCmdPipelineBarrier(c, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 0, 0, 0, 0, 1, &b);
}

static void compute(void)
{
    enum { N = 1024 };
    void *map = 0;
    VkBuffer buf = host_buffer(N * 4, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, &map);
    VkDescriptorSetLayoutBinding bind = {0, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, 0};
    VkDescriptorSetLayoutCreateInfo lci = {VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, 0, 0, 1, &bind};
    VkDescriptorSetLayout set_layout;
    VK(vkCreateDescriptorSetLayout(dev, &lci, 0, &set_layout));
    VkPipelineLayoutCreateInfo pci = {VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, 0, 0, 1, &set_layout, 0, 0};
    VkPipelineLayout layout;
    VK(vkCreatePipelineLayout(dev, &pci, 0, &layout));
    VkComputePipelineCreateInfo ci = {VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO};
    ci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    ci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
    ci.stage.module = module(vk_fill_comp, sizeof vk_fill_comp);
    ci.stage.pName = "main";
    ci.layout = layout;
    VkPipeline pipe;
    VK(vkCreateComputePipelines(dev, VK_NULL_HANDLE, 1, &ci, 0, &pipe));
    VkDescriptorPoolSize size = {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1};
    VkDescriptorPoolCreateInfo dpi = {VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, 0, 0, 1, 1, &size};
    VkDescriptorPool dp;
    VK(vkCreateDescriptorPool(dev, &dpi, 0, &dp));
    VkDescriptorSetAllocateInfo dai = {VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, 0, dp, 1, &set_layout};
    VkDescriptorSet set;
    VK(vkAllocateDescriptorSets(dev, &dai, &set));
    VkDescriptorBufferInfo info = {buf, 0, VK_WHOLE_SIZE};
    VkWriteDescriptorSet w = {VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, 0, set, 0, 0, 1,
                              VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 0, &info, 0};
    vkUpdateDescriptorSets(dev, 1, &w, 0, 0);
    VkCommandBuffer c = begin();
    vkCmdBindPipeline(c, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
    vkCmdBindDescriptorSets(c, VK_PIPELINE_BIND_POINT_COMPUTE, layout, 0, 1, &set, 0, 0);
    vkCmdDispatch(c, N / 64, 1, 1);
    submit(c, VK_NULL_HANDLE, VK_NULL_HANDLE);
    const uint32_t *v = map;
    int good = 1;
    for (uint32_t i = 0; i < N; ++i) good &= v[i] == i * i + 7u;
    check(good, "compute shader results");
}

static VkImage target;

static void draw(uint32_t *pixels_out)
{
    VkImageCreateInfo ii = {VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};
    ii.imageType = VK_IMAGE_TYPE_2D;
    ii.format = VK_FORMAT_B8G8R8A8_UNORM;
    ii.extent = (VkExtent3D){W, H, 1};
    ii.mipLevels = ii.arrayLayers = 1;
    ii.samples = VK_SAMPLE_COUNT_1_BIT;
    ii.usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    VK(vkCreateImage(dev, &ii, 0, &target));
    VkMemoryRequirements r;
    vkGetImageMemoryRequirements(dev, target, &r);
    VkMemoryAllocateInfo ai = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, 0, r.size, memory_type(r.memoryTypeBits, 0)};
    VkDeviceMemory mem;
    VK(vkAllocateMemory(dev, &ai, 0, &mem));
    VK(vkBindImageMemory(dev, target, mem, 0));
    VkImageViewCreateInfo vi = {VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, 0, 0, target, VK_IMAGE_VIEW_TYPE_2D,
                                VK_FORMAT_B8G8R8A8_UNORM, {0}, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
    VkImageView view;
    VK(vkCreateImageView(dev, &vi, 0, &view));
    VkAttachmentDescription att = {0, VK_FORMAT_B8G8R8A8_UNORM, VK_SAMPLE_COUNT_1_BIT, VK_ATTACHMENT_LOAD_OP_CLEAR,
                                   VK_ATTACHMENT_STORE_OP_STORE, VK_ATTACHMENT_LOAD_OP_DONT_CARE,
                                   VK_ATTACHMENT_STORE_OP_DONT_CARE, VK_IMAGE_LAYOUT_UNDEFINED,
                                   VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL};
    VkAttachmentReference ref = {0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
    VkSubpassDescription sub = {0, VK_PIPELINE_BIND_POINT_GRAPHICS, 0, 0, 1, &ref, 0, 0, 0, 0};
    VkRenderPassCreateInfo rpi = {VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO, 0, 0, 1, &att, 1, &sub, 0, 0};
    VkRenderPass pass;
    VK(vkCreateRenderPass(dev, &rpi, 0, &pass));
    VkFramebufferCreateInfo fi = {VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO, 0, 0, pass, 1, &view, W, H, 1};
    VkFramebuffer fb;
    VK(vkCreateFramebuffer(dev, &fi, 0, &fb));
    VkPipelineLayoutCreateInfo pli = {VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO};
    VkPipelineLayout layout;
    VK(vkCreatePipelineLayout(dev, &pli, 0, &layout));
    VkPipelineShaderStageCreateInfo stages[2] = {
        {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, 0, 0, VK_SHADER_STAGE_VERTEX_BIT,
         module(vk_tri_vert, sizeof vk_tri_vert), "main", 0},
        {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, 0, 0, VK_SHADER_STAGE_FRAGMENT_BIT,
         module(vk_tri_frag, sizeof vk_tri_frag), "main", 0}};
    VkPipelineVertexInputStateCreateInfo in = {VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
    VkPipelineInputAssemblyStateCreateInfo ia = {VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO, 0, 0,
                                                 VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST, 0};
    VkViewport vp = {0, 0, W, H, 0, 1};
    VkRect2D sc = {{0, 0}, {W, H}};
    VkPipelineViewportStateCreateInfo vps = {VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO, 0, 0, 1, &vp, 1, &sc};
    VkPipelineRasterizationStateCreateInfo rs = {VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO};
    rs.lineWidth = 1.0f;
    VkPipelineMultisampleStateCreateInfo ms = {VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO, 0, 0,
                                               VK_SAMPLE_COUNT_1_BIT};
    VkPipelineColorBlendAttachmentState blend = {0};
    blend.colorWriteMask = 0xf;
    VkPipelineColorBlendStateCreateInfo cb = {VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO};
    cb.attachmentCount = 1;
    cb.pAttachments = &blend;
    VkGraphicsPipelineCreateInfo gi = {VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO};
    gi.stageCount = 2;
    gi.pStages = stages;
    gi.pVertexInputState = &in;
    gi.pInputAssemblyState = &ia;
    gi.pViewportState = &vps;
    gi.pRasterizationState = &rs;
    gi.pMultisampleState = &ms;
    gi.pColorBlendState = &cb;
    gi.layout = layout;
    gi.renderPass = pass;
    VkPipeline pipe;
    VK(vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gi, 0, &pipe));
    void *map = 0;
    VkBuffer back = host_buffer(W * H * 4, VK_BUFFER_USAGE_TRANSFER_DST_BIT, &map);
    VkCommandBuffer c = begin();
    VkClearValue clear = {.color = {{0.0f, 0.0f, 0.5f, 1.0f}}};
    VkRenderPassBeginInfo bi = {VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO, 0, pass, fb, sc, 1, &clear};
    vkCmdBeginRenderPass(c, &bi, VK_SUBPASS_CONTENTS_INLINE);
    vkCmdBindPipeline(c, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe);
    vkCmdDraw(c, 3, 1, 0, 0);
    vkCmdEndRenderPass(c);
    VkBufferImageCopy copy = {0, 0, 0, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, 0, 0}, {W, H, 1}};
    vkCmdCopyImageToBuffer(c, target, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, back, 1, &copy);
    submit(c, VK_NULL_HANDLE, VK_NULL_HANDLE);
    memcpy(pixels_out, map, W * H * 4);
}

static void present(HWND window, VkSurfaceKHR surface)
{
    VkBool32 ok = VK_FALSE;
    VK(vkGetPhysicalDeviceSurfaceSupportKHR(phys, family, surface, &ok));
    check(ok, "the queue presents to the window");
    VkSurfaceCapabilitiesKHR caps;
    VK(vkGetPhysicalDeviceSurfaceCapabilitiesKHR(phys, surface, &caps));
    VkSwapchainCreateInfoKHR ci = {VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR};
    ci.surface = surface;
    ci.minImageCount = caps.minImageCount < 2 ? 2 : caps.minImageCount;
    ci.imageFormat = VK_FORMAT_B8G8R8A8_UNORM;
    ci.imageColorSpace = VK_COLOR_SPACE_SRGB_NONLINEAR_KHR;
    ci.imageExtent = (VkExtent2D){W, H};
    ci.imageArrayLayers = 1;
    ci.imageUsage = VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    ci.preTransform = caps.currentTransform;
    ci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
    ci.presentMode = VK_PRESENT_MODE_FIFO_KHR;
    VkSwapchainKHR chain = VK_NULL_HANDLE;
    if (!VK(vkCreateSwapchainKHR(dev, &ci, 0, &chain))) return;
    VkImage images[8];
    uint32_t n = 8;
    VK(vkGetSwapchainImagesKHR(dev, chain, &n, images));
    VkSemaphoreCreateInfo si = {VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO};
    VkSemaphore got, done;
    VK(vkCreateSemaphore(dev, &si, 0, &got));
    VK(vkCreateSemaphore(dev, &si, 0, &done));
    for (int frame = 0; frame < 3; ++frame) {
        uint32_t i = 0;
        VkResult r = vkAcquireNextImageKHR(dev, chain, UINT64_MAX, got, VK_NULL_HANDLE, &i);
        if (!check(r == VK_SUCCESS || r == VK_SUBOPTIMAL_KHR, "vkAcquireNextImageKHR")) return;
        VkCommandBuffer c = begin();
        barrier(c, images[i], VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
        VkImageCopy copy = {{VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, 0, 0}, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1},
                            {0, 0, 0}, {W, H, 1}};
        vkCmdCopyImage(c, target, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, images[i], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                       1, &copy);
        barrier(c, images[i], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR);
        submit(c, got, done);
        VkPresentInfoKHR pi = {VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, 0, 1, &done, 1, &chain, &i, 0};
        r = vkQueuePresentKHR(queue, &pi);
        check(r == VK_SUCCESS || r == VK_SUBOPTIMAL_KHR, "vkQueuePresentKHR");
        pump();
    }
    VK(vkQueueWaitIdle(queue));
    (void)window;
}

int main(int argc, char **argv)
{
    g_api = "vulkan";
    HWND window = make_window("Vulkan test");
    const char *iext[] = {VK_KHR_SURFACE_EXTENSION_NAME, VK_KHR_WIN32_SURFACE_EXTENSION_NAME};
    VkApplicationInfo app = {VK_STRUCTURE_TYPE_APPLICATION_INFO, 0, "vk_test", 1, "shz", 1, VK_API_VERSION_1_3};
    VkInstanceCreateInfo ici = {VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, 0, 0, &app, 0, 0, 2, iext};
    VkInstance inst = VK_NULL_HANDLE;
    if (!VK(vkCreateInstance(&ici, 0, &inst))) return finish(argc, argv);
    uint32_t n = 1;
    VkResult er = vkEnumeratePhysicalDevices(inst, &n, &phys);
    if (!check((er == VK_SUCCESS || er == VK_INCOMPLETE) && n == 1, "a physical device")) return finish(argc, argv);
    VkPhysicalDeviceProperties props;
    vkGetPhysicalDeviceProperties(phys, &props);
    say("device: %s, Vulkan %u.%u.%u", props.deviceName, VK_API_VERSION_MAJOR(props.apiVersion),
        VK_API_VERSION_MINOR(props.apiVersion), VK_API_VERSION_PATCH(props.apiVersion));
    VkQueueFamilyProperties fams[8];
    uint32_t nf = 8;
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &nf, fams);
    for (family = 0; family < nf && !(fams[family].queueFlags & VK_QUEUE_GRAPHICS_BIT); ++family) {}
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = {VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, 0, 0, family, 1, &prio};
    const char *dext[] = {VK_KHR_SWAPCHAIN_EXTENSION_NAME};
    VkDeviceCreateInfo dci = {VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, 0, 0, 1, &qci, 0, 0, 1, dext, 0};
    if (!VK(vkCreateDevice(phys, &dci, 0, &dev))) return finish(argc, argv);
    vkGetDeviceQueue(dev, family, 0, &queue);
    VkCommandPoolCreateInfo pci = {VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, 0, 0, family};
    VK(vkCreateCommandPool(dev, &pci, 0, &pool));

    compute();
    static uint32_t px[W * H];
    draw(px);
    /* B8G8R8A8 read as a little-endian uint32 is 0xAARRGGBB */
    check_pixel("triangle centre", px[140 * W + W / 2], 0x404080 /* barycentric mix */, 80);
    check_pixel("near the top vertex", px[40 * W + W / 2], 0xf00808, 24);
    check_pixel("near the right vertex", px[210 * W + 276], 0x10e018, 40);
    check_pixel("near the left vertex", px[210 * W + 43], 0x1018e0, 40);
    check_pixel("clear colour", px[10 * W + 10], 0x000080, 2);

    VkWin32SurfaceCreateInfoKHR wsi = {VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, 0, 0, GetModuleHandleA(0), window};
    VkSurfaceKHR surface = VK_NULL_HANDLE;
    if (VK(vkCreateWin32SurfaceKHR(inst, &wsi, 0, &surface))) present(window, surface);
    return finish(argc, argv);
}
